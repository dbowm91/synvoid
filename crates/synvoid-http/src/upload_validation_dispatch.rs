use bytes::Bytes;
use http::Response;
use http_body_util::combinators::BoxBody;
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;

use synvoid_config::MainConfig;
use synvoid_upload::{
    is_upload_content_type, UploadDisposition, UploadValidationError, UploadValidator,
};

/// Narrow capability consumed by upload-validation dispatch.
///
/// Post-Phase 19 this trait carries only validator access and error rendering.
/// Malware verdicts deny the immediate upload here; timed IP blocks are worker
/// admission / control-plane authority (`block_ip_with_provenance`), never a
/// WAF convenience write. See `architecture/waf_ownership_convergence.md`.
pub trait UploadValidationWaf {
    fn get_upload_validator(&self) -> Option<Arc<UploadValidator>>;

    fn render_upload_validation_error_page(
        &self,
        status_code: u16,
        message: Option<&str>,
    ) -> String;
}

#[allow(clippy::too_many_arguments)]
pub async fn maybe_handle_upload_validation<W: UploadValidationWaf>(
    waf: Arc<W>,
    _target_site_id: String,
    path: String,
    client_ip: IpAddr,
    full_body_arc: Arc<Bytes>,
    alt_svc: Option<String>,
    main_config: Arc<MainConfig>,
    content_type: Option<String>,
) -> Option<Response<BoxBody<Bytes, Infallible>>> {
    let content_type = content_type?;
    if !is_upload_content_type(&content_type) {
        return None;
    }

    let upload_validator = waf.get_upload_validator()?;
    let effective_config = upload_validator.get_effective_config(&path);
    if !effective_config.scan_with_yara && effective_config.max_size_bytes == 0 {
        return None;
    }

    match upload_validator.validate_bytes(&full_body_arc, &path).await {
        Ok(result) => {
            // The validator applied the effective failure policy; consult its
            // verdict, not `is_clean()`. `is_clean()` is false for
            // `Indeterminate`/`Unavailable`, which `fail_open` permits.
            let disposition = result.disposition(&effective_config.yara_failure_policy);

            if disposition == UploadDisposition::Allow {
                return None;
            }

            if disposition.is_allow() {
                tracing::warn!(
                    path = %path,
                    client_ip = %client_ip,
                    scan_error = ?result.scan_error,
                    disposition = ?disposition,
                    "YARA scan did not complete; fail_open permits the upload"
                );
                return None;
            }

            let (status, message) = match disposition {
                UploadDisposition::DenyMalware => {
                    tracing::warn!(
                        path = %path,
                        client_ip = %client_ip,
                        mime_type = %result.mime_type,
                        matches = ?result.yara_matches,
                        "Malware detected in upload, denying upload"
                    );
                    (403, "Upload blocked: malware detected")
                }
                UploadDisposition::DenyIndeterminate => {
                    tracing::warn!(
                        path = %path,
                        client_ip = %client_ip,
                        scan_error = ?result.scan_error,
                        "Upload scan indeterminate, blocking"
                    );
                    (403, "Upload blocked: scan indeterminate")
                }
                UploadDisposition::DenyUnavailable => {
                    tracing::warn!(
                        path = %path,
                        client_ip = %client_ip,
                        "Malware scanner unavailable, blocking upload"
                    );
                    (403, "Upload blocked: scanner unavailable")
                }
                // Handled above; kept for exhaustiveness.
                UploadDisposition::Allow
                | UploadDisposition::AllowIndeterminate
                | UploadDisposition::AllowUnavailable => return None,
            };

            // Phase 19: deny the immediate upload here; timed blocks stay with
            // worker admission / control-plane authority.
            let body = waf.render_upload_validation_error_page(status, Some(message));
            Some(crate::response_builder::build_response_with_alt_svc(
                status,
                body,
                "text/html",
                &alt_svc,
                &main_config,
            ))
        }
        Err(e) => {
            let (status, message) = match &e {
                UploadValidationError::SizeExceeded { .. } => {
                    (413, "Upload size exceeds maximum allowed")
                }
                UploadValidationError::TypeNotAllowed { .. } => {
                    (415, "Upload file type not allowed")
                }
                UploadValidationError::MalwareDetected { matches } => {
                    tracing::warn!(
                        path = %path,
                        client_ip = %client_ip,
                        matches = ?matches,
                        "Malware detected in upload, denying upload"
                    );
                    (403, "Upload blocked: malware detected")
                }
                UploadValidationError::ScanIndeterminate { reason } => {
                    tracing::warn!(
                        path = %path,
                        client_ip = %client_ip,
                        reason = %reason,
                        "Upload scan indeterminate, blocking"
                    );
                    (403, "Upload blocked: scan indeterminate")
                }
                UploadValidationError::ScannerUnavailable => {
                    tracing::warn!(
                        path = %path,
                        client_ip = %client_ip,
                        "Malware scanner unavailable, blocking upload"
                    );
                    (403, "Upload blocked: scanner unavailable")
                }
                _ => (400, "Upload validation failed"),
            };
            tracing::warn!(path = %path, error = %e, "Upload validation failed");
            let body = waf.render_upload_validation_error_page(status, Some(message));
            Some(crate::response_builder::build_response_with_alt_svc(
                status,
                body,
                "text/html",
                &alt_svc,
                &main_config,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_upload::{UploadScanFailurePolicy, UploadScanStatus, ValidationResult};

    fn result(status: UploadScanStatus, matches: Vec<&str>) -> ValidationResult {
        ValidationResult::for_bytes(
            "application/octet-stream".into(),
            1,
            status,
            matches.into_iter().map(str::to_string).collect(),
            Some("scanner failure".into()),
            0,
        )
    }

    #[test]
    fn fail_open_indeterminate_is_allowed_even_though_not_clean() {
        let result = result(UploadScanStatus::Indeterminate, vec![]);
        assert!(
            !result.is_clean(),
            "the old dispatch would have denied this"
        );
        let disposition = result.disposition(&UploadScanFailurePolicy::FailOpen);
        assert!(disposition.is_allow());
        assert_eq!(disposition, UploadDisposition::AllowIndeterminate);
    }

    #[test]
    fn quarantine_indeterminate_is_denied_as_scan_indeterminate() {
        let result = result(UploadScanStatus::Indeterminate, vec![]);
        assert_eq!(
            result.disposition(&UploadScanFailurePolicy::QuarantineOnError),
            UploadDisposition::DenyIndeterminate
        );
    }

    #[test]
    fn fail_open_does_not_allow_real_matches() {
        let result = result(UploadScanStatus::Malicious, vec!["eicar"]);
        assert_eq!(
            result.disposition(&UploadScanFailurePolicy::FailOpen),
            UploadDisposition::DenyMalware
        );
    }
}
