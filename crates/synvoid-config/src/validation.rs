#[derive(Debug, Clone)]
pub struct ConfigValidationError {
    pub field: String,
    pub message: String,
}

impl std::fmt::Display for ConfigValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for ConfigValidationError {}

/// Validate the operator-facing `[honeypot_port]` section.
///
/// Values are validated even when `enabled = false` so a typo is caught before
/// the operator turns the feature on. Only TCP is served; requesting `udp` is
/// rejected with an explicit message rather than being silently dropped.
pub fn validate_honeypot_port(
    config: &crate::honeypot_port::HoneypotPortConfig,
) -> Result<(), ConfigValidationError> {
    const MAX_HONEYPOT_LISTENERS: usize = 512;

    if config.ports.is_empty() {
        return Err(ConfigValidationError {
            field: "honeypot_port.ports".to_string(),
            message: "ports must not be empty".to_string(),
        });
    }
    if config.ports.len() > MAX_HONEYPOT_LISTENERS {
        return Err(ConfigValidationError {
            field: "honeypot_port.ports".to_string(),
            message: format!(
                "ports has {} entries; the maximum is {}",
                config.ports.len(),
                MAX_HONEYPOT_LISTENERS
            ),
        });
    }

    let mut seen = std::collections::HashSet::new();
    for port in &config.ports {
        if *port == 0 {
            return Err(ConfigValidationError {
                field: "honeypot_port.ports".to_string(),
                message: "port 0 is not a valid honeypot listener".to_string(),
            });
        }
        if !seen.insert(*port) {
            return Err(ConfigValidationError {
                field: "honeypot_port.ports".to_string(),
                message: format!("duplicate port {port}"),
            });
        }
    }

    if config.protocols.is_empty() {
        return Err(ConfigValidationError {
            field: "honeypot_port.protocols".to_string(),
            message: "protocols must not be empty; only 'tcp' is served".to_string(),
        });
    }
    for protocol in &config.protocols {
        if !protocol.eq_ignore_ascii_case("tcp") {
            let message = if protocol.eq_ignore_ascii_case("udp") {
                "UDP honeypot transport is not implemented; remove 'udp' (or set enabled = false)"
                    .to_string()
            } else {
                format!("unsupported honeypot protocol '{protocol}'; only 'tcp' is served")
            };
            return Err(ConfigValidationError {
                field: "honeypot_port.protocols".to_string(),
                message,
            });
        }
    }

    if let Some(bind) = &config.bind_address {
        if bind.parse::<std::net::IpAddr>().is_err() {
            return Err(ConfigValidationError {
                field: "honeypot_port.bind_address".to_string(),
                message: format!("'{bind}' is not a valid IP address"),
            });
        }
    }

    if let Some(path) = &config.storage_path {
        if path.trim().is_empty() {
            return Err(ConfigValidationError {
                field: "honeypot_port.storage_path".to_string(),
                message: "storage_path must not be empty".to_string(),
            });
        }
        if path.ends_with('/') || path.ends_with('\\') {
            return Err(ConfigValidationError {
                field: "honeypot_port.storage_path".to_string(),
                message: "storage_path must name a database file, not a directory".to_string(),
            });
        }
    }

    if let Some(secs) = config.rotation_interval_secs {
        if !(60..=86_400).contains(&secs) {
            return Err(ConfigValidationError {
                field: "honeypot_port.rotation_interval_secs".to_string(),
                message: format!("rotation_interval_secs must be between 60 and 86400, got {secs}"),
            });
        }
    }

    if config.site_scope.trim().is_empty() {
        return Err(ConfigValidationError {
            field: "honeypot_port.site_scope".to_string(),
            message: "site_scope must not be empty".to_string(),
        });
    }

    Ok(())
}

/// Validate the upstream TLS trust policy shared by
/// `[site.proxy.upstream.tls]` and `[site.security.upstream.tls]` (audit
/// finding S3).
///
/// `skip_verify = true` bypasses hostname verification, so it must carry an
/// explicit operator justification and must not be combined with the legacy
/// `verify = false` knob — two switches with one meaning is an ambiguous
/// policy, not a stronger one.
pub fn validate_upstream_tls_policy(
    field: &str,
    verify: Option<bool>,
    skip_verify: Option<bool>,
    skip_verify_reason: Option<&str>,
) -> Result<(), ConfigValidationError> {
    if skip_verify != Some(true) {
        return Ok(());
    }

    if skip_verify_reason.map(str::trim).unwrap_or("").is_empty() {
        return Err(ConfigValidationError {
            field: format!("{field}.skip_verify_reason"),
            message: "skip_verify = true requires a non-empty skip_verify_reason \
                      explaining why upstream hostname verification is bypassed"
                .to_string(),
        });
    }

    if verify == Some(false) {
        return Err(ConfigValidationError {
            field: format!("{field}.verify"),
            message: "verify = false and skip_verify = true are two knobs for one meaning; \
                      set only one of them"
                .to_string(),
        });
    }

    Ok(())
}

pub fn parse_size_string(s: &str) -> Result<usize, String> {
    let s = s.trim().to_uppercase();
    let (multiplier, num_str) = if s.ends_with("GB") {
        (1024 * 1024 * 1024, &s[..s.len() - 2])
    } else if s.ends_with("MB") {
        (1024 * 1024, &s[..s.len() - 2])
    } else if s.ends_with("KB") {
        (1024, &s[..s.len() - 2])
    } else if s.ends_with("B") {
        (1, &s[..s.len() - 1])
    } else {
        (1, s.as_str())
    };
    let num: usize = num_str.trim().parse().map_err(|_| "Invalid number")?;
    num.checked_mul(multiplier)
        .ok_or_else(|| format!("size overflow: {}", s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_size_overflow_gb() {
        let max = format!("{}GB", usize::MAX / (1024 * 1024 * 1024) + 1);
        assert!(parse_size_string(&max).is_err());
    }

    #[test]
    fn test_parse_size_overflow_mb() {
        let max = format!("{}MB", usize::MAX / (1024 * 1024) + 1);
        assert!(parse_size_string(&max).is_err());
    }

    #[test]
    fn test_parse_size_overflow_kb() {
        let max = format!("{}KB", usize::MAX / 1024 + 1);
        assert!(parse_size_string(&max).is_err());
    }

    #[test]
    fn test_parse_size_valid() {
        assert_eq!(parse_size_string("10GB").unwrap(), 10 * 1024 * 1024 * 1024);
        assert_eq!(parse_size_string("500MB").unwrap(), 500 * 1024 * 1024);
        assert_eq!(parse_size_string("1024KB").unwrap(), 1024 * 1024);
        assert_eq!(parse_size_string("100B").unwrap(), 100);
        assert_eq!(parse_size_string("100").unwrap(), 100);
    }

    #[test]
    fn test_parse_size_invalid() {
        assert!(parse_size_string("abc").is_err());
        assert!(parse_size_string("").is_err());
    }

    fn honeypot_config() -> crate::honeypot_port::HoneypotPortConfig {
        crate::honeypot_port::HoneypotPortConfig::default()
    }

    #[test]
    fn honeypot_default_is_disabled_and_valid() {
        let config = honeypot_config();
        assert!(!config.enabled);
        validate_honeypot_port(&config).expect("default is valid");
    }

    #[test]
    fn honeypot_rejects_udp_with_an_actionable_message() {
        let mut config = honeypot_config();
        config.protocols = vec!["tcp".into(), "udp".into()];
        let error = validate_honeypot_port(&config).unwrap_err();
        assert_eq!(error.field, "honeypot_port.protocols");
        assert!(error.message.contains("UDP"), "{}", error.message);
    }

    #[test]
    fn honeypot_rejects_duplicate_zero_and_oversized_port_lists() {
        let mut duplicate = honeypot_config();
        duplicate.ports = vec![10022, 10022];
        assert!(validate_honeypot_port(&duplicate).is_err());

        let mut zero = honeypot_config();
        zero.ports = vec![0];
        assert!(validate_honeypot_port(&zero).is_err());

        let mut too_many = honeypot_config();
        too_many.ports = (1..=513).collect();
        assert!(validate_honeypot_port(&too_many).is_err());
    }

    #[test]
    fn honeypot_rejects_invalid_bind_and_storage() {
        let mut bind = honeypot_config();
        bind.bind_address = Some("not-an-ip".into());
        assert!(validate_honeypot_port(&bind).is_err());

        let mut storage = honeypot_config();
        storage.storage_path = Some("   ".into());
        assert!(validate_honeypot_port(&storage).is_err());

        let mut directory = honeypot_config();
        directory.storage_path = Some("data/".into());
        assert!(validate_honeypot_port(&directory).is_err());
    }

    #[test]
    fn honeypot_accepts_explicit_tcp_bind_storage_and_rotation() {
        let mut config = honeypot_config();
        config.enabled = true;
        config.ports = vec![10022, 10080];
        config.protocols = vec!["tcp".into()];
        config.bind_address = Some("127.0.0.1".into());
        config.storage_path = Some("honeypot.db".into());
        config.rotation_interval_secs = Some(900);
        validate_honeypot_port(&config).expect("valid explicit config");
    }

    #[test]
    fn skip_verify_without_reason_is_a_config_error() {
        let error =
            validate_upstream_tls_policy("security.upstream.tls", Some(true), Some(true), None)
                .expect_err("skip_verify without a reason must be rejected");
        assert_eq!(error.field, "security.upstream.tls.skip_verify_reason");
        assert!(
            error.message.contains("skip_verify_reason"),
            "{}",
            error.message
        );

        let blank =
            validate_upstream_tls_policy("proxy.upstream.tls", Some(true), Some(true), Some("   "))
                .expect_err("a whitespace-only reason is not a reason");
        assert_eq!(blank.field, "proxy.upstream.tls.skip_verify_reason");
    }

    #[test]
    fn skip_verify_with_reason_is_accepted() {
        validate_upstream_tls_policy(
            "proxy.upstream.tls",
            Some(true),
            Some(true),
            Some("self-signed staging origin"),
        )
        .expect("a justified skip_verify is allowed");
        // Not skipping at all is always valid, reason or not.
        validate_upstream_tls_policy("proxy.upstream.tls", Some(true), None, None)
            .expect("default policy is valid");
        validate_upstream_tls_policy("proxy.upstream.tls", Some(true), Some(false), None)
            .expect("skip_verify = false needs no reason");
    }

    #[test]
    fn verify_false_with_skip_verify_true_is_a_config_error() {
        let error = validate_upstream_tls_policy(
            "security.upstream.tls",
            Some(false),
            Some(true),
            Some("documented"),
        )
        .expect_err("verify = false plus skip_verify = true must be rejected");
        assert_eq!(error.field, "security.upstream.tls.verify");
    }

    #[test]
    fn honeypot_rejects_out_of_range_rotation() {
        let mut config = honeypot_config();
        config.rotation_interval_secs = Some(10);
        assert!(validate_honeypot_port(&config).is_err());

        config.rotation_interval_secs = Some(900);
        validate_honeypot_port(&config).expect("900 is in range");
    }
}
