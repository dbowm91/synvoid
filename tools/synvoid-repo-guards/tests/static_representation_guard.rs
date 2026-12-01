//! Guard static response metadata against diverging from the selected body.

use synvoid_repo_guards::{prepare_for_scanning, strip_comments, workspace_root, Violations};

const STATIC_SOURCE: &str = "crates/synvoid-static-files/src/lib.rs";

fn function_body<'a>(source: &'a str, signature: &str) -> Option<&'a str> {
    let start = source.find(signature)?;
    let tail = &source[start..];
    let opening = tail.find('{')?;
    let mut depth = 0usize;
    for (offset, byte) in tail[opening..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&tail[opening + 1..opening + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn check_representation_funnel(source: &str) -> Result<(), String> {
    let prepared = prepare_for_scanning(&strip_comments(source));
    if prepared.matches("fn finish(").count() != 1 {
        return Err(
            "static responses must have exactly one finish representation funnel".to_string(),
        );
    }
    let serve_file = function_body(&prepared, "async fn serve_file(")
        .ok_or_else(|| "StaticFileHandler::serve_file body not found".to_string())?;
    let finish = function_body(&prepared, "fn finish(")
        .ok_or_else(|| "StaticFileHandler::finish body not found".to_string())?;
    let finish_compact: String = finish.chars().filter(|c| !c.is_whitespace()).collect();
    if !finish_compact.contains("strong_etag(&body)")
        || !finish_compact.contains("Content-Length".to_string().as_str())
        || !finish_compact.contains("body.len().to_string()")
    {
        return Err(
            "finish must derive ETag and Content-Length from the selected body".to_string(),
        );
    }

    let selected = serve_file
        .find("let body = tokio::fs::read(path)")
        .ok_or_else(|| "serve_file source body read not found".to_string())?;
    let selected = &serve_file[selected..];
    let range_end = selected
        .find("let extension = path.extension()")
        .ok_or_else(|| "serve_file representation-selection path not found".to_string())?;
    let selected = &selected[range_end..];
    let selected_compact: String = selected.chars().filter(|c| !c.is_whitespace()).collect();
    if !selected_compact.contains("read_fresh_sidecar(")
        || !selected_compact.contains("request_minify(")
        || !selected_compact.contains("result.content")
    {
        return Err(
            "sidecar and minified representations must remain in serve_file's selection path"
                .to_string(),
        );
    }

    let mut returns = 0usize;
    let mut remaining = selected_compact.as_str();
    while let Some(index) = remaining.find("returnOk(") {
        returns += 1;
        let after = &remaining[index + "returnOk(".len()..];
        if !after.starts_with("Self::finish(") {
            return Err(
                "selected serve_file return bypasses the shared finish representation funnel"
                    .to_string(),
            );
        }
        remaining = after;
    }
    if !selected_compact.contains("Ok(Self::finish(") {
        return Err(
            "serve_file final identity representation does not route through finish".to_string(),
        );
    }
    if returns == 0 {
        return Err("serve_file has no selected representation returns through finish".to_string());
    }
    Ok(())
}

#[test]
fn selected_static_representations_share_finish_metadata_funnel() {
    let root = workspace_root();
    let source =
        std::fs::read_to_string(root.join(STATIC_SOURCE)).expect("read static-files source");
    let mut violations = Violations::new();
    if let Err(error) = check_representation_funnel(&source) {
        violations.push(error);
    }
    violations.assert_ok("static representation metadata funnel");
}

#[test]
fn synthetic_source_with_direct_return_is_rejected() {
    let source = r#"
        impl StaticFileHandler {
            async fn serve_file(&self) -> Result<StaticResponse, StaticError> {
                let body = tokio::fs::read(path).await?;
                let extension = path.extension();
                if let Some(compressed) = read_fresh_sidecar(path).await? {
                    return Ok(StaticResponse { body: compressed });
                }
                let result = request_minify(path);
                Ok(StaticResponse { body: result.content })
            }
            fn finish(base: &[(String, String)], body: Bytes) -> StaticResponse {
                let etag = strong_etag(&body);
                headers.push(("Content-Length".to_string(), body.len().to_string()));
            }
        }
    "#;
    let error = check_representation_funnel(source).expect_err("direct return must be rejected");
    assert!(
        error.contains("bypasses the shared finish"),
        "unexpected diagnostic: {error}"
    );
}
