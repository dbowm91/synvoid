use std::collections::HashMap;

use bytes::Bytes;
use http::StatusCode;

pub fn find_header_body_separator(data: &[u8]) -> Option<usize> {
    (0..data.len().saturating_sub(3)).find(|&i| {
        data[i] == b'\r' && data[i + 1] == b'\n' && data[i + 2] == b'\r' && data[i + 3] == b'\n'
    })
}

pub fn parse_status(header_bytes: &[u8]) -> StatusCode {
    if let Ok(header_str) = String::from_utf8(header_bytes.to_vec()) {
        for line in header_str.lines() {
            if line.to_ascii_lowercase().starts_with("status:") {
                let status_str = line["status:".len()..].trim();
                if let Some(code) = status_str.split_whitespace().next() {
                    if let Ok(code) = code.parse::<u16>() {
                        return StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
                    }
                }
            }
        }
    }
    StatusCode::OK
}

pub fn parse_headers(header_bytes: &[u8]) -> HashMap<String, String> {
    let mut headers = HashMap::new();

    if let Ok(header_str) = String::from_utf8(header_bytes.to_vec()) {
        for line in header_str.lines() {
            if let Some(colon_pos) = line.find(':') {
                let name = line[..colon_pos].trim().to_ascii_lowercase();
                let value = line[colon_pos + 1..].trim().to_string();

                if !name.is_empty() && name != "status" {
                    headers.insert(name, value);
                }
            }
        }
    }

    if headers.is_empty() {
        headers.insert("content-type".to_string(), "text/html".to_string());
    }

    headers
}

/// Split CGI/1.1 response bytes (as emitted on FastCGI STDOUT) into HTTP status, headers,
/// and the raw body bytes that follow the header block.
pub fn split_cgi_stdout(stdout: &[u8]) -> (StatusCode, HashMap<String, String>, Bytes) {
    if let Some(pos) = find_header_body_separator(stdout) {
        let header_bytes = &stdout[..pos];
        let body_bytes = &stdout[pos + 4..];
        (
            parse_status(header_bytes),
            parse_headers(header_bytes),
            Bytes::copy_from_slice(body_bytes),
        )
    } else {
        (
            StatusCode::OK,
            HashMap::new(),
            Bytes::copy_from_slice(stdout),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_cgi_stdout_parses_status_and_body() {
        let stdout = b"Status: 302 Found\r\nLocation: /\r\n\r\npayload";
        let (status, headers, body) = split_cgi_stdout(stdout);
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(headers.get("location").map(String::as_str), Some("/"));
        assert_eq!(&body[..], b"payload");
    }
}
