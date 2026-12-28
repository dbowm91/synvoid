//! Shared helpers for honeypot and YARA contract guards.
//!
//! Guards are textual, so they must look at *production* code only: comments,
//! string-literal contents, and `#[cfg(test)]` modules are removed before any
//! match. Otherwise an explanatory comment or a negative test assertion would
//! either fail a guard that should pass or hide a guard that should fail.
#![allow(dead_code)]

use std::path::PathBuf;

use synvoid_repo_guards::{prepare_for_scanning, workspace_root};

/// Read a repository-relative file.
pub fn read_repo(rel: &str) -> String {
    let repo = workspace_root();
    std::fs::read_to_string(repo.join(rel)).unwrap_or_else(|error| panic!("read {rel}: {error}"))
}

/// Repository-relative path for diagnostics.
pub fn repo_path(rel: &str) -> PathBuf {
    workspace_root().join(rel)
}

/// Production code: comments, string-literal contents, and test modules gone.
pub fn production_code(rel: &str) -> String {
    strip_string_contents(&prepare_for_scanning(&read_repo(rel)))
}

/// Replace the contents of `"..."` literals with nothing, keeping the quotes.
///
/// `prepare_for_scanning` strips comments but keeps literal text; a guard that
/// matches an identifier must not be fooled by it appearing in a log message.
/// Char literals are skipped best-effort so a `'"'` cannot open a fake string.
pub fn strip_string_contents(code: &str) -> String {
    let bytes = code.as_bytes();
    let mut out = String::with_capacity(code.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                out.push('"');
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => i += 2,
                        b'"' => {
                            out.push('"');
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'\'' => {
                // A char literal (`'a'`, `'\n'`, `'\u{..}'`) closes; a
                // lifetime (`'a`, `'static`) does not.
                let close = if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                    bytes[i + 2..]
                        .iter()
                        .position(|byte| *byte == b'\'')
                        .map(|offset| i + 2 + offset)
                } else if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                    Some(i + 2)
                } else {
                    None
                };
                match close {
                    Some(end) => {
                        out.push_str("''");
                        i = end + 1;
                    }
                    None => {
                        out.push('\'');
                        i += 1;
                    }
                }
            }
            _ => {
                let ch = code[i..].chars().next().expect("char boundary");
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

/// The span of a call: from `needle` through its matching `)`.
///
/// `needle` must include the opening `(`. Returns `None` when the call is
/// absent or its parentheses never balance.
pub fn call_span<'a>(code: &'a str, needle: &str) -> Option<&'a str> {
    let start = code.find(needle)?;
    let mut depth = 0usize;
    for (offset, ch) in code[start..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&code[start..start + offset + 1]);
                }
            }
            _ => {}
        }
    }
    None
}

/// The span from `start` up to the next `end` marker after it.
pub fn span_between<'a>(code: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = code.find(start)?;
    let rest = &code[from..];
    let to = rest.find(end)?;
    Some(&rest[..to])
}

/// Collapse every whitespace run to a single space.
///
/// Method chains are formatted across lines, so a guard that matches
/// `self.peers.get(peer_id)` must first remove the formatting.
pub fn squash_whitespace(code: &str) -> String {
    code.split_whitespace().collect::<Vec<_>>().join(" ")
}
