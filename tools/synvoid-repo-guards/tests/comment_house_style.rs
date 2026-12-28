//! House-style guard for first-party Rust comments.
//!
//! Enforces the comment rules in `architecture/code_style.md`: no planning
//! artifacts, short comment runs, no decorative banners, and a comment budget
//! that may only ratchet down.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use synvoid_repo_guards::{collect_rs_files, workspace_root, Violations};

const MAX_INLINE_RUN: usize = 6;
const MAX_DOC_RUN: usize = 10;
const INLINE_LINE_BUDGET: usize = 10_037;
const DOC_LINE_BUDGET: usize = 19_121;
const MIN_SCANNED_FILES: usize = 1_000;
const MIN_COMMENT_LINES: usize = 5_000;

const SCAN_ROOTS: &[&str] = &[
    "src",
    "crates",
    "tests",
    "benches",
    "examples",
    "tools",
    "benchmarks",
    "fuzz",
    "admin-ui/src",
    "pqc",
    "ebpf-flood",
    "ebpf-icmp",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Inline,
    Doc,
}

#[derive(Debug)]
struct Comment {
    start_line: usize,
    end_line: usize,
    kind: Kind,
    text: String,
}

fn skip_string(bytes: &[u8], start: usize, line: &mut usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if i + 1 < bytes.len() {
                    if bytes[i + 1] == b'\n' {
                        *line += 1;
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'"' => return i + 1,
            b'\n' => {
                *line += 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    i
}

fn skip_raw_string(bytes: &[u8], start: usize, line: &mut usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'r') {
        return None;
    }
    let mut j = start + 1;
    let mut hashes = 0usize;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        match bytes[j] {
            b'\n' => {
                *line += 1;
                j += 1;
            }
            b'"' => {
                let mut close = j + 1;
                let mut matched = 0usize;
                while matched < hashes && bytes.get(close) == Some(&b'#') {
                    matched += 1;
                    close += 1;
                }
                if matched == hashes {
                    return Some(close);
                }
                j += 1;
            }
            _ => j += 1,
        }
    }
    Some(j)
}

fn skip_char_literal(bytes: &[u8], i: usize) -> Option<usize> {
    if i + 2 >= bytes.len() {
        return None;
    }
    if bytes[i + 1] == b'\\' {
        let mut j = i + 2;
        while j < bytes.len() && j <= i + 12 {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
        None
    } else if bytes[i + 2] == b'\'' {
        Some(i + 3)
    } else {
        None
    }
}

fn extract_comments(source: &str) -> Vec<Comment> {
    let bytes = source.as_bytes();
    let mut comments = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                let start = i;
                let start_line = line;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                let text = &source[start..i];
                let kind = if text.starts_with("///") || text.starts_with("//!") {
                    Kind::Doc
                } else {
                    Kind::Inline
                };
                comments.push(Comment {
                    start_line,
                    end_line: line,
                    kind,
                    text: text.to_string(),
                });
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let start = i;
                let start_line = line;
                let mut depth = 1usize;
                i += 2;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                        depth += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        depth -= 1;
                        i += 2;
                    } else {
                        if bytes[i] == b'\n' {
                            line += 1;
                        }
                        i += 1;
                    }
                }
                comments.push(Comment {
                    start_line,
                    end_line: line,
                    kind: Kind::Inline,
                    text: source[start..i].to_string(),
                });
            }
            b'"' => i = skip_string(bytes, i, &mut line),
            b'r' | b'b' => {
                if bytes[i] == b'r' {
                    if let Some(next) = skip_raw_string(bytes, i, &mut line) {
                        i = next;
                        continue;
                    }
                }
                i += 1;
            }
            b'\'' => {
                if let Some(next) = skip_char_literal(bytes, i) {
                    i = next;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    comments
}

fn banned_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
        vec![
            (
                "planning phase reference",
                Regex::new(r"(?i)\bPhase\s+\d+").unwrap(),
            ),
            (
                "planning wave reference",
                Regex::new(r"(?i)\bWaves?\s+\d+").unwrap(),
            ),
            (
                "planning milestone reference",
                Regex::new(r"(?i)\bMilestone\s+\d+").unwrap(),
            ),
            (
                "planning workstream reference",
                Regex::new(r"(?i)\bWorkstream\s+[A-Z0-9]+\b").unwrap(),
            ),
            ("plan document reference", Regex::new(r"plans/").unwrap()),
            ("roadmap reference", Regex::new(r"(?i)\broadmap\b").unwrap()),
            (
                "closeout reference",
                Regex::new(r"(?i)\bcloseout\b").unwrap(),
            ),
            (
                "audit finding reference",
                Regex::new(r"(?i)\baudit\s+finding\b").unwrap(),
            ),
            (
                "finding/design id",
                Regex::new(r"\b(?:F|R|D|W|M|P|B)-?\d{1,2}[a-z]?\b").unwrap(),
            ),
            (
                "planning iteration reference",
                Regex::new(r"(?i)\bIteration\s+\d+").unwrap(),
            ),
            (
                "planning part reference",
                Regex::new(r"(?i)\bPart\s+[A-Z]\b").unwrap(),
            ),
            (
                "placeholder comment",
                Regex::new(r"\b(?:TODO|FIXME|XXX)\b").unwrap(),
            ),
        ]
    });
    &PATTERNS
}

fn is_decorative_banner(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("//") else {
        return false;
    };
    let rest = rest.trim_start_matches('/');
    let trimmed = rest.trim();
    if trimmed.len() >= 4
        && trimmed
            .chars()
            .all(|c| matches!(c, '-' | '=' | '_' | '*' | '#' | ' '))
    {
        return true;
    }
    let repeat_run = rest.split_whitespace().any(|token| {
        token.chars().count() >= 4
            && token
                .chars()
                .all(|c| matches!(c, '-' | '=' | '_' | '*' | '#'))
    });
    let box_chars = rest
        .chars()
        .filter(|c| matches!(c, '\u{2500}'..='\u{257f}'))
        .count();
    repeat_run || box_chars >= 2
}

fn line_count(comment: &Comment) -> usize {
    comment.end_line - comment.start_line + 1
}

struct Scan {
    files: usize,
    comment_lines: usize,
    inline_lines: usize,
    doc_lines: usize,
    artifact_violations: Vec<String>,
    run_violations: Vec<String>,
}

fn collect_scan_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in SCAN_ROOTS {
        let path = root.join(dir);
        if path.is_dir() {
            files.extend(collect_rs_files(&path));
        }
    }
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn scan_sources(file: &Path, display: &str, scan: &mut Scan) {
    let Ok(source) = std::fs::read_to_string(file) else {
        return;
    };
    let comments = extract_comments(&source);
    scan.files += 1;
    let mut prev_end = 0usize;
    let mut prev_kind: Option<Kind> = None;
    let mut run_len = 0usize;
    let mut run_start = 0usize;
    let mut run_reported = false;
    for comment in &comments {
        let lines = line_count(comment);
        scan.comment_lines += lines;
        match comment.kind {
            Kind::Inline => scan.inline_lines += lines,
            Kind::Doc => scan.doc_lines += lines,
        }
        if prev_kind == Some(comment.kind) && comment.start_line <= prev_end + 1 {
            run_len += lines;
        } else {
            run_len = lines;
            run_start = comment.start_line;
            run_reported = false;
        }
        prev_kind = Some(comment.kind);
        prev_end = comment.end_line;
        let max_run = match comment.kind {
            Kind::Inline => MAX_INLINE_RUN,
            Kind::Doc => MAX_DOC_RUN,
        };
        if run_len > max_run && !run_reported {
            run_reported = true;
            scan.run_violations.push(format!(
                "{display}:{run_start}: {} comment run is {run_len} lines (max {max_run})",
                match comment.kind {
                    Kind::Inline => "inline",
                    Kind::Doc => "doc",
                }
            ));
        }
        for (text_line, text) in comment.text.lines().enumerate() {
            for (label, pattern) in banned_patterns() {
                if pattern.is_match(text) {
                    scan.artifact_violations.push(format!(
                        "{display}:{}: {label}: {}",
                        comment.start_line + text_line,
                        text.trim()
                    ));
                }
            }
            if comment.kind == Kind::Inline && is_decorative_banner(text) {
                scan.run_violations.push(format!(
                    "{display}:{}: decorative separator banner",
                    comment.start_line + text_line
                ));
            }
        }
    }
}

fn scan_repo() -> &'static Scan {
    static SCAN: LazyLock<Scan> = LazyLock::new(|| {
        let root = workspace_root();
        let mut scan = Scan {
            files: 0,
            comment_lines: 0,
            inline_lines: 0,
            doc_lines: 0,
            artifact_violations: Vec::new(),
            run_violations: Vec::new(),
        };
        for file in collect_scan_files(&root) {
            let rel = file.strip_prefix(&root).unwrap_or(&file);
            scan_sources(&file, &rel.to_string_lossy(), &mut scan);
        }
        scan
    });
    &SCAN
}

#[test]
fn extractor_ignores_literals_and_finds_real_comments() {
    let source = r####"
let url = "http://example.com"; // trailing note
let raw = r#"// not a comment "#;
/// doc one
//! module note
let ch = '"';
let x = 1; /* block */
"####;
    let comments = extract_comments(source);
    let texts: Vec<&str> = comments.iter().map(|c| c.text.as_str()).collect();
    assert!(texts.contains(&"// trailing note"));
    assert!(texts.contains(&"/// doc one"));
    assert!(texts.contains(&"//! module note"));
    assert!(texts.contains(&"/* block */"));
    assert!(!texts.iter().any(|t| t.contains("example.com")));
    assert!(!texts.iter().any(|t| t.contains("not a comment")));
}

#[test]
fn guard_detects_planning_artifacts_and_banners() {
    let mut scan = Scan {
        files: 0,
        comment_lines: 0,
        inline_lines: 0,
        doc_lines: 0,
        artifact_violations: Vec::new(),
        run_violations: Vec::new(),
    };
    let source = "// Phase 12 moved from plans/x.md\n// came from phase 04, Milestone 3, Workstream F\n// roadmap closeout audit finding F-3\n// Iteration 7 Part A\n// TODO fix\n// ----\n";
    let temp = std::env::temp_dir().join("synvoid-comment-guard-fixture.rs");
    std::fs::write(&temp, source).unwrap();
    scan_sources(&temp, "fixture.rs", &mut scan);
    let _ = std::fs::remove_file(&temp);
    assert!(!scan.artifact_violations.is_empty());
    assert!(scan
        .artifact_violations
        .iter()
        .any(|v| v.contains("phase 04")));
    assert!(scan
        .artifact_violations
        .iter()
        .any(|v| v.contains("Milestone 3")));
    assert!(scan
        .artifact_violations
        .iter()
        .any(|v| v.contains("Workstream F")));
    assert!(scan.run_violations.iter().any(|v| v.contains("banner")));
}

#[test]
fn guard_detects_long_comment_runs() {
    let mut scan = Scan {
        files: 0,
        comment_lines: 0,
        inline_lines: 0,
        doc_lines: 0,
        artifact_violations: Vec::new(),
        run_violations: Vec::new(),
    };
    let source = format!("{}{}", "// line\n".repeat(7), "/// doc\n".repeat(11));
    let temp = std::env::temp_dir().join("synvoid-comment-run-fixture.rs");
    std::fs::write(&temp, &source).unwrap();
    scan_sources(&temp, "fixture.rs", &mut scan);
    let _ = std::fs::remove_file(&temp);
    assert!(scan
        .run_violations
        .iter()
        .any(|v| v.contains("inline comment run")));
    assert!(scan
        .run_violations
        .iter()
        .any(|v| v.contains("doc comment run")));
}

#[test]
fn comments_contain_no_planning_artifacts() {
    let scan = scan_repo();
    let mut violations = Violations::new();
    for item in &scan.artifact_violations {
        violations.push(item.clone());
    }
    assert!(
        scan.files >= MIN_SCANNED_FILES,
        "scanned only {} files",
        scan.files
    );
    assert!(
        scan.comment_lines >= MIN_COMMENT_LINES,
        "found only {} comment lines",
        scan.comment_lines
    );
    violations.assert_ok("comments must not contain planning artifacts or placeholders");
}

#[test]
fn comment_runs_stay_short_and_unadorned() {
    let scan = scan_repo();
    let mut violations = Violations::new();
    for item in &scan.run_violations {
        violations.push(item.clone());
    }
    violations.assert_ok("comment runs and separators must follow the house style");
}

#[test]
fn comment_budget_is_not_exceeded() {
    let scan = scan_repo();
    assert!(
        scan.inline_lines <= INLINE_LINE_BUDGET,
        "inline comment lines {} exceed budget {}",
        scan.inline_lines,
        INLINE_LINE_BUDGET
    );
    assert!(
        scan.doc_lines <= DOC_LINE_BUDGET,
        "doc comment lines {} exceed budget {}",
        scan.doc_lines,
        DOC_LINE_BUDGET
    );
}
