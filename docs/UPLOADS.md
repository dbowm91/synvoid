# Upload Validation & Malware Scanning

SynVoid provides comprehensive file upload validation with optional YARA-based malware scanning to protect against malicious file uploads.

## Features

- **MIME Type Validation** - Verify file types before processing
- **File Size Limits** - Prevent resource exhaustion
- **YARA Scanning** - Detect malware using YARA rules
- **Quarantine** - Isolate suspicious files for review
- **Multi-part Handling** - Full support for multipart form uploads

> **Request body cap:** upload requests still pass through the HTTP body policy.
> The default cap is 10 MiB (`[http] max_streaming_body_size`). A site can raise
> it with `[proxy] max_request_body_size`, or use the chunked/resumable upload
> protocol so each request stays below the cap. A direct body above the resolved
> cap returns `413`, not an upload-validation verdict.

## Configuration

### Basic Upload Configuration

```toml
[defaults.upload]
enabled = true
max_size = "10MB"         # SIZE STRING, not max_size_mb
memory_threshold = "10MB"  # below this the file is scanned in memory

# Allowed MIME types (allowlist mode)
[defaults.upload.allowed_types]
mode = "allowlist"  # "allowlist" or "blocklist"
mime_types = [      # the key is mime_types, not types
    "image/jpeg",
    "image/png",
    "image/gif",
    "image/webp",
    "application/pdf",
    "application/zip",
]
```

`UploadDefaults::max_size` is a parsed size **string** (`parse_size_string`, e.g. `"100MB"`, `"1GB"`), not a megabyte integer — `max_size_mb` does not exist. Likewise the MIME list key is `mime_types` (`UploadAllowedTypesDefaults::mime_types`), not `types`, and the mode values are `allowlist` / `blocklist` (`AllowedTypesMode`, `#[serde(rename_all = "lowercase")]`), not `whitelist` / `blacklist`.

### YARA Malware Scanning

```toml
[defaults.upload]
scan_with_yara = true
yara_failure_policy = "quarantine_on_error"  # default
# Other options: "fail_closed", "fail_open" (unsafe, opt-in only)

yara_execution = "in_process"         # in_process (default), jail, cpu_offload
yara_rules_dir = "rules"              # resolves against the config directory; loaded strictly at startup
quarantine_dir = "/var/lib/synvoid/quarantine"
yara_timeout_ms = 30000
sandbox_enabled = true
sandbox_dir = "/var/lib/synvoid/sandbox"

# Large file scanning (for sandbox-backed streaming uploads)
yara_large_file_scan_mode = "windowed"  # "full" (default), "windowed", or "header_only"
yara_window_size_bytes = 1048576        # 1MB per window
yara_max_window_count = 8               # Maximum windows to scan
yara_magic_scan_limit_bytes = 16777216  # 16MB magic scan region

# Directory rule loading hardening (Phase 4)
yara_max_rule_files = 256               # Maximum rule files per directory
yara_max_rule_source_bytes = 8388608    # Maximum aggregate source bytes (8MB)
yara_allow_rule_symlinks = false        # Reject symlinks by default
```

### Per-Site Configuration

Site upload config lives under `[upload]` at the site file's top level (`SiteConfig.upload`), not under `[site.upload]`:

```toml
# config/sites/example.com.toml
[upload]
enabled = true
max_size = "25MB"  # size string; overrides the default for this site

[upload.allowed_types]
mode = "allowlist"
mime_types = [
    "image/jpeg",
    "image/png",
    "application/pdf",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
]
```

## Configuration Options

`UploadDefaults` (`crates/synvoid-config/src/upload.rs`) defaults:

| Option | Default | Description |
|--------|---------|-------------|
| `enabled` | `true` | Enable upload validation |
| `max_size` | `"100MB"` | Maximum upload size (size string) |
| `memory_threshold` | `"10MB"` | Below this size the file is scanned in memory rather than streamed |
| `scan_with_yara` | `true` | Enable YARA scanning |
| `yara_failure_policy` | `"quarantine_on_error"` | Scan-error handling policy |
| `sandbox_enabled` | `true` | Use the sandbox directory for streaming scans |
| `sandbox_dir` | `"/var/lib/synvoid/sandbox"` | Sandbox scratch directory |
| `quarantine_dir` | `"/var/lib/synvoid/quarantine"` | Quarantine directory |
| `yara_timeout_ms` | `30000` | Scan timeout in milliseconds |

`yara_execution` selects the execution boundary. `in_process` compiles and
scans in the worker (the default and behaviorally unchanged); `jail` runs a
supervised `synvoid-yara-jail` child; `cpu_offload` uses the CPU worker's
bounded rule registry. Every mode receives the same resolved rule source and
digest, and worker startup fails if the selected backend cannot spawn or load
its initial rules — there is no silent fallback. A configured rules directory
is loaded strictly: a missing or invalid directory is a startup error naming
the resolved path, not a fallback to the bundled rules.

### Allowed Types Options

| Option | Default | Description |
|--------|---------|-------------|
| `mode` | `"allowlist"` | `"allowlist"` or `"blocklist"` |
| `mime_types` | image/video/audio set | List of allowed/blocked MIME types |

An empty `mime_types` list permits everything in both modes (`AllowedTypesConfig::is_allowed` returns `true` when the list is empty). MIME comparison goes through the global registry's `normalize_mime` first.

### YARA Scanning Options

| Option | Default | Description |
|--------|---------|-------------|
| `scan_with_yara` | `true` | Enable YARA scanning |
| `yara_failure_policy` | `"quarantine_on_error"` | How to handle scan errors: `quarantine_on_error`, `fail_closed`, or `fail_open` |
| `yara_execution` | `"in_process"` | Execution lane: `in_process`, `jail`, or `cpu_offload` |
| `yara_rules_dir` | - | Directory containing YARA rules; relative paths resolve against the config directory |
| `quarantine_dir` | - | Directory for quarantined files |
| `yara_timeout_ms` | `30000` | Scan timeout in milliseconds |

### Large File Scanning Options

| Option | Default | Description |
|--------|---------|-------------|
| `yara_large_file_scan_mode` | `"full"` | Scan mode for large files: `full`, `windowed`, or `header_only` |
| `yara_window_size_bytes` | `1048576` | Size of each scan window in bytes (1MB) |
| `yara_max_window_count` | `8` | Maximum number of windows to scan |
| `yara_magic_scan_limit_bytes` | `16777216` | Maximum bytes to scan for magic byte patterns (16MB) |

### Directory Rule Loading Options

| Option | Default | Description |
|--------|---------|-------------|
| `yara_max_rule_files` | `256` | Maximum number of rule files per directory |
| `yara_max_rule_source_bytes` | `8388608` | Maximum aggregate source bytes (8MB) |
| `yara_allow_rule_symlinks` | `false` | Whether to follow symlinks (rejected by default) |

### Scan Failure Policies

| Policy | Production Safe | Description |
|--------|----------------|-------------|
| `quarantine_on_error` | Yes | Quarantine file and reject upload on scan error (default) |
| `fail_closed` | Yes | Reject upload immediately on scan error |
| `fail_open` | **No** | Allow upload on scan error, mark as indeterminate. Opt-in only — never use on public upload endpoints. |

## YARA Rules Setup

### Installing YARA Rules

Place YARA rule files (`.yar` or `.yara`) in the rules directory:

```
rules/
├── malware.yar
├── exploits.yar
├── ransomware.yar
└── PUA.yar
```

### Example YARA Rule

```yara
rule Suspicious_Javascript {
    meta:
        description = "Detects suspicious JavaScript"
        author = "SynVoid"
        severity = 50
    
    strings:
        $eval = /eval\s*\(/i
        $document_write = /document\.write/i
        $inner_html = /innerHTML\s*=/i
    
    condition:
        any of them
}
```

### Recommended Rules Sources

- [YARA Rules Project](https://github.com/Yara-Rules/rules)
- [APT & Malware Rules](https://github.com/tennc/webshell)
- [ClamAV Signatures](https://github.com/Cisco-Talos/clamav-bytecode)

## How It Works

```
Client Upload Request
        |
        v
   Size Check -----> [Fail: 413 Payload Too Large]
        |
        v
   MIME Type Check ---> [Fail: 415 Unsupported Media Type]
        |
        v
   [YARA Scan] (if enabled)
        |
        +--> Clean ---------> Allow Upload
        |
        +--> Malicious -----> Quarantine + Block (403)
        |
        +--> Scan Error ----> Apply yara_failure_policy:
        |       |
        |       +--> quarantine_on_error (default): Quarantine + Block (403)
        |       +--> fail_closed: Block (403)
        |       +--> fail_open: Allow + Log Warning (opt-in only)
        |
        +--> Scanner Unavailable --> Block (403)
```

## Large File Scanning

For large file uploads (sandbox-backed streaming), SynVoid supports three scan modes to balance security and performance:

| Mode | Description | Security | Performance |
|------|-------------|----------|-------------|
| `full` | Scan entire file | Maximum | Memory-intensive |
| `windowed` | Scan strategic windows | High | Balanced |
| `header_only` | Scan first 8KB only | Low | Fast |

### Windowed Mode

`windowed` (not the default — `full` is) scans up to 8 strategic regions of the file:

1. **Header**: First 1MB — catches header-embedded malware
2. **Footer**: Last 1MB — catches appended payloads
3. **Magic region**: Up to 16MB — catches complex magic byte patterns
4. **Middle windows**: Evenly spaced — catches payload injection in large files

### Isolated Lane Bounds and Auto-Windowing

The isolated YARA lanes cannot accept one arbitrary-size buffer:

| Lane (`yara_execution`) | Per-scan input bound |
|---|---|
| `in_process` | none (`usize::MAX`) |
| `jail` | `JAIL_MAX_SCAN_INPUT_BYTES` (4 MiB, SVJL protocol) |
| `cpu_offload` | 64 MiB CPU payload cap minus the request-envelope reserve |

When a `full`-mode upload exceeds the selected lane's bound, SynVoid does **not**
return an opaque scan error and does **not** claim full coverage. It scans the
same bounded windows `windowed` uses (clamping any configured window to the lane
cap) and reports the result truthfully:

- `scan_mode` is `windowed`, never `full`, for a lane-forced scan;
- `coverage_ratio`, `window_count` and `scanned_bytes` describe what was
  actually scanned;
- `yara_full_mode_lane_windowed_total{lane}` increments (and
  `yara_window_clamped_total` when a window had to be split);
- a warning names the lane, its bound, the file size and the boundary
  limitation.

**Coverage boundary:** a signature that spans two windows is not matched. A
`full` scan that stays under the lane bound still scans the whole file; the
auto-window path only applies above the bound.

If windowing would exceed `yara_max_window_count`, the scan fails closed with a
typed lane-bound error (`yara_lane_input_rejected_total{lane}`) instead of
silently reducing coverage further. Startup logs a warning when the lane is
`jail`/`cpu_offload`, the mode is `full`, and `max_size` exceeds the bound; it
does not fail startup, because a deployment may never receive such a file.

### Coverage Metadata

Each validation result includes coverage metadata for audit trails:

```json
{
  "scanned_bytes": 4194304,
  "total_bytes": 52428800,
  "scan_mode": "windowed",
  "coverage_ratio": 0.08,
  "window_count": 4,
  "duration_ms": 127
}
```

### Per-Path Configuration

Per-path overrides exist **per site only**, under `[upload.paths]` as an array of tables (`Vec<SitePathUploadConfig>`). There is no `[defaults.upload.paths]` — `UploadDefaults` has no `paths` field:

```toml
# config/sites/example.com.toml
[[upload.paths]]
pattern = "^/api/uploads/documents/.*"
yara_large_file_scan_mode = "full"
yara_max_window_count = 12

[[upload.paths]]
pattern = "^/api/uploads/images/.*"
yara_large_file_scan_mode = "header_only"
```

A path entry only overrides a global default when it declares its own `allowed_types`; otherwise the site's `[upload.allowed_types]` applies (`crates/synvoid-upload/src/config.rs:464`). An empty `pattern` is a validation error.

## Admin API

Upload and quarantine management endpoints are currently not exposed via the Admin API. Quarantined files must be managed directly on the filesystem.

### Managing Quarantined Files

Quarantined files are stored in the configured `quarantine_dir`:

```bash
# List quarantined files
ls -la /var/lib/synvoid/quarantine/

# View file metadata (stored alongside files)
cat /var/lib/synvoid/quarantine/.metadata.json

# Delete quarantined file
rm /var/lib/synvoid/quarantine/suspicious_file.exe

# Restore file (move back to original location if known)
mv /var/lib/synvoid/quarantine/file.pdf /original/path/
```

### Monitoring via Metrics

Upload activity can be monitored through logs and the quarantine directory:

1. **Access logs** - Check for blocked uploads in JSON access logs
2. **YARA logs** - Review malware detection logs
3. **Quarantine directory** - Monitor file count and size

```bash
# Check quarantined files count
ls -la /var/lib/synvoid/quarantine/ | wc -l
```

**Internal Metrics Available:**

The following upload statistics are tracked internally:

- `UPLOAD_TOTAL` - Total uploads processed
- `UPLOAD_RATE_LIMIT_EXCEEDED` - Uploads blocked by rate limiting
- `UPLOAD_SIZE_REJECTED` - Uploads rejected for being too large
- `UPLOAD_TYPE_REJECTED` - Uploads rejected due to disallowed MIME type
- `UPLOAD_MALWARE_DETECTED` - Files flagged by YARA scanning
- `UPLOAD_TOTAL_BYTES` - Total bytes processed
- `UPLOAD_SCAN_CLEAN` - Scans completed with no matches
- `UPLOAD_SCAN_MALICIOUS` - Scans that found malware
- `UPLOAD_SCAN_DISABLED` - Uploads where scanning was disabled by config
- `UPLOAD_SCAN_UNAVAILABLE` - Uploads where scanner was not available
- `UPLOAD_SCAN_INDETERMINATE` - Scans that failed to complete
- `UPLOAD_SCAN_FAIL_OPEN_ALLOWED` - Uploads allowed despite scan failure (fail_open policy)
- `UPLOAD_SCAN_QUARANTINE_ON_ERROR` - Uploads quarantined on scan failure

## Bounded Archive Inspection

ZIP uploads are inspected in-memory without disk extraction. Entry contents are scanned for malware, paths are sanitized, and multiple limits prevent archive bomb abuse.

### Configuration Options

```toml
[defaults.upload]
archive_inspection_enabled = true   # Enable archive inspection (default: false)
archive_max_depth = 3               # Reserved for future recursive inspection (default: 3)
archive_max_entries = 1000          # Max entries per archive (default: 1000)
archive_max_total_uncompressed_bytes = 536870912  # 512 MB total (default)
archive_max_entry_uncompressed_bytes = 104857600  # 100 MB per entry (default)
archive_max_compression_ratio = 100.0             # Max compression ratio (default)
archive_max_nested_archives = 5     # Max nested archive entries (default: 5)
```

These are `UploadDefaults` fields, configured under `[defaults.upload]` in `main.toml`. `SiteUploadConfig` has no `archive_*` fields, so there is no per-site archive override.

> **Note**: `archive_max_depth` is reserved for future recursive nested inspection. Nested archives are detected and counted but not recursively opened.

### What Gets Checked

1. **Path sanitization** — Rejects `..` traversal, absolute paths, UNC paths, Windows drive letters, and null bytes. Structural violations return `ArchiveInspectionError` (not synthetic malware matches).
2. **Symlink rejection** — ZIP entries with Unix symlink mode bits are rejected via `SymlinkRejected` error.
3. **Entry content scanning** — Each entry's uncompressed content is scanned by the native heuristic rules and YARA-X
4. **Nested archive detection** — ZIP entries that are themselves archives (`.zip`, `.jar`, `.war`, `.ear`, `.docx`, `.xlsx`, `.pptx`, etc.) are counted but not recursively inspected
5. **Archive bomb protection** — Entry count, total size, per-entry size, and compression ratio limits

### How It Works

1. Upload bytes are scanned by native heuristics + YARA-X (as before)
2. If the file is a ZIP archive and inspection is enabled, entries are iterated in-memory
3. Each entry's path is sanitized; structural violations return `ArchiveInspectionError` and are mapped through `yara_failure_policy`
4. Symlink entries (Unix mode bits) are rejected as `SymlinkRejected` error
5. Entry content is scanned for malware
6. Malware matches from archive entries are combined with outer-scan matches
7. Limit violations and malformed archives apply your `yara_failure_policy` as `ScanIndeterminate`

### Archive Metrics

- `UPLOAD_ARCHIVE_INSPECTIONS` - ZIP archives inspected
- `UPLOAD_ARCHIVE_ENTRIES_SCANNED` - Total entries scanned across all archives
- `UPLOAD_ARCHIVE_MALWARE_DETECTED` - Malware found in archive entries
- `UPLOAD_ARCHIVE_LIMIT_VIOLATIONS` - Limit exceeded errors
- `UPLOAD_ARCHIVE_MALFORMED` - Malformed ZIP archives encountered

### Limitations

- Only ZIP archives are structurally inspected. TAR/GZIP/BZIP2/7z are detected by MIME but not opened.
- Nested archives are detected by filename extension and counted, but not recursively inspected.
- Symlink detection uses `ZipFile::unix_mode()` external attributes. On non-Unix platforms, `unix_mode()` returns `None` and the check is skipped.
- Structural violations (path traversal, symlink, limits) return `ArchiveInspectionError` and are not represented as malware signature matches.

## Security Considerations

1. **Quarantine Directory** - Ensure it's on a separate partition
2. **File Execution** - Never execute files from quarantine
3. **Regular Review** - Review quarantined files regularly
4. **YARA Rules** - Keep rules updated
5. **Size Limits** - Set appropriate limits for your application

## Troubleshooting

### YARA Not Loading

```bash
# Check rule files exist
ls -la rules/

# Validate YARA syntax
yara -C rules/ testfile
```

### Quarantine Full

```bash
# Check quarantine size
du -sh /var/lib/synvoid/quarantine

find /var/lib/synvoid/quarantine -mtime +30 -delete
```

### Upload Failing

1. Check file size limit
2. Verify MIME type is allowed
3. Check YARA scan timeout
4. Review logs for errors

## Integration Examples

### PHP Application

```php
// After upload, check with WAF
$response = file_get_contents(
    "http://localhost:8081/api/uploads/check?hash=" . 
    md5($uploaded_file)
);
```

### Web Server Configuration

```nginx
# Nginx: Pass uploads through WAF
location /upload {
    proxy_pass http://synvoid_backend;
    # WAF handles validation
}
```

## Native Malware Detector

SynVoid includes a built-in native heuristic malware detector as defense-in-depth alongside YARA-X. The native detector provides lightweight pattern-based scanning without requiring YARA rule compilation or loading.

### How It Works

Uploads are scanned in two layers:

1. **Native heuristics run first** — fast pattern matching using built-in rules
2. **YARA-X runs second** — full YARA rule matching (if enabled)

Both layers run independently. A match from either layer flags the upload. Native detection never replaces YARA scanning.

### Native Rules

| Native Rule | Category | Confidence | Detection Method |
|-------------|----------|------------|------------------|
| executable_pe | executable | High | MZ magic at offset 0 |
| executable_elf | executable | High | ELF magic (`\x7FELF`) |
| executable_macho | executable | High | Mach-O magic (`0xFEEDFACE`/`0xFEEDFACF`/`0xBEBAFECA`) |
| suspicious_polyglot | evasion | High | MZ at offset 0 + PK after offset 4 (bounded 1MB) |
| suspicious_office_macro_autoopen | macro | Medium | Auto-trigger keywords + shell execution patterns |
| suspicious_script_obfuscation | script | Medium | `eval`, `fromCharCode`, `unescape` patterns |
| suspicious_php_webshell | webshell | Medium | PHP exec function + user input |
| suspicious_jsp_webshell | webshell | Medium | `Runtime.exec` + parameter access |
| suspicious_asp_webshell | webshell | Medium | Shell execute + request object |
| suspicious_archive_bomb | archive | Medium | High density of archive signatures |
| suspicious_embedded_exe | embedded | Medium | MZ+PE in first 64 bytes of non-PE file |
| suspicious_double_extension | social_engineering | Low | Filename: `.pdf.exe`, `.doc.exe`, etc. |
| suspicious_hta_script | script | Medium | HTA tag + shell keywords |
| suspicious_shortcut_exploit | exploit | Medium | LNK magic + shell keywords |
| high_entropy_binary | entropy | Low | Shannon entropy > 7.5 |

### YARA Error Propagation

YARA errors now propagate as `MalwareError::YaraScanError` instead of being silently consumed. Under production defaults (`quarantine_on_error`), this results in `UploadScanStatus::Indeterminate` and the upload is quarantined/rejected. Scan errors are **never** treated as clean.

### Filename-Aware Scanning

Some detections (like `suspicious_double_extension`) depend on the uploaded filename. Use `scan_bytes_with_context()` for filename-aware scanning:

```rust
use synvoid_upload::malware::{ScanContext, MalwareScanner};

let context = ScanContext {
    filename: Some("report.pdf.exe".to_string()),
    declared_mime: None,
    detected_mime: None,
    size: Some(data.len() as u64),
};

let matches = scanner.scan_bytes_with_context(data, &context);
```

Without a filename in the `ScanContext`, filename-dependent rules are skipped.

### Match Metadata

Each `MalwareMatch` includes:

- `source`: `Native` or `Yara` — which layer detected the match
- `confidence`: `Low`, `Medium`, or `High` — detection confidence level
- `rule_name`, `category`, `description` — rule details

Results are deduplicated by `(rule_name, category)` and sorted by severity, then category, then rule name, then source (Native before Yara).

## See Also

- [ATTACK_DETECTION.md](./ATTACK_DETECTION.md) - Attack detection details
- [CONFIGURATION.md](./CONFIGURATION.md) - Upload configuration
- [STATIC_FILES.md](./STATIC_FILES.md) - File serving
- [TROUBLESHOOTING.md](./TROUBLESHOOTING.md) - Upload issues
