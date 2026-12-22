//! Deterministic bounded fake shell for honeypot SSH/login decoys.
//! No host commands are executed; every response is synthetic.

use parking_lot::Mutex;
use std::collections::HashMap;

/// Hard limits for interactive shell sessions (edge-safe, bounded memory).
pub const MAX_SHELL_COMMANDS: usize = 24;
pub const MAX_SHELL_TRANSCRIPT_BYTES: usize = 4_096;
pub const MAX_SHELL_INPUT_LINE_BYTES: usize = 512;
pub const MAX_MOCK_SESSIONS: usize = 4_096;

#[derive(Debug, Clone)]
pub struct BoundedMockShell {
    authenticated: bool,
    username: Option<String>,
    commands_executed: usize,
    transcript_bytes: usize,
}

impl Default for BoundedMockShell {
    fn default() -> Self {
        Self {
            authenticated: false,
            username: None,
            commands_executed: 0,
            transcript_bytes: 0,
        }
    }
}

impl BoundedMockShell {
    pub fn new() -> Self {
        Self::default()
    }

    fn account_transcript(&mut self, bytes: usize) -> bool {
        let next = self.transcript_bytes.saturating_add(bytes);
        if next > MAX_SHELL_TRANSCRIPT_BYTES {
            return false;
        }
        self.transcript_bytes = next;
        true
    }

    /// Process one line of attacker input; returns response body (without prompt).
    pub fn handle_line(&mut self, line: &str) -> (Vec<u8>, bool) {
        let line = line.trim_end_matches(['\r', '\n']);
        let line = if line.len() > MAX_SHELL_INPUT_LINE_BYTES {
            &line[..MAX_SHELL_INPUT_LINE_BYTES]
        } else {
            line
        };

        if !self.account_transcript(line.len()) {
            return (
                b"\r\n[session limit reached]\r\n".to_vec(),
                true,
            );
        }

        if !self.authenticated {
            return self.handle_login(line);
        }

        if self.commands_executed >= MAX_SHELL_COMMANDS {
            return (
                b"\r\n[command budget exhausted]\r\n".to_vec(),
                true,
            );
        }
        self.commands_executed += 1;

        let body = self.synthetic_command_response(line);
        if !self.account_transcript(body.len()) {
            return (b"\r\n[session limit reached]\r\n".to_vec(), true);
        }
        let close = self.commands_executed >= MAX_SHELL_COMMANDS;
        (body.into_bytes(), close)
    }

    fn handle_login(&mut self, line: &str) -> (Vec<u8>, bool) {
        let text = line.trim();
        if text.is_empty() {
            return (
                b"\r\nUbuntu 22.04.5 LTS (honey-jumpbox)\r\nhoney-jumpbox login: ".to_vec(),
                false,
            );
        }
        if self.username.is_none() {
            if text.chars().all(|c| c.is_ascii_graphic() || c == ' ') && !text.is_empty() {
                self.username = Some(text.to_string());
                return (b"Password: ".to_vec(), false);
            }
            return (
                b"Login incorrect\r\nhoney-jumpbox login: ".to_vec(),
                false,
            );
        }

        // Any password length >= 4 accepts; shorter retries password prompt.
        if text.len() < 4 {
            return (b"Login incorrect\r\nPassword: ".to_vec(), false);
        }
        self.authenticated = true;
        let user = self.username.as_deref().unwrap_or("ubuntu");
        let prompt = format!("\r\n{user}@honey-jumpbox:~$ ");
        (prompt.into_bytes(), false)
    }

    fn synthetic_command_response(&self, command: &str) -> String {
        let cmd = command.trim().to_lowercase();
        if cmd.contains("whoami") {
            return self.username.clone().unwrap_or_else(|| "ubuntu".to_string());
        }
        if cmd.contains("id") {
            return "uid=1000(ubuntu) gid=1000(ubuntu) groups=1000(ubuntu)".to_string();
        }
        if cmd.contains("uname") {
            return "Linux".to_string();
        }
        if cmd.contains("hostname") {
            return "honey-jumpbox".to_string();
        }
        if cmd.contains("pwd") {
            return "/home/ubuntu".to_string();
        }
        if cmd.starts_with("ls") {
            return "Desktop  documents  notes.txt".to_string();
        }
        if cmd.contains("cat /etc/passwd") {
            return "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash"
                .to_string();
        }
        if cmd.contains("ifconfig") || cmd.contains("ip a") {
            return "eth0: inet 10.255.0.50/24".to_string();
        }
        format!("bash: {command}: command not found")
    }

    pub fn initial_banner(&self) -> Vec<u8> {
        b"\r\nUbuntu 22.04.5 LTS (honey-jumpbox)\r\nhoney-jumpbox login: ".to_vec()
    }

    pub fn prompt_suffix(&self) -> Vec<u8> {
        if self.authenticated {
            let user = self.username.as_deref().unwrap_or("ubuntu");
            format!("\r\n{user}@honey-jumpbox:~$ ").into_bytes()
        } else {
            Vec::new()
        }
    }
}

/// Per-connection shell state keyed by `(remote_ip, remote_port, local_port)`.
#[derive(Default)]
pub struct MockShellSessionStore {
    inner: Mutex<HashMap<String, BoundedMockShell>>,
}

impl MockShellSessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn key(remote_ip: &str, remote_port: u16, local_port: u16) -> String {
        format!("{remote_ip}:{remote_port}:{local_port}")
    }

    pub fn with_session<R>(
        &self,
        remote_ip: &str,
        remote_port: u16,
        local_port: u16,
        f: impl FnOnce(&mut BoundedMockShell) -> R,
    ) -> R {
        let key = Self::key(remote_ip, remote_port, local_port);
        let mut map = self.inner.lock();
        if map.len() >= MAX_MOCK_SESSIONS && !map.contains_key(&key) {
            if let Some(old) = map.keys().next().cloned() {
                map.remove(&old);
            }
        }
        let session = map.entry(key).or_insert_with(BoundedMockShell::new);
        f(session)
    }

    pub fn remove_session(&self, remote_ip: &str, remote_port: u16, local_port: u16) {
        let key = Self::key(remote_ip, remote_port, local_port);
        self.inner.lock().remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_then_whoami_is_deterministic() {
        let mut shell = BoundedMockShell::new();
        let (r, _) = shell.handle_line("ubuntu");
        assert!(String::from_utf8_lossy(&r).contains("Password"));
        let (r, _) = shell.handle_line("letmein");
        assert!(String::from_utf8_lossy(&r).contains("honey-jumpbox"));
        let (out, _) = shell.handle_line("whoami");
        assert_eq!(String::from_utf8_lossy(&out).trim(), "ubuntu");
    }
}