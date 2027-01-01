//! A minimal MCP client driving the real `loki-bridge mcp` over stdio.

#![allow(dead_code)]

use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, channel},
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

pub const CLIENT_NAME: &str = "tester-agent";

pub struct Mcp {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    next_id: u64,
    /// Everything the bridge wrote to stdout and stderr.
    stdout: Vec<String>,
    stderr: Arc<Mutex<String>>,
}

pub struct Reply(pub Value);

impl Reply {
    pub fn ok(&self) -> bool {
        self.0.get("error").is_none() && self.0["result"]["isError"] != true
    }

    pub fn text(&self) -> String {
        self.0.to_string()
    }

    fn lower(&self) -> String {
        self.text().to_lowercase()
    }

    #[track_caller]
    pub fn assert_ok(&self) -> &Self {
        assert!(self.ok(), "expected success, got {}", self.0);
        self
    }

    #[track_caller]
    fn assert_error_saying(&self, words: &[&str]) -> &Self {
        assert!(!self.ok(), "expected a failure, got {}", self.0);
        let text = self.lower();
        assert!(
            words.iter().any(|w| text.contains(w)),
            "expected one of {words:?} in {}",
            self.0
        );
        self
    }

    #[track_caller]
    pub fn assert_failed(&self) -> &Self {
        assert!(!self.ok(), "expected a failure, got {}", self.0);
        self
    }

    #[track_caller]
    pub fn assert_locked(&self) -> &Self {
        self.assert_error_saying(&["locked"])
    }

    #[track_caller]
    pub fn assert_denied(&self) -> &Self {
        self.assert_error_saying(&["denied", "deny", "declined", "not approved", "rejected"])
    }

    #[track_caller]
    pub fn assert_timed_out(&self) -> &Self {
        self.assert_error_saying(&["timed out", "timed_out", "timeout"])
    }
}

impl Mcp {
    pub fn start() -> Mcp {
        let mut child = Command::new(env!("CARGO_BIN_EXE_loki-bridge"))
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("could not start loki-bridge");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut stderr_pipe = child.stderr.take().unwrap();
        let (send, lines) = channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = stderr.clone();
        thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stderr_pipe.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                sink.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        });
        let mut mcp = Mcp {
            child,
            stdin,
            lines,
            next_id: 1,
            stdout: Vec::new(),
            stderr,
        };
        let init = mcp.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": CLIENT_NAME, "version": "1.0" }
            }),
        );
        assert!(
            init.0.get("result").is_some(),
            "initialize failed: {}",
            init.0
        );
        mcp.write(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        mcp
    }

    fn write(&mut self, message: &Value) {
        writeln!(self.stdin, "{message}").expect("bridge closed its input");
        self.stdin.flush().unwrap();
    }

    #[track_caller]
    pub fn request(&mut self, method: &str, params: Value) -> Reply {
        let id = self.next_id;
        self.next_id += 1;
        self.write(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let deadline = Instant::now() + Duration::from_secs(100);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self.lines.recv_timeout(left).unwrap_or_else(|e| {
                panic!(
                    "no reply to {method} ({e}); stderr: {}",
                    self.stderr.lock().unwrap()
                )
            });
            self.stdout.push(line.clone());
            let message: Value = serde_json::from_str(&line)
                .unwrap_or_else(|_| panic!("non-JSON on stdout: {line:?}"));
            if message["id"] == id && message.get("method").is_none() {
                return Reply(message);
            }
        }
    }

    /// Calls a tool without waiting for the answer.
    pub fn send_tool(&mut self, name: &str, arguments: Value) {
        let id = self.next_id;
        self.next_id += 1;
        self.write(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                           "params": {"name": name, "arguments": arguments}}));
    }

    #[track_caller]
    pub fn tool(&mut self, name: &str, arguments: Value) -> Reply {
        self.request("tools/call", json!({"name": name, "arguments": arguments}))
    }

    /// Everything the client has seen, including diagnostics.
    pub fn transcript(&self) -> String {
        thread::sleep(Duration::from_millis(50));
        format!(
            "{}\n{}",
            self.stdout.join("\n"),
            self.stderr.lock().unwrap()
        )
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
