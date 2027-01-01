//! Test helper for `run_with_secret`: does what its first argument says with
//! whatever arrives on standard input. See `tests/run_with_secret.rs`.

use std::{
    io::{Read, Write},
    process::Command,
    thread,
    time::Duration,
};

fn input() -> Vec<u8> {
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes).unwrap();
    bytes
}

/// The first line of standard input, as a program reading a password would.
fn password() -> Vec<u8> {
    let mut bytes = input();
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    bytes
}

fn both(bytes: &[u8]) {
    let mut out = std::io::stdout();
    out.write_all(bytes).unwrap();
    out.flush().unwrap();
    let mut err = std::io::stderr();
    err.write_all(bytes).unwrap();
    err.flush().unwrap();
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).cloned().unwrap_or_default();
    let number = |i: usize| arg(i).parse::<usize>().unwrap();
    match arg(0).as_str() {
        // Records everything the program was given.
        "report" => {
            let report = serde_json::json!({
                "stdin": input(),
                "args": args,
                "env": std::env::vars_os()
                    .map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.to_string_lossy()))
                    .collect::<Vec<_>>(),
                "cwd": std::env::current_dir().unwrap(),
                "exe": std::env::current_exe().unwrap(),
            });
            std::fs::write(arg(1), serde_json::to_vec(&report).unwrap()).unwrap();
        }
        "echo" => {
            let password = password();
            both(b"plain[");
            both(&password);
            both(b"] twice[");
            both(&password);
            both(&password);
            both(b"] split[");
            let (a, b) = password.split_at(password.len() / 2);
            both(a);
            thread::sleep(Duration::from_millis(300));
            both(b);
            both(b"]");
        }
        // Ordinary output on both streams with the password on just one.
        "leak" => {
            let password = password();
            both(b"harmless-before\n");
            match arg(1).as_str() {
                "stdout" => std::io::stdout().write_all(&password).unwrap(),
                _ => std::io::stderr().write_all(&password).unwrap(),
            }
            both(b"\nharmless-after");
            std::io::stdout().flush().unwrap();
            std::process::exit(number(2) as i32);
        }
        // Puts the password at a chosen offset.
        "pad" => {
            let password = password();
            let mut text = vec![b'.'; number(1)];
            text.extend(&password);
            text.extend([b'.'; 200]);
            both(&text);
        }
        "flood" => {
            let chunk = [b'z'; 8192];
            for _ in 0..number(1).div_ceil(chunk.len()) {
                both(&chunk);
            }
        }
        "sleep" => {
            println!("started");
            thread::sleep(Duration::from_secs(number(1) as u64));
            if let Some(marker) = args.get(2) {
                std::fs::write(marker, "finished").unwrap();
            }
        }
        "mark" => std::fs::write(arg(1), "ran").unwrap(),
        "exit" => std::process::exit(number(1) as i32),
        "ignore" => {}
        // Leaves a child behind that holds the output pipes open.
        "orphan" => {
            #[allow(clippy::zombie_processes, reason = "leaving it running is the point")]
            Command::new(std::env::current_exe().unwrap())
                .args(["sleep", &arg(1)])
                .spawn()
                .unwrap();
            println!("parent done");
        }
        _ => println!("PLANTED-PROGRAM-RAN"),
    }
}
