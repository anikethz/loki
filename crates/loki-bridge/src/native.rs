//! The browser's native messaging host: forwards the few requests autofill
//! needs, one reply each.

use std::{
    io::{self, Read, Write},
    sync::mpsc::{Receiver, SyncSender, sync_channel},
    thread,
};

use loki_core::{
    paths,
    protocol::{ClientKind, ErrorCode, Request, Response, read_message, write_message},
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::app;

/// Set when the browser closes the port.
static INPUT: app::Input = app::Input::new();

/// True if `argument`, as passed by the browser, is Loki's own extension.
pub fn is_our_extension(argument: &str) -> bool {
    argument == format!("chrome-extension://{}/", paths::EXTENSION_ID)
}

pub fn run() -> anyhow::Result<()> {
    // Input is read on its own thread, so that the browser closing the port is
    // seen while a request waits at a prompt.
    let (send, receive) = sync_channel(16);
    thread::spawn(move || forward(io::stdin().lock(), send));
    serve(
        &mut Chunks::new(receive),
        &mut io::stdout().lock(),
        |request| app::call(ClientKind::Browser, "Browser", request, &|| INPUT.gone()),
    )?;
    Ok(())
}

/// Passes on what `input` gives until it ends. Messages can hold the token.
fn forward(mut input: impl Read, send: SyncSender<Zeroizing<Vec<u8>>>) {
    let mut chunk = Zeroizing::new([0u8; 8 * 1024]);
    loop {
        match input.read(chunk.as_mut_slice()) {
            Ok(0) => break,
            Ok(read) => {
                if send.send(Zeroizing::new(chunk[..read].to_vec())).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    INPUT.closed();
}

/// Reads the chunks `forward` sends; ends when it does.
struct Chunks {
    receive: Receiver<Zeroizing<Vec<u8>>>,
    chunk: Zeroizing<Vec<u8>>,
    at: usize,
}

impl Chunks {
    fn new(receive: Receiver<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            receive,
            chunk: Zeroizing::new(Vec::new()),
            at: 0,
        }
    }
}

impl Read for Chunks {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.at == self.chunk.len() {
            let Ok(next) = self.receive.recv() else {
                return Ok(0);
            };
            self.chunk = next;
            self.at = 0;
        }
        let read = buffer.len().min(self.chunk.len() - self.at);
        buffer[..read].copy_from_slice(&self.chunk[self.at..self.at + read]);
        self.at += read;
        Ok(read)
    }
}

fn error(code: ErrorCode, message: impl Into<String>) -> Response {
    Response::Error {
        code,
        message: message.into(),
    }
}

/// Answers requests until the browser closes the port.
fn serve(
    input: &mut impl Read,
    output: &mut impl Write,
    mut call: impl FnMut(&Request) -> io::Result<Response>,
) -> io::Result<()> {
    while let Some(message) = read_message::<Value>(input)? {
        // Parse errors are not quoted back: they can contain the token.
        let response = match serde_json::from_value::<Request>(message) {
            Ok(
                request @ (Request::Status
                | Request::ShowWindow
                | Request::BrowserPair { .. }
                | Request::BrowserLogins { .. }
                | Request::BrowserFill { .. }
                | Request::BrowserCheck { .. }
                | Request::BrowserSave { .. }),
            ) => call(&request).unwrap_or_else(|e| error(ErrorCode::Internal, e.to_string())),
            _ => error(ErrorCode::Invalid, "the browser cannot make that request"),
        };
        write_message(output, &response)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_extension_is_accepted() {
        let ours = format!("chrome-extension://{}/", paths::EXTENSION_ID);
        assert!(is_our_extension(&ours));
        assert!(!is_our_extension(&ours[..ours.len() - 1]));
        assert!(!is_our_extension("chrome-extension://abcdefgh/"));
    }

    #[test]
    fn forwards_only_browser_requests() {
        let mut input = Vec::new();
        for message in [
            serde_json::json!({"type": "status"}),
            serde_json::json!({"type": "get_password", "id": uuid::Uuid::nil()}),
            serde_json::json!({"type": "hello", "client": "mcp", "name": "x"}),
            serde_json::json!({"type": "resolve", "id": 1}),
            serde_json::json!(5),
            serde_json::json!({"type": "show_window"}),
        ] {
            write_message(&mut input, &message).unwrap();
        }
        let mut output = Vec::new();
        let mut forwarded = 0;
        serve(&mut input.as_slice(), &mut output, |_| {
            forwarded += 1;
            Ok(Response::Ok)
        })
        .unwrap();
        assert_eq!(forwarded, 2);

        let mut replies = output.as_slice();
        let mut kinds = Vec::new();
        while let Some(reply) = read_message::<Response>(&mut replies).unwrap() {
            kinds.push(matches!(reply, Response::Ok));
        }
        assert_eq!(kinds, [true, false, false, false, false, true]);
    }

    #[test]
    fn the_pairing_code_is_forwarded() {
        let mut input = Vec::new();
        let message = serde_json::json!({"type": "browser_pair", "name": "B", "code": "123456"});
        write_message(&mut input, &message).unwrap();
        let mut code = String::new();
        serve(&mut input.as_slice(), &mut Vec::new(), |request| {
            if let Request::BrowserPair { code: given, .. } = request {
                code.clone_from(given);
            }
            Ok(Response::Ok)
        })
        .unwrap();
        assert_eq!(code, "123456");
    }
}
