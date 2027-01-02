//! Rust Brain port — transport, framing, typed dispatch, the Python tool-worker
//! IPC seam, and the start-up OS singleton dance.
//!
//! Milestones so far:
//!   1. transport + framing (codec.rs) + typed `Event` dispatch (event.rs);
//!   2. tool events forwarded to a long-lived Python worker (worker.rs ->
//!      worker.py) over the same codec; the brain is a transparent proxy for
//!      the tool-execution half (tools stay in Python);
//!   3. real registry + shared `tool_exec.py` execution core + `demo.sleep`
//!      ceiling/kill path in the worker (worker.py);
//!   4. the OS singleton dance (singleton.rs): flock guard, stale-socket probe,
//!      per-lane umask/permissions, unlink-on-exit — ported from
//!      listeners/thebrain.py start_brain(), with SIGTERM/SIGINT routed to a
//!      graceful shutdown so the cleanup actually runs.
//!
//! Still in Python (by design): tool execution, the registry + per-session
//! isolation, the scope gate, and the execution tracker / kill switch — all in
//! the worker, next to where the threads and child processes actually live.

mod codec;
mod event;
mod singleton;
mod worker;

use bytes::Bytes;
use codec::brain_codec;
use event::{Event, ParseError};
use futures::{SinkExt, StreamExt};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio_util::codec::Framed;

/// Maximum concurrent client handler tasks spawned by `accept_loop`.
const MAX_CONCURRENT_CONNECTIONS: usize = 256;
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(250);

/// Default client frame read timeout (matches `BRAIN_READ_TIMEOUT` in thebrain.py).
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(30);

fn parse_read_timeout(raw: Option<&str>) -> Option<Duration> {
    let Some(raw) = raw else {
        return Some(DEFAULT_READ_TIMEOUT);
    };
    let Ok(secs) = raw.trim().parse::<f64>() else {
        return Some(DEFAULT_READ_TIMEOUT);
    };
    if !secs.is_finite() {
        return Some(DEFAULT_READ_TIMEOUT);
    }
    if secs <= 0.0 {
        return None;
    }
    Duration::try_from_secs_f64(secs)
        .ok()
        .or(Some(DEFAULT_READ_TIMEOUT))
}

fn read_timeout() -> Option<Duration> {
    let raw = std::env::var_os("BRAIN_READ_TIMEOUT");
    parse_read_timeout(raw.as_deref().and_then(|s| s.to_str()))
}

/// Client-facing socket: `$BRAIN_SOCKET`, else `./run/brain.sock`. Mirrors
/// `brain_socket_path()` in the Python tree so clients reach the same inode.
fn socket_path() -> PathBuf {
    std::env::var_os("BRAIN_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("run/brain.sock"))
}

/// Backend worker socket: `$BRAIN_WORKER_SOCKET`, else `./run/brain-worker.sock`.
fn worker_socket_path() -> PathBuf {
    std::env::var_os("BRAIN_WORKER_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("run/brain-worker.sock"))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let path = socket_path();
    let worker_path = worker_socket_path();

    // Singleton guard + stale-socket handling + lane-correct bind, all in one.
    // `_guard` MUST stay in scope for the whole run: dropping it releases the
    // flock and unlinks our socket.
    let (listener, _guard) = singleton::acquire_and_bind(&path)?;
    eprintln!("[rust-brain] listening on {}", path.display());
    eprintln!("[rust-brain] tool worker at {}", worker_path.display());

    // Accept loop vs. shutdown signal. On SIGTERM/SIGINT we break out so main
    // returns, `_guard` drops, and its Drop unlinks the socket + releases the
    // lock — the Rust analog of thebrain.py routing both signals through task
    // cancellation so its `finally` cleanup runs. (A bare process exit on an
    // unhandled signal would skip Drop and leak the socket file.)
    tokio::select! {
        _ = accept_loop(listener, worker_path) => {}
        _ = shutdown_signal() => {
            eprintln!("[rust-brain] shutdown signal received; cleaning up");
        }
    }
    Ok(())
}

/// Accept connections forever, bounded by `MAX_CONCURRENT_CONNECTIONS` on the
/// multi-thread runtime — where real (non-GIL-serialized) parallelism lives.
async fn accept_loop(listener: UnixListener, worker_path: PathBuf) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let mut backoff = ACCEPT_BACKOFF_INITIAL;
    loop {
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        match listener.accept().await {
            Ok((stream, _addr)) => {
                backoff = ACCEPT_BACKOFF_INITIAL;
                let worker_path = worker_path.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = handle_client(stream, worker_path).await {
                        eprintln!("[rust-brain] connection error: {e}");
                    }
                });
            }
            Err(e) => {
                drop(permit);
                eprintln!("[rust-brain] accept failed: {e}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
            }
        }
    }
}

/// Resolve when the process is asked to terminate (SIGTERM, what bootstrap.stop()
/// sends) or interrupted (SIGINT / Ctrl-C).
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    let mut intr = signal(SignalKind::interrupt()).expect("install SIGINT handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = intr.recv() => {}
    }
}

/// One request per connection: read a single frame, dispatch, write one frame,
/// then drop the stream (close). Mirrors `handle_client` in thebrain.py.
async fn handle_client(stream: UnixStream, worker_path: PathBuf) -> std::io::Result<()> {
    let mut framed = Framed::new(stream, brain_codec());

    let next_frame = match read_timeout() {
        Some(timeout) => match tokio::time::timeout(timeout, framed.next()).await {
            Ok(res) => res,
            Err(_) => {
                eprintln!("[rust-brain] dropped connection: read timeout after {timeout:?}");
                return Ok(());
            }
        },
        None => framed.next().await,
    };

    let frame = match next_frame {
        Some(Ok(bytes)) => bytes,
        Some(Err(e)) => {
            eprintln!("[rust-brain] dropped connection: {e}");
            return Ok(());
        }
        None => return Ok(()),
    };

    let response = match std::str::from_utf8(&frame) {
        Ok(message) => dispatch(message, &worker_path).await,
        Err(_) => "Error: non-UTF8 payload".to_string(),
    };

    framed.send(Bytes::from(response)).await?;
    Ok(())
}

/// Parse, then exhaustively match to ROUTE the event. Tool events go to the
/// Python worker; everything else is handled (or rejected) here on the brain.
async fn dispatch(message: &str, worker_path: &Path) -> String {
    let event = match Event::parse(message) {
        Ok(ev) => ev,
        Err(ParseError::Malformed(_)) => return "Error: Malformed event".to_string(),
    };

    match event {
        // Tool events execute in Python. Forward the ORIGINAL validated message
        // verbatim (no re-serialization) and relay the worker's reply.
        ev @ (Event::ScanTools { .. } | Event::CallTool { .. }) => {
            match worker::forward(worker_path, message).await {
                Ok(reply) => reply,
                Err(e) => worker_unreachable_reply(&ev, &e),
            }
        }

        // Handler-table / control-plane events: not yet implemented in Rust.
        // Return a static error without reflecting untrusted input.
        Event::Other { .. } => "Error: Unsupported event type".to_string(),
    }
}

/// Escape a string as a JSON string literal (RFC 8259), including quotes.
fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Reply when the worker can't be reached, in the shape the client expects for
/// that event type: a JSON error envelope for CALL_TOOL (clients `json.loads`
/// it), a plain `ERROR:` string for SCAN_TOOLS.
fn worker_unreachable_reply(event: &Event, err: &std::io::Error) -> String {
    let detail = format!("brain worker unreachable: {err}");
    match event {
        Event::CallTool { tool_id, .. } => format!(
            "{{\"status\":\"error\",\"tool_id\":{},\"error\":{}}}",
            json_quote(tool_id),
            json_quote(&detail)
        ),
        _ => format!("ERROR: {detail}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_quote_escapes_control_chars_quotes_and_backslashes() {
        assert_eq!(json_quote("a\"b\\c\n\r\t\u{07}\u{1b}"), "\"a\\\"b\\\\c\\n\\r\\t\\u0007\\u001b\"");
        assert_eq!(json_quote("it's ok"), "\"it's ok\"");
        assert_eq!(json_quote("héllo"), "\"héllo\"");
    }

    #[test]
    fn worker_unreachable_reply_produces_valid_json_escaping() {
        let ev = Event::CallTool {
            session_id: 1,
            tool_id: "bad\"tool\\id\n\u{07}\u{1b}'x".into(),
            args: None,
        };
        let err = std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "path \"a\\b\"\nline2\u{00}",
        );
        let reply = worker_unreachable_reply(&ev, &err);
        assert!(reply.contains("\"tool_id\":\"bad\\\"tool\\\\id\\n\\u0007\\u001b'x\""));
        assert!(reply.contains("\"error\":\"brain worker unreachable: path \\\"a\\\\b\\\"\\nline2\\u0000\""));
    }

    #[test]
    fn parse_read_timeout_handles_edge_values() {
        assert_eq!(parse_read_timeout(None), Some(DEFAULT_READ_TIMEOUT));
        assert_eq!(parse_read_timeout(Some("12.5")), Some(Duration::from_secs_f64(12.5)));
        assert_eq!(parse_read_timeout(Some("0")), None);
        assert_eq!(parse_read_timeout(Some("-1")), None);
        assert_eq!(parse_read_timeout(Some("inf")), Some(DEFAULT_READ_TIMEOUT));
        assert_eq!(parse_read_timeout(Some("NaN")), Some(DEFAULT_READ_TIMEOUT));
        assert_eq!(parse_read_timeout(Some("1e308")), Some(DEFAULT_READ_TIMEOUT));
        assert_eq!(parse_read_timeout(Some("abc")), Some(DEFAULT_READ_TIMEOUT));
    }

    #[tokio::test]
    async fn dispatch_other_does_not_reflect_untrusted_input() {
        let reply = dispatch(
            "EVIL_TYPE|7|<script>secret-payload</script>",
            Path::new("/nonexistent/worker.sock"),
        )
        .await;
        assert_eq!(reply, "Error: Unsupported event type");
        assert!(!reply.contains("EVIL_TYPE"));
        assert!(!reply.contains("secret-payload"));
    }
}
