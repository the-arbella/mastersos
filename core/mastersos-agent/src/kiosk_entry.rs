//! `mastersos-agent kiosk-entry serve`: the kiosk entry code (docs/specs/2026-12-06-kiosk-entry-code-design.md).
//!
//! A kiosk app's inject script calls `mastersos.entryCode()`; the request travels relay.js → the platform extension →
//! the exam extension → the exit host (`mastersos-kiosk exit-host`, `{"cmd":"entry_code"}`, as the kiosk account) →
//! [`SOCKET_PATH`], where this root service answers it. One connection per request (`Accept=yes`): the connection is
//! the request, nothing is read from it; the answer is one line, `{"entry_code":"…"}` or `{"entry_code":null}`.
//!
//! Gates, all before the server is asked:
//! - who is asking comes from the peer credentials only, through the Get help host's rules
//!   ([`crate::support::identity::identify`]): it must be a kiosk app's account (`kiosk:<id>`);
//! - once per login session: the account's one logind session (`loginctl show-user <name> -p Sessions`: a kiosk
//!   account has exactly one; anything else is refused) is marked in [`ISSUED_DIR`] (an empty file named after the
//!   session, created exclusively) before the server is asked, so a second request in the same session, or a
//!   concurrent one, gets null. Session ids are not reused within a boot and `/run` starts empty.
//!
//! Then `POST <device API>/kiosk-entry` ([`crate::fetch::Fetcher::kiosk_entry`]). The code exists only in memory and on
//! the socket: it is never written to a file or a log. Each request leaves one log line (to the journal) that says
//! for which app a code was handed over or why not, without the code.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::json;

use crate::fetch::{DeviceCred, EntryCode, Fetcher, KioskEntry};
use crate::runner::{run_ok, Cmd, RealRunner, Runner};
use crate::support::identity::{identify, session_id_ok, Peer, SystemWho, Who};

/// The socket the exit host connects to (`mastersos-kiosk-entry.socket`, its own 0755 directory).
pub const SOCKET_PATH: &str = "/run/mastersos-kiosk-entry/entry.sock";
/// One empty file per login session a code was asked for (the unit's `RuntimeDirectory`, root 0700, preserved).
pub const ISSUED_DIR: &str = "/run/mastersos-kiosk-entry-issued";
/// The longest answer line: the JSON around a 43-character code.
pub const MAX_ANSWER: u64 = 128;
const LOGINCTL_TIMEOUT: Duration = Duration::from_secs(5);
/// The exit host waits this long for the answer: the server call has 30 s (the short calls' timeout) plus the lookups.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(45);

/// Why no code is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotKiosk,
    NoSession,
    AlreadyAsked,
    MarkFailed,
}

impl Refusal {
    fn why(self) -> &'static str {
        match self {
            Refusal::NotKiosk => "the caller is not a kiosk app's account",
            Refusal::NoSession => "the account does not have exactly one login session",
            Refusal::AlreadyAsked => "this login session has already asked",
            Refusal::MarkFailed => "the session could not be marked",
        }
    }
}

/// A request that passed the gates: the app and the login session, now marked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    pub app: String,
    pub session: String,
}

/// The gates of the module comment. `sessions(name)` is the account's logind sessions (`loginctl ... -p Sessions`'
/// value, ids separated by spaces).
pub fn admit(
    peer: &Peer,
    who: &dyn Who,
    sessions: &dyn Fn(&str) -> Option<String>,
    issued: &Path,
) -> std::result::Result<Admitted, Refusal> {
    let id = identify(peer, who);
    let app = id
        .session
        .strip_prefix("kiosk:")
        .ok_or(Refusal::NotKiosk)?
        .to_string();
    let name = who
        .account(peer.uid)
        .map(|a| a.name)
        .ok_or(Refusal::NotKiosk)?;
    let list = sessions(&name).ok_or(Refusal::NoSession)?;
    let ids: Vec<&str> = list.split_whitespace().collect();
    let [session] = ids.as_slice() else {
        return Err(Refusal::NoSession);
    };
    if !session_id_ok(session) {
        return Err(Refusal::NoSession);
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(issued.join(session))
    {
        Ok(_) => Ok(Admitted {
            app,
            session: session.to_string(),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Refusal::AlreadyAsked),
        Err(_) => Err(Refusal::MarkFailed),
    }
}

/// The answer line.
pub fn answer_line(code: Option<&EntryCode>) -> Vec<u8> {
    let mut v = json!({ "entry_code": code.map(EntryCode::expose) })
        .to_string()
        .into_bytes();
    v.push(b'\n');
    v
}

/// Reads an answer line (at most [`MAX_ANSWER`] bytes): the code, or `None` for null or anything malformed.
pub fn read_answer(r: &mut dyn Read) -> Option<EntryCode> {
    let mut line = Vec::new();
    std::io::BufReader::new(r.take(MAX_ANSWER))
        .read_until(b'\n', &mut line)
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&line).ok()?;
    let m = v.as_object().filter(|m| m.len() == 1)?;
    EntryCode::parse(m.get("entry_code")?.as_str()?)
}

/// The exit host's side: connect to `socket`, read the answer. `None` when there is no code or no answer within
/// [`REQUEST_TIMEOUT`].
pub fn request(socket: &Path) -> Option<EntryCode> {
    let mut s = std::os::unix::net::UnixStream::connect(socket).ok()?;
    s.set_read_timeout(Some(REQUEST_TIMEOUT)).ok()?;
    read_answer(&mut s)
}

/// One request: the gates, then the server. Returns the line to answer; logs one line.
pub async fn handle(
    peer: &Peer,
    who: &dyn Who,
    sessions: &dyn Fn(&str) -> Option<String>,
    issued: &Path,
    ask: impl std::future::Future<Output = Result<KioskEntry>>,
) -> Vec<u8> {
    let a = match admit(peer, who, sessions, issued) {
        Ok(a) => a,
        Err(r) => {
            log::warn!("kiosk entry: no code for uid {}: {}", peer.uid, r.why());
            return answer_line(None);
        }
    };
    match ask.await {
        Ok(KioskEntry::Code(c)) => {
            log::info!(
                "kiosk entry: code handed to kiosk:{} (session {})",
                a.app,
                a.session
            );
            answer_line(Some(&c))
        }
        Ok(KioskEntry::NotAvailable) => {
            log::info!(
                "kiosk entry: kiosk:{}: the server has no kiosk entry for this laptop",
                a.app
            );
            answer_line(None)
        }
        Err(e) => {
            log::warn!(
                "kiosk entry: kiosk:{}: asking the server failed: {e:#}",
                a.app
            );
            answer_line(None)
        }
    }
}

fn logind_sessions(runner: &dyn Runner, name: &str) -> Option<String> {
    run_ok(
        runner,
        Cmd::new(
            "loginctl",
            &["show-user", name, "-p", "Sessions", "--value"],
        )
        .timeout(LOGINCTL_TIMEOUT),
    )
    .ok()
}

/// The server call with this Device's credential, as the upload drain makes it.
async fn ask_server(cfg: &crate::AgentConfig) -> Result<KioskEntry> {
    let (seed, state) = crate::state::load(&cfg.state_dir)?;
    let identity = crate::seedpart::load_identity(&cfg.seed_dir)
        .context("reading identity.json from the seed partition")?;
    let (Some(device_id), Some(id)) = (state.device_id, identity) else {
        anyhow::bail!("no device credential yet");
    };
    let cred = DeviceCred {
        device_id,
        secret: id.escrow_secret,
    };
    let fetcher = Fetcher::new(
        &seed,
        crate::token::effective(&cfg.state_dir, &cfg.seed_dir, &seed),
    );
    fetcher
        .kiosk_entry(&cred, crate::luks::image_is_lab(&cfg.root))
        .await
}

fn serve() -> Result<()> {
    use std::os::fd::AsFd;
    let fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .context("taking the connection")?;
    let std_stream = std::os::unix::net::UnixStream::from(fd);
    std_stream.set_nonblocking(true)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let stream = tokio::net::UnixStream::from_std(std_stream)?;
        let cred = stream.peer_cred().context("reading the peer credentials")?;
        let peer = Peer {
            uid: cred.uid(),
            pid: cred.pid().and_then(|p| u32::try_from(p).ok()),
        };
        let runner: Arc<dyn Runner> = Arc::new(RealRunner);
        let who = SystemWho::new(runner.clone(), "/".into());
        let cfg = crate::AgentConfig::default();
        let line = handle(
            &peer,
            &who,
            &|n: &str| logind_sessions(runner.as_ref(), n),
            Path::new(ISSUED_DIR),
            ask_server(&cfg),
        )
        .await;
        let mut std_stream = stream.into_std()?;
        std_stream.set_nonblocking(false)?;
        std_stream.write_all(&line)?;
        Ok::<(), anyhow::Error>(())
    })
}

/// `mastersos-agent kiosk-entry serve`.
pub fn main(mut args: impl Iterator<Item = std::ffi::OsString>) -> ExitCode {
    match (args.next().as_ref().and_then(|s| s.to_str()), args.next()) {
        (Some("serve"), None) => match serve() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("Error: {e:#}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("usage: mastersos-agent kiosk-entry serve");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests;
