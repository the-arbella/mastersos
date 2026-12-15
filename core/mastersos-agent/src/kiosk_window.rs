//! A kiosk app opened from the desktop as the signed-in person (design docs/specs/2026-12-14-signed-in-kiosk-window-design.md,
//! "How"; model `kiosk_window/spec/KioskWindow.tla`).
//!
//! `serve` answers one request on `/run/mastersos-kiosk-window/open.sock` (root, one process per connection): the request
//! is an app id and nothing else; the person is the peer's uid (`SO_PEERCRED`). It refuses unless the id is a signed_in
//! app whose policy is in place, the uid is a school account and that account has a live local wayland session on seat0,
//! found by the uid (fact 18: a process started from the desktop is in no session). Then it looks at the unit
//! `mastersos-kiosk-window-<id>-<uid>.service` (the model's `units`):
//!
//! | systemd `ActiveState` | [`UnitState`] | model `st` | serve |
//! |---|---|---|---|
//! | `activating` | `Starting` | `preparing` | "open" |
//! | `active`, `reloading`, `refreshing` | `Running` | `ready`, `running` | "open" |
//! | `deactivating` | `Stopping` | `stopping` | waits ([`POLL`]), at most [`STOPPING_WAIT`], then "busy" |
//! | anything else (`inactive`, `failed`) | `Absent` | no unit | starts it |
//!
//! A refused start (a request at the same moment holds the name, fact 16; the session is ending, fact 19) is looked at
//! again after [`POLL`], within the same [`STOPPING_WAIT`]. The unit runs as the peer's uid, bound to the session's scope,
//! without the session bus (fact 11), with the app's policy directory bound over Chrome's managed one and a profile of its
//! own in the person's runtime directory, prepared by `mastersos-kiosk window-prepare` and removed after.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use anyhow::{Context, Result};
use mastersos_bundle::kiosk;

use mastersos_bundle::diag::SupportUserKind;

use crate::kiosk_session::{browser_argv, read_launch};
use crate::runner::{run_ok, Cmd, RealRunner, Runner};
use crate::signin_handoff::cookies;
use crate::signin_handoff::import::COOKIES_FILE;
use crate::support::identity::{identify, Peer, SystemWho};
use crate::system::desktop::{CHROME_PROFILE, CHROME_USER_DATA};
use crate::system::kiosk::{Launch, NS_POLYDIR, POLICIES_DIR, POLICY_FILE, PUBLIC_DIR};

/// How long serve waits for a stopping window before it answers "busy".
pub const STOPPING_WAIT: Duration = Duration::from_secs(10);
/// How often it looks again meanwhile.
pub const POLL: Duration = Duration::from_millis(200);
/// The longest request: an app id is at most 31 bytes, plus the newline.
const MAX_REQUEST: usize = 64;
pub const UNIT_PREFIX: &str = "mastersos-kiosk-window-";
/// Under `$XDG_RUNTIME_DIR`: one profile per app.
pub const PROFILE_DIR: &str = "mastersos-kiosk";
const KIOSK_BIN: &str = "/usr/bin/mastersos-kiosk";
const CMD_TIMEOUT: Duration = Duration::from_secs(10);

/// What serve answers, one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A window was started.
    Started,
    /// The person's window of this app is there already.
    Open,
    /// The window is still stopping, or the start kept being refused.
    Busy,
    Refused(String),
}

impl Answer {
    pub fn line(&self) -> String {
        match self {
            Answer::Started => "started\n".into(),
            Answer::Open => "open\n".into(),
            Answer::Busy => "busy\n".into(),
            Answer::Refused(why) => format!("refused {}\n", why.replace(['\n', '\r'], " ")),
        }
    }
}

/// A window unit as serve sees it (the table in the module comment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitState {
    Absent,
    Starting,
    Running,
    Stopping,
}

impl UnitState {
    /// From systemd's `ActiveState`.
    pub fn from_active_state(s: &str) -> UnitState {
        match s {
            "active" | "reloading" | "refreshing" => UnitState::Running,
            "activating" => UnitState::Starting,
            "deactivating" => UnitState::Stopping,
            _ => UnitState::Absent,
        }
    }
}

/// A school account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub name: String,
    pub home: PathBuf,
}

/// A logind session, as `loginctl show-session` tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub seat: String,
    /// `Type`.
    pub kind: String,
    pub class: String,
    pub state: String,
    pub remote: bool,
}

impl Session {
    /// The person's live local graphical session on seat0.
    fn live(&self) -> bool {
        self.seat == "seat0"
            && self.kind == "wayland"
            && self.class == "user"
            && matches!(self.state.as_str(), "active" | "online")
            && !self.remote
    }
}

/// What serve asks the system; tests use a fake.
pub trait World {
    /// The launch description the kiosk step wrote for `id`, when it is there and readable.
    fn launch(&self, id: &str) -> Option<Launch>;
    /// The app's policy directory holds its policy.
    fn policy_ready(&self, id: &str) -> bool;
    /// `uid` as a school account (`support::identity`'s `sso`); `None` for anyone else.
    fn school_person(&self, uid: u32) -> Option<Person>;
    /// logind's graphical session of `uid` (`show-user -p Display`).
    fn display_session(&self, uid: u32) -> Option<Session>;
    /// The compositor's socket name in `/run/user/<uid>`.
    fn wayland_display(&self, uid: u32) -> Option<String>;
    fn unit_state(&self, unit: &str) -> UnitState;
    /// Runs `argv` (`systemd-run`); true when it exits 0.
    fn start(&self, argv: &[String]) -> bool;
    /// Time since serve began.
    fn elapsed(&self) -> Duration;
    fn sleep(&self, d: Duration);
}

/// The request: one app id, optionally ended by a newline, nothing else.
pub fn parse_request(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() > MAX_REQUEST {
        return Err("request too long".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "request is not UTF-8".to_string())?;
    let id = text.strip_suffix('\n').unwrap_or(text);
    kiosk::check_id(id).map_err(|e| e.message)?;
    Ok(id.to_string())
}

/// `mastersos-kiosk-window-<id>-<uid>.service`: one per app and person.
pub fn unit_name(id: &str, uid: u32) -> String {
    format!("{UNIT_PREFIX}{id}-{uid}.service")
}

/// The window's profile: `/run/user/<uid>/mastersos-kiosk/<id>`.
pub fn profile_dir(uid: u32, id: &str) -> PathBuf {
    Path::new("/run/user")
        .join(uid.to_string())
        .join(PROFILE_DIR)
        .join(id)
}

/// `systemd-run` for the window of `launch` as `uid` in `session`.
fn unit_argv(
    launch: &Launch,
    uid: u32,
    person: &Person,
    session: &Session,
    wayland: &str,
) -> Vec<String> {
    let id = &launch.id;
    let profile = profile_dir(uid, id);
    let scope = format!("session-{}.scope", session.id);
    let mut v: Vec<String> = vec![
        "systemd-run".into(),
        "--collect".into(),
        "--quiet".into(),
        format!("--unit={}", unit_name(id, uid)),
        format!(
            "--description=Arbella OS: {} as {}",
            launch.name, person.name
        ),
        format!("--property=User={uid}"),
        format!("--property=BindsTo={scope}"),
        format!("--property=After={scope}"),
        format!("--property=BindReadOnlyPaths=/{PUBLIC_DIR}/{id}/{POLICIES_DIR}:{NS_POLYDIR}"),
        format!("--setenv=XDG_RUNTIME_DIR=/run/user/{uid}"),
        format!("--setenv=WAYLAND_DISPLAY={wayland}"),
        format!("--setenv=HOME={}", person.home.display()),
        format!("--property=ExecStartPre={KIOSK_BIN} window-prepare {id}"),
        format!(
            "--property=ExecStopPost=/usr/bin/rm -rf {}",
            profile.display()
        ),
        "--".into(),
    ];
    v.extend(browser_argv(
        launch,
        &profile,
        &["--ozone-platform=wayland"],
    ));
    v
}

/// One request from `uid` (the module comment).
pub fn serve(uid: u32, request: &[u8], w: &dyn World) -> Answer {
    let refuse = |why: &str| Answer::Refused(why.to_string());
    let id = match parse_request(request) {
        Ok(id) => id,
        Err(why) => return Answer::Refused(why),
    };
    let Some(launch) = w.launch(&id).filter(|l| l.signed_in) else {
        return refuse("not a signed-in app on this device");
    };
    if !w.policy_ready(&id) {
        return refuse("the app is not ready");
    }
    let Some(person) = w.school_person(uid) else {
        return refuse("not a school account");
    };
    let Some(session) = w.display_session(uid).filter(Session::live) else {
        return refuse("no session on this screen");
    };
    let Some(wayland) = w.wayland_display(uid) else {
        return refuse("no display");
    };
    let unit = unit_name(&id, uid);
    while w.elapsed() < STOPPING_WAIT {
        match w.unit_state(&unit) {
            UnitState::Running | UnitState::Starting => return Answer::Open,
            UnitState::Stopping => {}
            UnitState::Absent => {
                if w.start(&unit_argv(&launch, uid, &person, &session, &wayland)) {
                    return Answer::Started;
                }
            }
        }
        w.sleep(POLL);
    }
    Answer::Busy
}

/// The session `loginctl show-session <id> -p Id -p User -p Seat -p Type -p Class -p State -p Remote` describes, when it
/// is `uid`'s and its id is fit for a unit name.
pub fn parse_session(text: &str, uid: u32) -> Option<Session> {
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .map(str::trim)
    };
    let id = field("Id")?;
    if id.is_empty() || id.len() > 32 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    if field("User")?.parse::<u32>().ok()? != uid {
        return None;
    }
    let get = |k: &str| field(k).unwrap_or_default().to_string();
    Some(Session {
        id: id.to_string(),
        seat: get("Seat"),
        kind: get("Type"),
        class: get("Class"),
        state: get("State"),
        remote: get("Remote") != "no",
    })
}

/// The compositor's socket among the names in `/run/user/<uid>`: exactly one `wayland-<n>`.
pub fn pick_wayland(names: &[String]) -> Option<String> {
    let mut found = names.iter().filter(|n| {
        n.strip_prefix("wayland-")
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
    });
    let one = found.next()?;
    found.next().is_none().then(|| one.clone())
}

/// One connection: reads the request (at most [`MAX_REQUEST`] bytes plus one, up to the end or a newline) and answers.
pub fn connection(s: &mut (impl Read + Write), uid: u32, w: &dyn World) {
    let mut req = Vec::new();
    let mut buf = [0u8; MAX_REQUEST + 1];
    while req.len() <= MAX_REQUEST && !req.contains(&b'\n') {
        match s.read(&mut buf[..MAX_REQUEST + 1 - req.len()]) {
            Ok(0) | Err(_) => break,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    }
    let answer = serve(uid, &req, w);
    let _ = s.write_all(answer.line().as_bytes());
}

/// The launcher's side: sends `id` to `socket` and returns the answer line without its newline.
pub fn ask(socket: &Path, id: &str) -> Result<String> {
    let mut s =
        UnixStream::connect(socket).with_context(|| format!("connect to {}", socket.display()))?;
    s.set_read_timeout(Some(STOPPING_WAIT + Duration::from_secs(20)))?;
    s.write_all(format!("{id}\n").as_bytes())?;
    s.shutdown(std::net::Shutdown::Write)?;
    let mut out = String::new();
    s.take(512).read_to_string(&mut out)?;
    Ok(out.trim_end_matches('\n').to_string())
}

/// The socket serve listens on (`mastersos-kiosk-window.socket`).
pub const SOCKET: &str = "/run/mastersos-kiosk-window/open.sock";

/// `mastersos-kiosk window <id>` (the app's launcher): asks serve; true when the window is there.
pub fn open_main(id: &str) -> bool {
    match ask(Path::new(SOCKET), id) {
        Ok(a) if a == "started" || a == "open" => true,
        Ok(a) => {
            eprintln!("mastersos-kiosk window {id}: {a}");
            false
        }
        Err(e) => {
            eprintln!("mastersos-kiosk window {id}: {e:#}");
            false
        }
    }
}

/// The system as serve sees it: files under `/`, `getent`, `loginctl`, `systemctl` and `systemd-run`.
struct SystemWorld {
    runner: Arc<dyn Runner>,
    began: Instant,
}

impl SystemWorld {
    fn ask(&self, program: &str, args: &[&str]) -> Option<String> {
        run_ok(
            self.runner.as_ref(),
            Cmd::new(program, args).timeout(CMD_TIMEOUT),
        )
        .ok()
    }
}

impl World for SystemWorld {
    fn launch(&self, id: &str) -> Option<Launch> {
        read_launch(Path::new("/"), id).ok()
    }
    fn policy_ready(&self, id: &str) -> bool {
        let p = Path::new("/")
            .join(PUBLIC_DIR)
            .join(id)
            .join(POLICIES_DIR)
            .join(POLICY_FILE);
        std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
    }
    fn school_person(&self, uid: u32) -> Option<Person> {
        let who = SystemWho::new(self.runner.clone(), PathBuf::from("/"));
        let id = identify(&Peer { uid, pid: None }, &who);
        if id.user.kind != SupportUserKind::Sso {
            return None;
        }
        let line = self.ask("getent", &["passwd", &uid.to_string()])?;
        let f: Vec<&str> = line.lines().next()?.split(':').collect();
        (f.len() >= 7 && f[2] == uid.to_string() && f[5].starts_with('/')).then(|| Person {
            name: f[0].to_string(),
            home: PathBuf::from(f[5]),
        })
    }
    fn display_session(&self, uid: u32) -> Option<Session> {
        let u = uid.to_string();
        let id = self.ask("loginctl", &["show-user", &u, "-p", "Display", "--value"])?;
        let id = id.trim();
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        let text = self.ask(
            "loginctl",
            &[
                "show-session",
                id,
                "-p",
                "Id",
                "-p",
                "User",
                "-p",
                "Seat",
                "-p",
                "Type",
                "-p",
                "Class",
                "-p",
                "State",
                "-p",
                "Remote",
            ],
        )?;
        parse_session(&text, uid)
    }
    fn wayland_display(&self, uid: u32) -> Option<String> {
        let names: Vec<String> = std::fs::read_dir(format!("/run/user/{uid}"))
            .ok()?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .collect();
        pick_wayland(&names)
    }
    fn unit_state(&self, unit: &str) -> UnitState {
        UnitState::from_active_state(
            self.ask("systemctl", &["show", "-p", "ActiveState", "--value", unit])
                .unwrap_or_default()
                .trim(),
        )
    }
    fn start(&self, argv: &[String]) -> bool {
        let Some((program, args)) = argv.split_first() else {
            return false;
        };
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match run_ok(
            self.runner.as_ref(),
            Cmd::new(program, &args).timeout(CMD_TIMEOUT),
        ) {
            Ok(_) => true,
            Err(e) => {
                log::warn!("kiosk-window: {program}: {e:#}");
                false
            }
        }
    }
    fn elapsed(&self) -> Duration {
        self.began.elapsed()
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// `mastersos-agent kiosk-window serve`: the connection is stdin (`mastersos-kiosk-window@.service`, Accept=yes).
pub fn serve_main(args: impl Iterator<Item = OsString>) -> ExitCode {
    let args: Vec<OsString> = args.collect();
    if args != [OsString::from("serve")] {
        eprintln!("usage: mastersos-agent kiosk-window serve");
        return ExitCode::from(2);
    }
    let fd = match std::io::stdin().as_fd().try_clone_to_owned() {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("kiosk-window: stdin: {e}");
            return ExitCode::FAILURE;
        }
    };
    let uid = match rustix::net::sockopt::socket_peercred(&fd) {
        Ok(c) => c.uid.as_raw(),
        Err(e) => {
            eprintln!("kiosk-window: stdin is not a connection with peer credentials: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut stream = UnixStream::from(fd);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let world = SystemWorld {
        runner: Arc::new(RealRunner),
        began: Instant::now(),
    };
    connection(&mut stream, uid, &world);
    ExitCode::SUCCESS
}

/// `window-prepare`'s work: a new, empty profile at `profile` (0700, its parent too), and in it a `Default/Cookies` with
/// the desktop store's unexpired persistent cookies of the issuer's host alone (host-only). Copies nothing when there is no
/// issuer host, no store, or a store it cannot read or whose version the handoff's schema is not for. Returns the rows
/// copied; fails only when the profile cannot be made.
pub fn prepare(launch: &Launch, store: &Path, profile: &Path, now_unix: i64) -> Result<usize> {
    let parent = profile.parent().context("the profile has no parent")?;
    private_dir(parent)?;
    match std::fs::symlink_metadata(profile) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(profile),
        Ok(_) => std::fs::remove_file(profile),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
    .with_context(|| format!("remove the old {}", profile.display()))?;
    private_dir(profile)?;
    match copy_cookies(launch, store, profile, now_unix) {
        Ok(n) => Ok(n),
        Err(e) => {
            eprintln!("window-prepare: no cookies copied: {e:#}");
            Ok(0)
        }
    }
}

/// `dir` as a directory of this user's alone (0700), made when missing; refused when it is anything but a directory.
fn private_dir(dir: &Path) -> Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("make {}", dir.display()))?;
    let m = std::fs::symlink_metadata(dir)?;
    anyhow::ensure!(m.is_dir(), "{} is not a directory", dir.display());
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("chmod {}", dir.display()))
}

fn copy_cookies(launch: &Launch, store: &Path, profile: &Path, now_unix: i64) -> Result<usize> {
    let Some(host) = &launch.issuer_host else {
        return Ok(0);
    };
    if std::fs::symlink_metadata(store).is_err() {
        return Ok(0);
    }
    let mut c = cookies::read_store(store)?;
    anyhow::ensure!(
        c.version == cookies::SCHEMA_VERSION,
        "the desktop's cookie database is version {}, not {}",
        c.version,
        cookies::SCHEMA_VERSION
    );
    let n = cookies::keep_host_only(&mut c, host, now_unix)?;
    if n == 0 {
        return Ok(0);
    }
    let default = profile.join(CHROME_PROFILE);
    private_dir(&default)?;
    cookies::create_new(&default, COOKIES_FILE, &c)?;
    Ok(n)
}

/// `mastersos-kiosk window-prepare <id>`, the window unit's ExecStartPre (as the person, `HOME` set by serve).
pub fn prepare_main(id: &str) -> bool {
    let run = || -> Result<usize> {
        let launch = read_launch(Path::new("/"), id)?;
        anyhow::ensure!(launch.signed_in, "{id} is not a signed_in app");
        let home = std::env::var_os("HOME").context("HOME is not set")?;
        let store = Path::new(&home)
            .join(CHROME_USER_DATA)
            .join(CHROME_PROFILE)
            .join(COOKIES_FILE);
        let uid = rustix::process::getuid().as_raw();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs() as i64;
        prepare(&launch, &store, &profile_dir(uid, id), now)
    };
    match run() {
        Ok(n) => {
            eprintln!("window-prepare {id}: {n} cookies of the issuer");
            true
        }
        Err(e) => {
            eprintln!("window-prepare {id}: {e:#}");
            false
        }
    }
}

#[cfg(test)]
mod tests;
