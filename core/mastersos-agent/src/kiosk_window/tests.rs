#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::system::kiosk::LaunchKind;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::{Read, Write};

const UID: u32 = 1_154_201;

fn launch(signed_in: bool) -> Launch {
    Launch {
        id: "campus".into(),
        name: "Campus".into(),
        kind: LaunchKind::Web {
            url: "https://campus.example.org/".into(),
        },
        user_agent: None,
        start: None,
        signed_in,
        issuer_host: None,
    }
}

fn session(id: &str) -> Session {
    Session {
        id: id.into(),
        seat: "seat0".into(),
        kind: "wayland".into(),
        class: "user".into(),
        state: "active".into(),
        remote: false,
    }
}

/// A world that answers from fields and records what serve did.
struct Fake {
    launch: Option<Launch>,
    policy_ready: bool,
    person: Option<Person>,
    session: Option<Session>,
    wayland: Option<String>,
    /// The unit's state at each look, in order; the last one repeats.
    states: RefCell<VecDeque<UnitState>>,
    /// What each start returns, in order; then true.
    starts: RefCell<VecDeque<bool>>,
    started: RefCell<Vec<Vec<String>>>,
    looked_at: RefCell<Vec<String>>,
    clock: Cell<Duration>,
}

impl Fake {
    fn new() -> Fake {
        Fake {
            launch: Some(launch(true)),
            policy_ready: true,
            person: Some(Person {
                name: "a.student@school.example".into(),
                home: "/home/a.student@school.example".into(),
            }),
            session: Some(session("6")),
            wayland: Some("wayland-0".into()),
            states: RefCell::new(VecDeque::from([UnitState::Absent])),
            starts: RefCell::new(VecDeque::new()),
            started: RefCell::new(Vec::new()),
            looked_at: RefCell::new(Vec::new()),
            clock: Cell::new(Duration::ZERO),
        }
    }
    fn states(self, s: &[UnitState]) -> Fake {
        *self.states.borrow_mut() = s.iter().copied().collect();
        self
    }
}

impl World for Fake {
    fn launch(&self, id: &str) -> Option<Launch> {
        self.launch.clone().filter(|l| l.id == id)
    }
    fn policy_ready(&self, _id: &str) -> bool {
        self.policy_ready
    }
    fn school_person(&self, uid: u32) -> Option<Person> {
        self.person.clone().filter(|_| uid == UID)
    }
    fn display_session(&self, uid: u32) -> Option<Session> {
        self.session.clone().filter(|_| uid == UID)
    }
    fn wayland_display(&self, uid: u32) -> Option<String> {
        self.wayland.clone().filter(|_| uid == UID)
    }
    fn unit_state(&self, unit: &str) -> UnitState {
        self.looked_at.borrow_mut().push(unit.into());
        let mut s = self.states.borrow_mut();
        if s.len() > 1 {
            s.pop_front().unwrap()
        } else {
            s[0]
        }
    }
    fn start(&self, argv: &[String]) -> bool {
        self.started.borrow_mut().push(argv.to_vec());
        self.starts.borrow_mut().pop_front().unwrap_or(true)
    }
    fn elapsed(&self) -> Duration {
        self.clock.get()
    }
    fn sleep(&self, d: Duration) {
        self.clock.set(self.clock.get() + d);
    }
}

type Change = Box<dyn Fn(&mut Fake)>;

fn refused(a: &Answer) -> bool {
    matches!(a, Answer::Refused(_))
}

#[test]
fn request_is_one_app_id_and_nothing_else() {
    assert_eq!(parse_request(b"campus\n").unwrap(), "campus");
    assert_eq!(parse_request(b"campus").unwrap(), "campus");
    // a uid, a name or a second word in the request is not the person: refused, never read
    for bad in [
        &b"campus 0\n"[..],
        b"campus\nroot\n",
        b"Campus\n",
        b"../x\n",
        b"\n",
        b"",
        &[b'a'; 200],
    ] {
        assert!(parse_request(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn unit_name_is_per_app_and_person() {
    assert_eq!(
        unit_name("campus", UID),
        format!("mastersos-kiosk-window-campus-{UID}.service")
    );
}

#[test]
fn unit_state_from_systemd() {
    for (s, want) in [
        ("active", UnitState::Running),
        ("reloading", UnitState::Running),
        ("refreshing", UnitState::Running),
        ("activating", UnitState::Starting),
        ("deactivating", UnitState::Stopping),
        ("inactive", UnitState::Absent),
        ("failed", UnitState::Absent),
        ("", UnitState::Absent),
    ] {
        assert_eq!(UnitState::from_active_state(s), want, "{s}");
    }
}

#[test]
fn starts_a_window_as_the_peer() {
    let w = Fake::new();
    assert_eq!(serve(UID, b"campus\n", &w), Answer::Started);
    let started = w.started.borrow();
    assert_eq!(started.len(), 1);
    let a = &started[0];
    let has = |s: &str| a.iter().any(|x| x == s);
    let unit = unit_name("campus", UID);
    assert_eq!(w.looked_at.borrow()[0], unit);
    assert_eq!(a[0], "systemd-run");
    for want in [
        "--collect".to_string(),
        format!("--unit={unit}"),
        format!("--property=User={UID}"),
        "--property=BindsTo=session-6.scope".into(),
        "--property=After=session-6.scope".into(),
        "--property=BindReadOnlyPaths=/var/lib/mastersos-public/kiosk/campus/policies:/etc/opt/chrome/policies/managed".into(),
        format!("--setenv=XDG_RUNTIME_DIR=/run/user/{UID}"),
        "--setenv=WAYLAND_DISPLAY=wayland-0".into(),
        "--setenv=HOME=/home/a.student@school.example".into(),
        "--property=ExecStartPre=/usr/bin/mastersos-kiosk window-prepare campus".into(),
        format!("--property=ExecStopPost=/usr/bin/rm -rf /run/user/{UID}/mastersos-kiosk/campus"),
    ] {
        assert!(has(&want), "{want} missing: {a:?}");
    }
    // fact 11: with the session bus Chrome leaves the unit (and the lock no longer sees it)
    assert!(!a.iter().any(|x| x.contains("DBUS")), "{a:?}");
    // Chrome after `--`, with the window's own profile in the runtime directory
    let dash = a.iter().position(|x| x == "--").unwrap();
    assert_eq!(
        a[dash + 1..],
        [
            "/usr/bin/google-chrome-stable",
            "--kiosk",
            "--no-first-run",
            &format!("--user-data-dir=/run/user/{UID}/mastersos-kiosk/campus"),
            "--ozone-platform=wayland",
            "https://campus.example.org/",
        ]
    );
}

#[test]
fn another_person_gets_their_own_unit() {
    let w = Fake::new();
    assert!(refused(&serve(UID + 1, b"campus\n", &w)));
    assert!(w.started.borrow().is_empty());
}

#[test]
fn refusals_start_nothing() {
    let cases: Vec<(&str, Change)> = vec![
        (
            "not signed_in",
            Box::new(|w| w.launch = Some(launch(false))),
        ),
        ("no such app", Box::new(|w| w.launch = None)),
        ("policy not ready", Box::new(|w| w.policy_ready = false)),
        ("not a school account", Box::new(|w| w.person = None)),
        ("no graphical session", Box::new(|w| w.session = None)),
        (
            "another seat",
            Box::new(|w| w.session.as_mut().unwrap().seat = String::new()),
        ),
        (
            "remote",
            Box::new(|w| w.session.as_mut().unwrap().remote = true),
        ),
        (
            "x11",
            Box::new(|w| w.session.as_mut().unwrap().kind = "x11".into()),
        ),
        (
            "greeter",
            Box::new(|w| w.session.as_mut().unwrap().class = "greeter".into()),
        ),
        (
            "closing",
            Box::new(|w| w.session.as_mut().unwrap().state = "closing".into()),
        ),
        ("no display", Box::new(|w| w.wayland = None)),
    ];
    for (what, change) in cases {
        let mut w = Fake::new();
        change(&mut w);
        let a = serve(UID, b"campus\n", &w);
        assert!(refused(&a), "{what}: {a:?}");
        assert!(w.started.borrow().is_empty(), "{what}");
    }
    // an online session (the shell not focused yet) is a live one
    let mut w = Fake::new();
    w.session.as_mut().unwrap().state = "online".into();
    assert_eq!(serve(UID, b"campus\n", &w), Answer::Started);
}

/// The model's `ServeAnswersOpen`: only a running or starting unit is a window.
#[test]
fn a_window_that_is_there_is_open() {
    for s in [UnitState::Running, UnitState::Starting] {
        let w = Fake::new().states(&[s]);
        assert_eq!(serve(UID, b"campus\n", &w), Answer::Open);
        assert!(w.started.borrow().is_empty());
    }
}

/// Fact 16: a stopping unit holds the name; serve waits for it, then starts.
#[test]
fn a_stopping_window_is_waited_for() {
    let w = Fake::new().states(&[UnitState::Stopping, UnitState::Stopping, UnitState::Absent]);
    assert_eq!(serve(UID, b"campus\n", &w), Answer::Started);
    assert_eq!(w.started.borrow().len(), 1);
    // one that never stops: "busy" after at most the wait, nothing started
    let w = Fake::new().states(&[UnitState::Stopping]);
    assert_eq!(serve(UID, b"campus\n", &w), Answer::Busy);
    assert!(w.started.borrow().is_empty());
    assert!(w.clock.get() <= STOPPING_WAIT + POLL, "{:?}", w.clock.get());
}

/// Two requests at once: systemd refuses the second start of the name (fact 16); serve looks again.
#[test]
fn a_refused_start_looks_again() {
    let w = Fake::new().states(&[UnitState::Absent, UnitState::Running]);
    w.starts.borrow_mut().push_back(false);
    assert_eq!(serve(UID, b"campus\n", &w), Answer::Open);
    assert_eq!(w.started.borrow().len(), 1);
    // refused and still absent (the session ended between check and start, fact 19): busy in the end, not a loop
    let w = Fake::new();
    w.starts.borrow_mut().extend([false; 1000]);
    assert_eq!(serve(UID, b"campus\n", &w), Answer::Busy);
    assert!(w.started.borrow().len() < 100);
}

#[test]
fn answers_are_one_line() {
    assert_eq!(Answer::Started.line(), "started\n");
    assert_eq!(Answer::Open.line(), "open\n");
    assert_eq!(Answer::Busy.line(), "busy\n");
    assert_eq!(Answer::Refused("x\ny".into()).line(), "refused x y\n");
}

#[test]
fn session_from_loginctl() {
    let text =
        "Id=6\nUser=1154201\nSeat=seat0\nType=wayland\nClass=user\nState=active\nRemote=no\n";
    assert_eq!(parse_session(text, UID), Some(session("6")));
    // another user's session (logind's answer is checked, not trusted by name)
    assert_eq!(parse_session(text, UID + 1), None);
    let remote = text.replace("Remote=no", "Remote=yes");
    assert!(parse_session(&remote, UID).unwrap().remote);
    for missing in ["Id=6\n", "User=1154201\n"] {
        assert_eq!(
            parse_session(&text.replace(missing, ""), UID),
            None,
            "{missing}"
        );
    }
    // a session id is digits or a short name logind made; anything else is not used in a unit name
    assert_eq!(
        parse_session(&text.replace("Id=6", "Id=6.scope x"), UID),
        None
    );
}

#[test]
fn one_wayland_socket() {
    let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        pick_wayland(&names(&[
            "bus",
            "wayland-0",
            "wayland-0.lock",
            "pipewire-0"
        ])),
        Some("wayland-0".into())
    );
    // none, or two (a nested compositor): no guess
    assert_eq!(pick_wayland(&names(&["bus"])), None);
    assert_eq!(pick_wayland(&names(&["wayland-0", "wayland-1"])), None);
    assert_eq!(pick_wayland(&names(&["wayland-x"])), None);
}

/// The connection: one request line in, one answer line out; the uid is the caller's, given by the socket.
#[test]
fn connection_reads_a_request_and_answers() {
    use std::os::unix::net::UnixStream;
    let (mut client, mut server) = UnixStream::pair().unwrap();
    client.write_all(b"campus\n").unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let w = Fake::new();
    connection(&mut server, UID, &w);
    drop(server);
    let mut got = String::new();
    client.read_to_string(&mut got).unwrap();
    assert_eq!(got, "started\n");
    // a request that never ends is cut at the limit, not read forever (in memory: over a socket, closing with unread
    // bytes resets the connection, which is what such a caller gets)
    struct Mem {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Mem {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(b)
        }
    }
    impl Write for Mem {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.output.write(b)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut m = Mem {
        input: std::io::Cursor::new(vec![b'a'; 4096]),
        output: Vec::new(),
    };
    connection(&mut m, UID, &Fake::new());
    assert!(m.input.position() <= 65, "{}", m.input.position());
    let got = String::from_utf8(m.output).unwrap();
    assert!(got.starts_with("refused ") && got.ends_with('\n'), "{got}");
}

#[test]
fn ask_sends_the_id_and_returns_the_answer() {
    use std::os::unix::net::UnixListener;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("open.sock");
    let l = UnixListener::bind(&path).unwrap();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut req = String::new();
        s.read_to_string(&mut req).unwrap();
        s.write_all(b"open\n").unwrap();
        req
    });
    assert_eq!(ask(&path, "campus").unwrap(), "open");
    assert_eq!(t.join().unwrap(), "campus\n");
    assert!(ask(&dir.path().join("none.sock"), "campus").is_err());
}

mod prepare {
    use super::*;
    use crate::signin_handoff::cookies::tests::{chrome_db, later, rows_of};
    use std::os::unix::fs::PermissionsExt;

    const HOST: &str = "sso.school.ac.th";

    fn campus(issuer_host: Option<&str>) -> Launch {
        Launch {
            id: "campus".into(),
            name: "Campus".into(),
            kind: LaunchKind::Web {
                url: "https://campus.example.org/".into(),
            },
            user_agent: None,
            start: None,
            signed_in: true,
            issuer_host: issuer_host.map(String::from),
        }
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn copies_the_issuers_own_live_cookies() {
        let d = tempfile::tempdir().unwrap();
        let store = d.path().join("Cookies");
        chrome_db(
            &store,
            &[
                (HOST, "__Host-session", true, later()),
                (".sso.school.ac.th", "domain", true, later()),
                ("school.ac.th", "parent", true, later()),
                ("other.example.org", "other", true, later()),
                (HOST, "expired", true, 1),
                (HOST, "session-only", false, 0),
            ],
        );
        let profile = d.path().join("run/mastersos-kiosk/campus");
        assert_eq!(
            prepare(&campus(Some(HOST)), &store, &profile, NOW).unwrap(),
            1
        );
        assert_eq!(mode(&profile), 0o700);
        assert_eq!(mode(profile.parent().unwrap()), 0o700);
        let rows = rows_of(&profile.join("Default/Cookies"));
        let names: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
        assert_eq!(names, ["__Host-session"]);
        assert_eq!(rows[0].4, b"v10secret");
    }

    #[test]
    fn no_store_or_no_issuer_or_another_version_copies_nothing() {
        let d = tempfile::tempdir().unwrap();
        let profile = d.path().join("run/mastersos-kiosk/campus");
        // no desktop store
        assert_eq!(
            prepare(&campus(Some(HOST)), &d.path().join("none"), &profile, NOW).unwrap(),
            0
        );
        assert_eq!(mode(&profile), 0o700);
        assert!(!profile.join("Default/Cookies").exists());
        // no issuer host
        let store = d.path().join("Cookies");
        chrome_db(&store, &[(HOST, "__Host-session", true, later())]);
        assert_eq!(prepare(&campus(None), &store, &profile, NOW).unwrap(), 0);
        assert!(!profile.join("Default/Cookies").exists());
        // a version the schema is not for
        let newer = d.path().join("Newer");
        chrome_db(&newer, &[(HOST, "__Host-session", true, later())]);
        rusqlite::Connection::open(&newer)
            .unwrap()
            .execute("UPDATE meta SET value = '25' WHERE key = 'version'", [])
            .unwrap();
        assert_eq!(
            prepare(&campus(Some(HOST)), &newer, &profile, NOW).unwrap(),
            0
        );
        assert!(!profile.join("Default/Cookies").exists());
    }

    #[test]
    fn an_old_profile_is_replaced() {
        let d = tempfile::tempdir().unwrap();
        let profile = d.path().join("run/mastersos-kiosk/campus");
        std::fs::create_dir_all(profile.join("Default")).unwrap();
        std::fs::write(profile.join("Default/Cookies"), b"old").unwrap();
        std::fs::write(profile.join("junk"), b"x").unwrap();
        prepare(&campus(Some(HOST)), &d.path().join("none"), &profile, NOW).unwrap();
        assert_eq!(std::fs::read_dir(&profile).unwrap().count(), 0);
    }

    #[test]
    fn a_profile_that_is_a_link_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let elsewhere = d.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("keep"), b"x").unwrap();
        let run = d.path().join("run/mastersos-kiosk");
        std::fs::create_dir_all(&run).unwrap();
        std::os::unix::fs::symlink(&elsewhere, run.join("campus")).unwrap();
        prepare(
            &campus(Some(HOST)),
            &d.path().join("none"),
            &run.join("campus"),
            NOW,
        )
        .unwrap();
        assert!(elsewhere.join("keep").exists());
        assert!(!std::fs::symlink_metadata(run.join("campus"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    const NOW: i64 = crate::signin_handoff::cookies::tests::NOW;
}
