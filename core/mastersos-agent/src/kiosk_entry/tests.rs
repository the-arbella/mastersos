#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;

use super::*;
use crate::support::identity::Account;

const KIOSK_UID: u32 = 1900;
const CODE: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";

/// uid 1900 is `kiosk-campus`, recorded by the kiosk step; 1000 is a local user.
struct Fake;

impl Who for Fake {
    fn account(&self, uid: u32) -> Option<Account> {
        let name = match uid {
            KIOSK_UID => "kiosk-campus",
            1000 => "alice",
            1901 => "kiosk-ghost",
            _ => return None,
        };
        Some(Account {
            name: name.into(),
            authd: false,
        })
    }
    fn is_greeter(&self, _: &Peer) -> bool {
        false
    }
    fn kiosk_record(&self, id: &str) -> Option<(u32, String)> {
        (id == "campus").then(|| (KIOSK_UID, "kiosk-campus".to_string()))
    }
}

fn peer(uid: u32) -> Peer {
    Peer { uid, pid: Some(42) }
}

fn one(_: &str) -> Option<String> {
    Some("c7\n".into())
}

#[test]
fn a_kiosk_account_is_admitted_once_per_session() {
    let d = tempfile::tempdir().unwrap();
    let a = admit(&peer(KIOSK_UID), &Fake, &one, d.path()).unwrap();
    assert_eq!(a.app, "campus");
    assert_eq!(a.session, "c7");
    assert!(d.path().join("c7").exists());
    assert_eq!(
        admit(&peer(KIOSK_UID), &Fake, &one, d.path()),
        Err(Refusal::AlreadyAsked)
    );
    // a new session of the same account may ask again
    let next = |_: &str| Some("c8".to_string());
    assert!(admit(&peer(KIOSK_UID), &Fake, &next, d.path()).is_ok());
}

#[test]
fn only_a_recorded_kiosk_account_is_admitted() {
    let d = tempfile::tempdir().unwrap();
    for uid in [1000, 1901, 5000, 0] {
        assert_eq!(
            admit(&peer(uid), &Fake, &one, d.path()),
            Err(Refusal::NotKiosk),
            "uid {uid}"
        );
    }
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
}

#[test]
fn the_account_needs_exactly_one_plain_session() {
    let d = tempfile::tempdir().unwrap();
    for s in [None, Some(""), Some("c1 c2"), Some("-x"), Some("../c1")] {
        let f = |_: &str| s.map(String::from);
        assert_eq!(
            admit(&peer(KIOSK_UID), &Fake, &f, d.path()),
            Err(Refusal::NoSession),
            "{s:?}"
        );
    }
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
}

#[test]
fn an_unwritable_mark_refuses() {
    let d = tempfile::tempdir().unwrap();
    let missing = d.path().join("missing");
    assert_eq!(
        admit(&peer(KIOSK_UID), &Fake, &one, &missing),
        Err(Refusal::MarkFailed)
    );
}

#[test]
fn answer_lines_round_trip() {
    let c = EntryCode::parse(CODE).unwrap();
    let line = answer_line(Some(&c));
    assert_eq!(
        line,
        format!("{{\"entry_code\":\"{CODE}\"}}\n").into_bytes()
    );
    assert_eq!(read_answer(&mut &line[..]).unwrap().expose(), CODE);
    let none = answer_line(None);
    assert_eq!(none, b"{\"entry_code\":null}\n".to_vec());
    assert!(read_answer(&mut &none[..]).is_none());
}

#[test]
fn malformed_answers_give_no_code() {
    for bad in [
        String::new(),
        "{}".into(),
        format!("{{\"entry_code\":\"{CODE}\",\"x\":1}}"),
        format!("{{\"entry_code\":\"{}\"}}", &CODE[1..]),
        format!("[\"{CODE}\"]"),
        format!("{{\"entry_code\":\"{CODE}\"{}}}", " ".repeat(200)),
    ] {
        assert!(read_answer(&mut bad.as_bytes()).is_none(), "{bad}");
    }
}

#[tokio::test]
async fn handle_asks_the_server_only_after_the_gates() {
    let d = tempfile::tempdir().unwrap();
    let asked = Cell::new(0);
    let ask = || {
        asked.set(asked.get() + 1);
        async { Ok(KioskEntry::Code(EntryCode::parse(CODE).unwrap())) }
    };
    let line = handle(&peer(1000), &Fake, &one, d.path(), ask()).await;
    assert_eq!(line, answer_line(None));
    // the future was built but never polled: a refused caller costs no request
    let polled = Cell::new(false);
    let line = handle(&peer(1000), &Fake, &one, d.path(), async {
        polled.set(true);
        Ok(KioskEntry::NotAvailable)
    })
    .await;
    assert_eq!(line, answer_line(None));
    assert!(!polled.get());

    let line = handle(&peer(KIOSK_UID), &Fake, &one, d.path(), ask()).await;
    assert_eq!(read_answer(&mut &line[..]).unwrap().expose(), CODE);
    let line = handle(&peer(KIOSK_UID), &Fake, &one, d.path(), async {
        polled.set(true);
        Ok(KioskEntry::Code(EntryCode::parse(CODE).unwrap()))
    })
    .await;
    assert_eq!(line, answer_line(None), "second request in the session");
    assert!(!polled.get());
}

#[tokio::test]
async fn handle_answers_null_when_the_server_has_none_or_fails() {
    let d = tempfile::tempdir().unwrap();
    let s1 = |_: &str| Some("1".to_string());
    let line = handle(&peer(KIOSK_UID), &Fake, &s1, d.path(), async {
        Ok(KioskEntry::NotAvailable)
    })
    .await;
    assert_eq!(line, answer_line(None));
    let s2 = |_: &str| Some("2".to_string());
    let line = handle(&peer(KIOSK_UID), &Fake, &s2, d.path(), async {
        Err(anyhow::anyhow!("offline"))
    })
    .await;
    assert_eq!(line, answer_line(None));
}

#[test]
fn the_marks_hold_no_code() {
    let d = tempfile::tempdir().unwrap();
    admit(&peer(KIOSK_UID), &Fake, &one, d.path()).unwrap();
    assert_eq!(std::fs::metadata(d.path().join("c7")).unwrap().len(), 0);
}

#[test]
fn request_reads_the_services_answer() {
    let d = tempfile::tempdir().unwrap();
    let sock = d.path().join("entry.sock");
    let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let c = EntryCode::parse(CODE).unwrap();
    let line = answer_line(Some(&c));
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.write_all(&line).unwrap();
    });
    assert_eq!(request(&sock).unwrap().expose(), CODE);
    t.join().unwrap();
    assert!(request(&d.path().join("none.sock")).is_none());
}
