# A kiosk app opened from the desktop as the signed-in person (design)

2026-12-14 · Status: approved 2026-12-14; corrected the same day by facts 10 to 15 · Size: medium (agent: settings, kiosk step, one root socket service, one
preparation step, exit host; the managed shell extension; no change to the wire protocol)

## Why

A school wants a web app that a person opens from their own desktop, that fills the screen and keeps them in it until they
leave, and that knows who they are without a second sign-in. The kiosk apps of today are the opposite:

- a tile on the login screen, run by a separate `kiosk-<id>` account, with a fresh profile in which nobody is signed in;
- `in_session = true` only lists the app in the session and, when chosen, ends the session and returns to the login screen.

This design adds one kind of kiosk app, `signed_in = true`: a locked window inside the person's own session, signed in at the
school's issuer as that person by the sign-in they made on the login screen. Exam apps keep the login-screen kiosk: they need
the clean, separate account that this design does not give.

## Measured (2026-12-14)

Lab image 20261211.4 (Ubuntu 26.04 base), authd 0.6.1ubuntu0.2, authd-oidc with patches 0001 to 0008, Google Chrome
159.0.8154.58, on a VM. The school's issuer uses the issuer profile (patch 0007). One school account signed in on the login
card with an emailed code. Screenshots and command output are kept with the lab notes, outside the repository.

1. **What the broker keeps.** After the card login, `/var/lib/authd-oidc/<issuer host>/<sub>/token.json` (root, 0600; every
   directory above it root 0700). Plain JSON: an access token and an ID token, both valid 10 minutes from the sign-in
   (`expires_in` 599; ID token `exp - iat` = 600), the ID token's audience is the laptop's own client id; no refresh token
   (none is asked for, `idp.md`). The file stays after it has expired. Nothing else is in `/var/lib/authd-oidc`.
2. **What the handoff put in the desktop browser** (`2026-11-05-browser-signin-handoff-design.md`): the journal says
   `signin-import: 3 cookies in a new profile`. All three are host-only cookies of the issuer host with the `__Host-` prefix:
   the issuer's identity session (persistent, 12.0 hours after the handoff), its CSRF cookie (12.0 hours) and its
   authorization-request binding (0.2 hours). The `Cookies` file belongs to the person, mode 0644, under
   `~/.config/google-chrome` (0750) in a home of mode 0750; the group is the person's own.
3. **That browser is signed in for other clients of the issuer.** The desktop Chrome, sent to a first-party web client's
   sign-in start on the issuer's site, came back with no sign-in form; the client's `/me` named the person, with the
   authentication time of the card login and the method of that login.
4. **`--kiosk` on the desktop profile does nothing.** `google-chrome-stable --kiosk <url>`, while the desktop Chrome runs on
   its default profile, prints "Opening in existing browser session" and opens an ordinary tab in the existing window.
   A kiosk window needs its own `--user-data-dir`.
5. **`--kiosk` alone locks nothing in a GNOME session.** With its own user data directory the window is fullscreen with no
   browser interface, but Super opens the overview (with the window's close button, the other windows and the dock), and
   Ctrl+N opens an ordinary browser window with an address bar.
6. **The desktop cookie store can be read while Chrome runs** (SQLite, read-only). Copying the issuer host's three rows into
   a new profile's `Cookies` database (same schema and `meta`) gave the new profile the same signed-in state: the client's
   `/me` named the person. The rows are encrypted with the fixed `v10` key (handoff design, fact 3).
7. **A user unit cannot give Chrome its own policy.** `systemd-run --user -p BindReadOnlyPaths=…` fails with status
   226/NAMESPACE (`kernel.apparmor_restrict_unprivileged_userns = 1`). A transient **system** unit with `User=<the person>`,
   `BindReadOnlyPaths=<policy dir>:/etc/opt/chrome/policies/managed`, `XDG_RUNTIME_DIR=/run/user/<uid>` and
   `WAYLAND_DISPLAY=wayland-0` opened Chrome on the person's desktop, signed in (fact 6), under that policy alone:
   the window that Ctrl+N opened showed "This page is blocked" (`URLBlocklist ["*", "chrome://*"]` with an allow-list of the
   app's hosts). The login card's unit already works this way (`mastersos-login-browser@.service`).
8. `qm sendkey alt-tab` presses and releases at once and showed no change; fact 15 holds the key with real key events.
9. (Superseded by fact 15.)

Measured the same day on the same image (systemd 259.9, GNOME Shell and mutter 50.1), in a local account's autologin
session with linger off, after approval:

10. **A person cannot enter a system unit's cgroup.** Writing a pid of the person into
    `/sys/fs/cgroup/system.slice/<unit>/cgroup.procs` is refused (root, 0644), and systemd's `AttachProcessesToUnit` answers
    "Process migration not available on non-delegated units". The person can signal the unit's processes (same uid).
11. **With the session bus, Chrome leaves the unit.** When the unit sets `DBUS_SESSION_BUS_ADDRESS`, Chrome asks the person's
    user manager for a scope `app-com.google.Chrome-<pid>.scope` (Chromium `components/dbus/xdg/systemd.cc`) and its browser
    process is out of `system.slice/<unit>` within two seconds; naming the unit `app-…` changes nothing. Without the variable
    (with `XDG_RUNTIME_DIR` set) every Chrome process stays in the unit, and the GTK file chooser still opens (an
    in-process dialog). Stopping the unit ended Chrome in every case.
12. **One Chrome per user data directory.** `google-chrome-stable --user-data-dir=<the window's directory> --new-window` started
    from the person's session prints "Opening in existing browser session"; the new window belongs to the unit's Chrome.
13. **`user@<uid>.service` outlives the session.** At a logout logind removes the session in about 1.3 s and stops
    `user@<uid>.service` 10 s later (`UserStopDelaySec`); a unit with `BindsTo=user@<uid>.service` stops then. When the
    person logs in again within that time (an autologin did, 1.1 s after), `user@<uid>.service` never stops and the bound
    unit lives on into the new session. A unit with `BindsTo=session-<id>.scope` stops in the millisecond logind removes the
    session.
14. **Chrome ends with the compositor.** When the session's compositor goes, Chrome logs "Fatal Wayland communication error"
    and exits, about one second before logind removes the session.
15. **The lock holds** (a throwaway extension with the rules of "How", real key down and up events). While the window was
    open: Super, Alt+Tab held for 1.5 s, Super+Tab, Super+A, Super+V, Super+S, Alt+F2, Super+H, Super+Page Down, the hot
    corner and a notification showed nothing but the window; Ctrl+N and a `target=_blank` link opened windows of the window's
    Chrome that were closed at once; the person's desktop Chrome opening a window took focus and the window was raised again;
    the file chooser stayed. Alt+F4 ended the window and the lock; the desktop and the session were as before. Two things
    were learnt: the file chooser is a normal window with no transient parent when it is created (its parent is set later),
    and Alt+F2 is the keybinding `panel-run-dialog`, which a handler blocks (the shell's `Main` module cannot be patched).
16. **systemd refuses a unit's name alike in three states** (2026-12-15, systemd 259.9). `systemd-run --unit=<name>` exits 1
    with "Unit <name> was already loaded or has a fragment file" while a unit of that name is active, while it is failed
    (without `--collect`), and while it is deactivating (in `ExecStopPost`). Two at once: one starts, the other gets that
    refusal. With `--collect` a failed unit leaves at once and the name is free. So a refusal does not mean a window is
    there: serve answers "open" only when the unit is active or activating.
17. **The desktop cookie store on Chrome 159** (2026-12-15, the local account on the lab image, its Chrome open on a site):
    `meta.version` is 24 (the version of the handoff's `COOKIES_SCHEMA`), a read-only open works while Chrome runs, and every
    value is in `encrypted_value` with the prefix `v10` (no keyring on the image: Chrome's fixed key; `Local State` has an
    `os_crypt.portal` entry that is not used). A Chrome without the session bus uses the same key, so copied rows decrypt;
    the VM round confirms it with a school account's issuer cookies.
18. **A process started from the desktop is in no session** (2026-12-15, GNOME Shell 50.1). The shell runs in
    `user@<uid>.service/session.slice/org.gnome.Shell@user.service` and the apps it starts in `app.slice`; logind's
    `GetSessionByPID` answers "does not belong to any known session" for them. `loginctl show-user <uid> -p Display` names
    the graphical session (`Seat=seat0`, `Type=wayland`, `Class=user`, `State=active`, `Remote=no`), and the compositor's
    socket is `/run/user/<uid>/wayland-0`. So serve finds the session by the peer's uid, never by its pid.
19. **systemd will not start a unit bound to a session that is ending** (2026-12-15, systemd 259.9). `systemd-run
    -p BindsTo=session-<id>.scope -p After=session-<id>.scope` exits 1 with "Transaction … is destructive (session-<id>.scope
    has 'stop' job queued …)" from the moment of `loginctl terminate-session` until the scope is gone, and with "Unit
    session-<id>.scope not found" after; nothing runs. While the scope is active it starts. So a session that ends between
    serve's check and the start leaves no window: the model's `ServeStart` takes this as measured.

Facts 1, 4 to 7, 11 and 13 decide the design: the broker's tokens are no use to an app, the window needs its own profile and
its own policy, that needs a system unit, the person's sign-in can be carried as the issuer's own cookies, the unit gets no
session bus, and it is bound to the session, not to the user manager.

## Rules

1. **One new key, `signed_in = true`, on a web kiosk app** (`url`). Such an app is listed in the app grid of a school
   account's session (an authd account, a name with `@`), and nowhere else: not on the login screen, not for local
   accounts, not for the guest.
2. **Opening it opens one fullscreen window in the person's own session**, running as the person, with a profile of its own
   and the app's own Chrome policy: the allow-list, the exam extension and the platform extension, the policy the kiosk step
   writes for every kiosk app today, except that file selection dialogs stay allowed (the person's own files, rule 5;
   downloads stay blocked). One window per person per app; opening it again brings nothing new.
3. **The window is signed in as the person.** Its profile starts with the issuer host's host-only cookies, copied from the
   person's desktop Chrome at the moment of opening. Nothing else is copied: no token, no device credential, no code, and no
   cookie of any other host.
4. **While the window is open, the session shows only it**: no overview, no app switching, no notification banners, and no
   other window. A further window of the window's own Chrome (Ctrl+N, a link that opens a window) is closed at once; another
   app's window is not brought forward. The lock screen still works.
5. **The person leaves when they want**: the app's Exit (the exam extension's button, or `mastersos.exit()` from the
   app's `inject` script), or closing the window. They return to their desktop as they left it. Leaving never ends the
   session. The lock is a focus mode for the person's own desktop, not a boundary against the person: exam-grade
   confinement stays with the login-screen kiosk apps.
6. **The session's end ends the window.** Logging out, or the session ending in any other way, stops it.

### Settings

`[config.apps.kiosk.<id>]` gains one key, beside the table in `core/mastersos-bundle/docs/manifest-spec.md`:

| Key | Type | Default | Values | Meaning |
|---|---|---|---|---|
| `signed_in` | boolean | `false` | `true`, `false` | Opened from the desktop of a school account as a locked window of that session, signed in at the school's issuer as the person. Not listed on the login screen. |

Checks:

- `kiosk_signed_in_invalid` (error): `signed_in = true` with `exec` or `pwa`, or with `in_session = true` (which ends the
  session the window belongs to). `login_screen` does not apply to such an app and is not checked: its default `true`
  cannot be told from a written one. `android` is already `kiosk_launch_invalid`.
- `kiosk_signed_in_without_sso` (warning): a device config that lists the app but whose `login_methods` has no `sso`:
  nobody on those machines can open it. A school without `[school.oidc]` and a config with `sso` is already the error
  `sso_without_oidc`. `kiosk_no_entry` does not count a `signed_in` app as shown nowhere.
- The feature string is `kiosk_signed_in` (`features_used`). The feature gate (`docs/protocol.md` §4.5) keeps a version that
  uses it from machines that do not report it.

The app's own `allow` must contain the issuer's host: the window may need to show the issuer's sign-in page (see "Identity
and threats", the last two points).

## How

```
App grid (as the person): the app's launcher runs `mastersos-kiosk window <id>`
  └─ connects to /run/mastersos-kiosk-window/open.sock (root, socket-activated, Accept=yes)
mastersos-agent kiosk-window serve (root, one process per connection)
  - the person is the peer's uid from SO_PEERCRED; the request carries only <id>, never a name or a uid
  - refuses unless: <id> is a signed_in app of the current config and its policy is ready (as the login screen's tile is
    today); the uid is a school account (authd, a name with @) with a live graphical session on seat0 (logind)
  - a window unit of this uid and app active or activating: answers "open" and starts nothing; one that is stopping is
    waited for (at most 10 s, then "busy"), then started. Two requests at once both try; systemd refuses the second unit of
    that name (fact 16) and serve looks at the unit's state again (no lock: the model's OneWindow holds on the name alone)
  - starts a transient system unit, mastersos-kiosk-window-<id>-<uid>.service (systemd-run --collect):
      User=<uid>, BindsTo=session-<session>.scope, After=session-<session>.scope, where <session> is the person's
      graphical session on seat0 that the check above found (fact 13: user@<uid>.service outlives it),
      BindReadOnlyPaths=<public dir>/<id>/policies:/etc/opt/chrome/policies/managed,
      XDG_RUNTIME_DIR=/run/user/<uid>, WAYLAND_DISPLAY from the person's session, HOME=<the person's home>,
      and no DBUS_SESSION_BUS_ADDRESS (fact 11: with it Chrome moves itself out of the unit; Chrome logs bus failures,
      and the file chooser is GTK's own),
      ExecStartPre (as the person): mastersos-kiosk window-prepare <id>
      ExecStart: Chrome with the app's arguments (chrome_argv, as for a kiosk app), --kiosk, --ozone-platform=wayland,
                 --user-data-dir=$XDG_RUNTIME_DIR/mastersos-kiosk/<id>
      ExecStopPost (as the person): remove that directory
mastersos-kiosk window-prepare <id> (as the person)
  - makes an empty profile directory $XDG_RUNTIME_DIR/mastersos-kiosk/<id> (0700)
  - reads the desktop Chrome's Cookies database read-only (desktop.rs CHROME_USER_DATA; `mode=ro` with a busy timeout, as
    fact 17 read it while Chrome ran) and copies the persistent rows whose host_key is exactly the issuer's host (host-only;
    no domain cookie), unexpired, into a new Cookies database built with Chrome's schema (the handoff's fixed schema and its
    version check: another version copies nothing)
  - the issuer's host comes from the app's launch.json (`issuer_host`), which the kiosk step writes for a signed_in app from
    `school.oidc.issuer`: the person cannot read the broker's configuration (0600) and the request carries only <id>
  - no desktop database, or one it cannot read: copies nothing, and the window opens on the issuer's sign-in page
Shell (mastersos-managed extension, as the person)
  - a window is this person's kiosk window when its process's /proc/<pid>/cgroup is a unit
    system.slice/mastersos-kiosk-window-*-<own uid>.service. The person cannot move a process into a system unit's
    cgroup (fact 10), and the unit's Chrome stays in it (fact 11); an app id or WM_CLASS is not used, because any program
    can claim one (--class).
  - the first normal window of the unit is the kiosk window. A later window of the unit is judged once it is shown (the file
    chooser gets its parent after it is created, fact 15): one with a transient parent (a dialog) stays, any other is
    closed. A window of the person's own desktop Chrome can come from the unit's Chrome too (fact 12); it is closed the same
    way.
  - while the lock is on: the overview, the app grid and Alt+F2 do nothing; the switching, workspace, minimize and
    run-dialog keybindings have a handler that does nothing; notification banners are blocked; when focus goes to a window
    that is neither the kiosk window nor its dialog, that window is minimized and the kiosk window raised. Lock screen and
    Alt+F4 keep working.
  - the lock (rule 4) is on while such a window exists, and off when the last one is gone, for whatever reason; at release
    the keybindings get their own handlers back and the windows the lock minimized are restored
  - the extension must be loaded in the session: the desktop's shell runs in the mode `mastersos`, whose JSON lists it
Exit host (mastersos-agent kiosk exit-host, started by the exam extension inside the window)
  - when its own cgroup is a window unit, `exit` ends the window by ending that unit's Chrome, and never calls loginctl
```

### Why not the other ways

| Way | Why not |
|---|---|
| The broker's tokens | Fact 1: expired 10 minutes after the login, audience the laptop, readable by root only. Using them needs a token exchange at the issuer and a root service that hands tokens to user processes: more code on both sides for a weaker result. |
| The device says who is signed in (a device credential or a one-time code fetched by the agent) | Root on any laptop of the school could then name any person of the school, a teacher included. Rejected (see "Identity and threats"). |
| The desktop profile with `--app` or `--kiosk` | Facts 4 and 5: no policy of its own, Ctrl+N reaches the whole web, `--kiosk` is ignored. |
| A user unit | Fact 7: it cannot bind the policy directory on this base. |
| A second copy of the cookies written at login (`signin-import` with two targets) | Two stores that drift. Reading the desktop store when the window opens follows the person's later sign-out or sign-in. |

## Identity and threats

- **What the window carries is the issuer's own work.** The identity session in the window is the one the issuer created
  when this person signed in on the login card, in front of the person. The laptop never states who someone is; it carries
  the browser state of a sign-in that the issuer completed. The card starts empty for every login, `begin` forgets every
  earlier card, and the handoff gives the cookies only to the account whose name the card was opened for, within two
  minutes (`signin_handoff.rs`: `wipe`, `begin`, `claim_from_pam`; handoff design, "Security").
- **Root on the laptop** can read `token.json` and every person's cookie store, and so act as people who sign in on that
  laptop for as long as the issuer keeps their identity session alive. The 12 hours of the handoff are only the browser's
  expiry of its copy; the issuer checks its own session row, so a copied value works until the issuer ends that session
  (sign-out, revocation, or the issuer's own idle and absolute limits). That was already so before this design, through the
  handoff, and root could already capture what is typed on the card. Root cannot make a session for anyone who did not sign
  in there; the copy into the window gives root nothing it does not have. A design in which the device names the person gives root every person of the school.
- **Another person on the same laptop** cannot open a window as someone else. The unit's user comes from the peer's uid, the
  profile is in that uid's runtime directory, and the cookies come from that uid's own home.
- **Pages in the window** are held to the app's allow-list. The issuer's cookies are host-only `__Host-` cookies, so no
  other allowed host receives them.
- **The profile** is in `/run/user/<uid>` (tmpfs, 0700, the person's), removed when the window ends and with the runtime
  directory at logout.
- **A sign-out inside the window** ends the issuer's identity session, which the desktop browser shares: the desktop browser
  is signed out too, and the next opening shows the issuer's sign-in page. An app that should not sign the person out of the
  laptop's browser turns its sign-out into an exit through its `inject` script (`mastersos.exit()`).
- **After 12 hours, or after a sign-out,** the window opens on the issuer's sign-in page, inside the allow-list, and the
  person signs in there: a real sign-in, never one the device makes up.

## What goes away

- The branch `feat/kiosk-entry-code` (45fa5c2d, merged with master as 903bec6e) is not merged and is deleted:
  the entry-code service (`mastersos-kiosk-entry.socket`, `mastersos-kiosk-entry@.service`), `kiosk_entry.rs` and its
  client in `fetch.rs`, `mastersos.entryCode()` in the inject wrapper, the relay and the extensions, its section of
  `docs/protocol.md`, and its design `docs/specs/2026-12-06-kiosk-entry-code-design.md`. Its one independent fix (a kiosk
  account known by its recorded uid) is on master as cf09420b.
- On master nothing is removed: `in_session` stays for exam apps.
- `docs/protocol.md` does not change: there is no new wire message; the feature gate carries `kiosk_signed_in`.

## What changes when it is built

- `mastersos-bundle`: the key, the two checks, the feature string; `manifest-spec.md` and the settings reference.
- Kiosk step (`system/kiosk.rs`): a `signed_in` app gets its policy directory and launch description as today, and no
  account, AccountsService record, `namespace.conf` line or user drop-in.
- Desktop launchers (`system/desktop.rs`): a launcher for each `signed_in` app, in school accounts' sessions only.
- A new module `kiosk_window` (`serve`, `prepare`), the socket and service units, and their `check-tree.sh` entries.
- `kiosk exit-host`: the window case of rule 5.
- `mastersos-managed@mastersos.org`: the lock of rule 4.

## Tests first, then one VM round

Unit tests, each written failing first:

- the person is the peer's uid; a uid in the request is ignored; local, guest and `kiosk-*` uids are refused; an id that is
  not a `signed_in` app, or whose policy is not ready, is refused; a second request while a window runs starts nothing;
- the transient unit's properties: `User`, `BindsTo`/`After` on the person's seat0 session scope, the policy bind, the
  profile path, and no `DBUS_SESSION_BUS_ADDRESS`;
- `prepare` copies only unexpired host-only rows of the issuer host, copies nothing on a schema version it does not know or
  an unreadable store, and builds the profile 0700;
- `exit-host` in a window unit ends only the window (the regression this guards: today's `terminate_target` would end the
  person's whole graphical session through `loginctl show-user -p Display`);
- the shell's choice of kiosk window from a cgroup line, and its judgement of a later window of the unit (dialog kept,
  other closed), as pure functions with node tests.

VM acceptance, one round, on a school account against a test issuer:

1. A signs in on the card, opens the app from the grid: the app's `/me` (or equivalent) names A with the card's
   authentication time; no sign-in form is shown.
2. Super, Alt+Tab (held with real key events), Ctrl+N, a link with `target=_blank` and a notification: nothing but the
   window is shown; the extra Chrome window is closed.
3. Exit, then the window's close: back on A's desktop with A's earlier windows (minimized ones restored); the session
   still runs.
   The file chooser of an `<input type=file>` opens and stays.
4. Logging out with the window open, and logging in again at once: no window unit is left
   (`systemctl list-units 'mastersos-kiosk-window-*'`), and opening the app opens a window.
5. B signs in on the same laptop and opens the app: it names B.
6. A local account and the guest have no launcher; the socket refuses them when called by hand.
7. Chrome killed in the window: the lock is released.
8. A signs out inside the window, opens it again: the issuer's sign-in page is shown in the window.

Run on 2026-12-15 on a lab image of 45bbf496 against a test issuer, a teacher (A) and a student (B): all eight held. Item 3's
file chooser was refused by the kiosk policy until `AllowFileSelectionDialogs` followed `signed_in` (30b769fb); on that
image it was checked with the window's policy file changed by hand to the value the fix writes.

## Formal model, before any code

This is a protocol between processes and with outside programs (systemd, logind, GNOME Shell, Chrome), so it gets a TLA+ model
(`formal-verify`), written before the code, beside it: `core/mastersos-agent/src/kiosk_window/spec/KioskWindow.tla` with its
`.matrix` and `.mutations`, and a header naming the source lines and the commit they were read at (the repository has no
testing documentation; this section is the model's row).

- **The world:** two people A and B with their graphical sessions (log in, log out); the handoff that puts the issuer's
  cookie in a person's desktop store at login; each desktop store (no cookie, a live identity session, a dead one); the
  issuer's identity sessions (live, ended by a sign-out in either browser, expired); the socket service; per person the
  window unit (absent, preparing, running, stopping); the shell's lock per session; exit and a crash of Chrome; the user
  manager, which outlives a session by a delay and keeps running when the person logs in again within it (fact 13);
  Chrome leaving the unit's cgroup when given the session bus (fact 11).
- **Invariants:**
  - I1, identity: a running window of P holds only an identity session that P's own card login created;
  - I2, no window without its person: no window unit of P runs while P has no session;
  - I3, the lock is the window: in P's session the lock is on exactly while a window unit of P has a window;
  - I4, exit is local: no exit and no crash ends P's session;
  - I5, one window per person and app.
- **Mutations, each to be caught:** the uid taken from the request (B opens as A, I1); no `BindsTo` (a window outlives the
  logout, I2); `BindsTo=user@<uid>.service` (the design before fact 13: a window lives into the next session, I2); the
  session bus given to the unit (fact 11: the window leaves the cgroup and the lock lets go, I3); the lock keyed on an app
  id a program can set (I3); the exit host's present `terminate_target` (I4); copying domain cookies or another person's
  store (I1); a unit named per request rather than per person and app (two windows, I5); a kiosk account known by its
  display name rather than its recorded uid (the fix of cf09420b, I1).
- **The world as measured** (facts 4, 10 to 14; the model's header names them with the versions and the date).
- **Result (2026-12-15):** two people, at most two logins each, at most two requests per session (not both at once), and
  two people sharing a display name: 4.89 million states, the seven invariants (type, identity, no window without its
  session, the lock is the window, exit is local, one window, "open" means a window), the two liveness properties (a shown
  window gets the lock; the lock goes after the window), and 8 reachability checks pass; all 20 mutations are caught. A
  stopping unit (fact 16) and a start refused for an ending session (fact 19) are in the model. The properties were reviewed
  independently once; what stays unmodelled is in the model's header. Recheck with the `formal-verify` skill:
  `bash <skill-dir>/scripts/tlc-matrix.sh <abs path>/KioskWindow.matrix` and
  `python3 <skill-dir>/scripts/mutate.py <abs path>/KioskWindow.mutations`.

## Open

- An app's own sign-out inside the window signs the desktop browser out too (see "Identity and threats"); whether to turn it
  into an exit is the app's `inject` script's choice.
- Whether a fresh profile at every opening costs a heavy app too much downloading is measured in the VM round; the answer
  may move the profile into the person's home, which would keep it across openings and logins.
