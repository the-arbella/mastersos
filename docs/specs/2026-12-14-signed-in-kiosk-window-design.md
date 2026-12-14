# A kiosk app opened from the desktop as the signed-in person (design)

2026-12-14 · Status: proposed, waits for approval · Size: medium (agent: settings, kiosk step, one root socket service, one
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
8. Not established: Alt+Tab. `qm sendkey alt-tab` presses and releases at once and showed no change; the VM acceptance holds
   the key with real key events.
9. Not measured: the lock of rule 4. Whether the managed shell extension can hold the overview, app switching, notification
   banners and other windows away while the window is open is inferred from GNOME Shell's interfaces, not run. It is the first
   thing the build proves (VM acceptance, step 2).

Facts 1 and 4 to 7 decide the design: the broker's tokens are no use to an app, the window needs its own profile and its own
policy, that needs a system unit, and the person's sign-in can be carried as the issuer's own cookies.

## Rules

1. **One new key, `signed_in = true`, on a web kiosk app** (`url`). Such an app is listed in the app grid of a school
   account's session (an authd account, a name with `@`), and nowhere else: not on the login screen, not for local
   accounts, not for the guest.
2. **Opening it opens one fullscreen window in the person's own session**, running as the person, with a profile of its own
   and the app's own Chrome policy: the allow-list, the exam extension and the platform extension, the policy the kiosk step
   writes for every kiosk app today. One window per person per app; opening it again brings nothing new.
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

- `kiosk_signed_in_invalid` (error): `signed_in = true` with `exec`, `pwa` or `android`, or with `login_screen` or
  `in_session` written at all (neither means anything for this app).
- `kiosk_signed_in_without_sso` (warning): a device config that lists the app but whose `login_methods` has no `sso`, or a
  school without `[school.oidc]`: nobody on those machines can open it.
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
  - holds a lock per uid; a window unit of this uid and app already running: answers "open" and starts nothing
  - starts a transient system unit, mastersos-kiosk-window-<id>-<uid>.service (systemd-run):
      User=<uid>, BindsTo=user@<uid>.service, After=user@<uid>.service,
      BindReadOnlyPaths=<public dir>/<id>/policies:/etc/opt/chrome/policies/managed,
      XDG_RUNTIME_DIR=/run/user/<uid>, WAYLAND_DISPLAY from the person's session, HOME=<the person's home>,
      DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/<uid>/bus (without it Chrome logged bus failures in the probe, and
      portals such as the file chooser need it),
      ExecStartPre (as the person): mastersos-kiosk window-prepare <id>
      ExecStart: Chrome with the app's arguments (chrome_argv, as for a kiosk app), --kiosk, --ozone-platform=wayland,
                 --user-data-dir=$XDG_RUNTIME_DIR/mastersos-kiosk/<id>
      ExecStopPost (as the person): remove that directory
mastersos-kiosk window-prepare <id> (as the person)
  - makes an empty profile directory $XDG_RUNTIME_DIR/mastersos-kiosk/<id> (0700)
  - reads the desktop Chrome's Cookies database read-only (desktop.rs CHROME_USER_DATA) and copies the rows whose host_key
    is exactly the issuer's host (host-only; no domain cookie), unexpired, into a new Cookies database built with Chrome's
    schema (the handoff's fixed schema and its version check: another version copies nothing)
  - no desktop database, or one it cannot read: copies nothing, and the window opens on the issuer's sign-in page
Shell (mastersos-managed extension, as the person)
  - a window is this person's kiosk window when its process's /proc/<pid>/cgroup is a unit
    system.slice/mastersos-kiosk-window-*-<own uid>.service. The person cannot move a process into a system unit's
    cgroup; an app id or WM_CLASS is not used, because any program can claim one (--class).
  - the lock (rule 4) is on while such a window exists, and off when the last one is gone, for whatever reason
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
- the transient unit's properties: `User`, `BindsTo`/`After` on `user@<uid>.service`, the policy bind, the profile path;
- `prepare` copies only unexpired host-only rows of the issuer host, copies nothing on a schema version it does not know or
  an unreadable store, and builds the profile 0700;
- `exit-host` in a window unit ends only the window (the regression this guards: today's `terminate_target` would end the
  person's whole graphical session through `loginctl show-user -p Display`);
- the shell's choice of kiosk window from a cgroup line, as a pure function with node tests.

VM acceptance, one round, on a school account against a test issuer:

1. A signs in on the card, opens the app from the grid: the app's `/me` (or equivalent) names A with the card's
   authentication time; no sign-in form is shown.
2. Super, Alt+Tab (held with real key events), Ctrl+N, a link with `target=_blank` and a notification: nothing but the
   window is shown; the extra Chrome window is closed.
3. Exit, then the window's close: back on A's desktop with A's earlier windows; the session still runs.
4. Logging out with the window open: no window unit is left (`systemctl list-units 'mastersos-kiosk-window-*'`).
5. B signs in on the same laptop and opens the app: it names B.
6. A local account and the guest have no launcher; the socket refuses them when called by hand.
7. Chrome killed in the window: the lock is released.
8. A signs out inside the window, opens it again: the issuer's sign-in page is shown in the window.

## Formal model, before any code

This is a protocol between processes and with outside programs (systemd, logind, GNOME Shell, Chrome), so it gets a TLA+ model
(`formal-verify`), written before the code, beside it: `core/mastersos-agent/src/kiosk_window/spec/KioskWindow.tla` with its
`.matrix` and `.mutations`, a row in the repository's testing documentation, and a header naming the source lines and the
commit they were read at.

- **The world:** two people A and B with their graphical sessions (log in, log out); the handoff that puts the issuer's
  cookie in a person's desktop store at login; each desktop store (no cookie, a live identity session, a dead one); the
  issuer's identity sessions (live, ended by a sign-out in either browser, expired); the socket service; per person the
  window unit (absent, preparing, running, stopping); the shell's lock per session; exit and a crash of Chrome.
- **Invariants:**
  - I1, identity: a running window of P holds only an identity session that P's own card login created;
  - I2, no window without its person: no window unit of P runs while P has no session;
  - I3, the lock is the window: in P's session the lock is on exactly while a window unit of P has a window;
  - I4, exit is local: no exit and no crash ends P's session;
  - I5, one window per person and app.
- **Mutations, each to be caught:** the uid taken from the request (B opens as A, I1); no `BindsTo` (a window outlives the
  logout, I2); the lock keyed on an app id a program can set (I3); the exit host's present `terminate_target` (I4);
  copying domain cookies or another person's store (I1); check-then-start with no per-uid lock (two windows, I5).
- **Measured before modelling, not assumed, with versions and the date in the header:** what systemd does to a unit with
  `BindsTo=user@<uid>.service` at logout with linger off; that a person's process cannot be moved into a system unit's
  cgroup; Chrome's single instance per user data directory (fact 4); the order in which logind ends the session and
  `user@<uid>.service`.

## Open

- An app's own sign-out inside the window signs the desktop browser out too (see "Identity and threats"); whether to turn it
  into an exit is the app's `inject` script's choice.
- Whether a fresh profile at every opening costs a heavy app too much downloading is measured in the VM round; the answer
  may move the profile into the person's home, which would keep it across openings and logins.
