---------------------------- MODULE KioskWindow ----------------------------
(***************************************************************************)
(* A kiosk app opened from the desktop as the signed-in person: the root   *)
(* socket service, the transient window unit, the cookie copy, Chrome, the *)
(* shell's lock and the exit host, against logind and systemd as measured. *)
(*                                                                         *)
(* Follows docs/specs/2026-12-14-signed-in-kiosk-window-design.md, "How",  *)
(* "Identity and threats" and "Formal model", and the code:                *)
(*  - core/mastersos-agent/src/kiosk_window.rs: unit_name 166, unit_argv   *)
(*    179-217 (UnitName, UnitBinding, UnitHasBus, UnitUser), serve 221-257 *)
(*    (ServeStart, ServeAnswersOpen, the wait on a stopping unit),         *)
(*    serve_main 448 (the peer's uid from SO_PEERCRED), prepare and        *)
(*    copy_cookies 483-539 (Prepare: the person's own store, the issuer's  *)
(*    host only).                                                          *)
(*  - core/mastersos-agent/src/kiosk_session.rs: window_unit 284,          *)
(*    terminate_target 297, terminate 324 (ExitEnds).                      *)
(*  - core/mastersos-agent/src/signin_handoff.rs begin/claim_from_pam (the *)
(*    handoff that fills a person's desktop store at login).               *)
(*  - mastersos-managed@mastersos.org/window-lock-model.js isWindowCgroup  *)
(*    14 and window-lock.js (the shell's lock: a window is the kiosk       *)
(*    window by its cgroup).                                               *)
(* Source read at 45bbf496.                                                *)
(*                                                                         *)
(* The world, measured 2026-12-14 on MastersOS image 20261211.4 (Ubuntu    *)
(* 26.04), systemd 259.9-0ubuntu0.1, GNOME Shell and mutter 50.1, Google   *)
(* Chrome 159.0.8154.58, linger off (design facts 4, 10 to 14):            *)
(*  - W1 a person's process cannot enter a system unit's cgroup: windows   *)
(*    of the person's own programs are never in a window unit's cgroup.    *)
(*  - W2 given the session bus, Chrome moves itself into a scope of the    *)
(*    person's user manager (action ChromeLeavesUnit); without it, never.  *)
(*  - W3 one Chrome per user data directory (the unit's name is per person *)
(*    and app, so systemd refuses a second unit of the same name).         *)
(*  - W4 logind removes a session; the user manager stays up a delay       *)
(*    longer (StopUserManager), and never stops when the person logs in    *)
(*    again within it. A unit bound to the session scope stops in the     *)
(*    same step that removes the session.                                  *)
(*  - W5 Chrome exits when its session's compositor goes (Compositor-     *)
(*    Ends comes before SessionRemoved).                                   *)
(*  - W6 (fact 16, 2026-12-15) systemd refuses a unit's name while a unit  *)
(*    of that name is active or stopping (ExecStopPost); with --collect a  *)
(*    failed one leaves at once. A stopping unit is the state "stopping"   *)
(*    until UnitGone.                                                      *)
(*  - W7 (fact 19, 2026-12-15) a unit bound to a session scope does not    *)
(*    start once the scope's stop job is queued or the scope is gone       *)
(*    (ServeStart's binding check).                                        *)
(* Assumed, not measured: a process of person P cannot reach the           *)
(* compositor of another person's session (/run/user/<uid> is 0700), so a  *)
(* unit's Chrome shows a window only when its user is the seat's person.   *)
(* One seat, one graphical session at a time (no user switching). One      *)
(* signed_in app (I5 per person). Cookie filtering by host (host-only, the *)
(* issuer's host, unexpired) is sequential and left to unit tests: a store *)
(* here holds only identity sessions, each owned by the person whose own   *)
(* sign-in created it.                                                     *)
(*                                                                         *)
(* Not modelled (reviewed 2026-12-15, left open): dead or expired identity *)
(* sessions; the exit host's own refusal of a caller outside a unit;       *)
(* serve's 10 s limit on waiting for a stopping unit ("busy" is a refusal, *)
(* which the model's serve already has). Found redundant here, so the      *)
(* design drops a per-uid lock: the unit's name alone refuses a second     *)
(* window (OneWindow; after a refused start serve looks at the unit        *)
(* again). Serve's session check against a lingering process is also       *)
(* covered by the BindsTo on its session; the code keeps it for its answer *)
(* to the caller.                                                          *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS People,      \* school accounts, e.g. {a, b}
          MaxLogins,   \* logins per person
          MaxReq,      \* window requests per session
          SharedName   \* TRUE: the two people have the same display name

None == "none"
\* The design's choices, written once. Mutations replace these lines.
UnitBinding == "session"          \* BindsTo=session-<id>.scope (not user@<uid>.service)
UnitHasBus == FALSE               \* no DBUS_SESSION_BUS_ADDRESS in the unit (fact 11)
UnitName(p, k) == p               \* mastersos-kiosk-window-<id>-<uid>: one name per person and app
UnitUser(r) == r.who              \* the peer's uid from SO_PEERCRED; whatever the request's bytes claim is ignored
\* serve answers "open" for an existing unit of the name only while it is not stopping; a stopping one is waited for
\* (fact 16: systemd refuses the name alike while the unit is active, failed or deactivating).
ServeAnswersOpen(u) == u.st # "stopping"
\* The exit host (mastersos-kiosk-exit): a caller in a window unit's cgroup ends that unit; any other caller is today's
\* kiosk session and gets terminate_target, which ends the session.
ExitEnds(u) == IF u.cg = "unit" THEN "window" ELSE "session"

Name(p) == IF SharedName THEN "same" ELSE p
Ident == [owner : People, n : 1..MaxLogins]
UnitStates == {"preparing", "ready", "running", "stopping"}
Unit == [name : (People \X (1..MaxReq)) \cup People, user : People, who : People, claim : People, sess : Nat,
         st : UnitStates, ck : SUBSET Ident, cg : {"unit", "scope"}]

VARIABLES
  seat,     \* person of the graphical session on seat0, or None
  sstate,   \* that session: "none" | "live" | "closing" (compositor gone, logind not yet done)
  sid,      \* id of the latest session (logind's session id)
  umgr,     \* umgr[p]: p's user manager (user@<uid>.service) runs
  logins,   \* logins[p]: logins so far
  store,    \* store[p]: identity sessions in p's desktop Chrome cookie store
  reqs,     \* window requests in the socket service: [who (SO_PEERCRED), claim (any bytes), sess, k, pc]
  nreq,     \* requests made in the current session
  units,    \* running window units
  fake,     \* fake[p]: p's own program shows a window claiming the app's id (any program can, --class)
  lock,     \* lock[p]: the shell's lock in p's session
  pending,  \* pending[p]: a window event the shell has not handled yet
  ended     \* ended[p]: how p's last session ended: "none" | "logout" | "exit"

session == <<seat, sstate, sid, umgr, logins, store, nreq>>
service == <<reqs, units>>
shell == <<fake, lock, pending>>
vars == <<session, service, shell, ended>>

\* The design's choice of whose store prepare reads (a mutation replaces this line).
StoreRead(u) == store[u.user]     \* prepare runs as the unit's user and reads that user's home

Live == sstate = "live"
OnSeat(p) == seat = p /\ Live
UnitsOf(p) == {u \in units : u.user = p}
\* A window of p's kiosk is shown in the seat's session.
Shown(u) == u.st = "running"
\* The shell's test of a window (design "How", Shell): its process's cgroup is p's window unit.
KioskWindowIn(p) == \E u \in units : Shown(u) /\ u.user = p /\ u.cg = "unit"
Identified(p) == KioskWindowIn(p)
Touch(p) == pending' = [pending EXCEPT ![p] = TRUE]
\* systemd's stop job: the unit keeps its name until ExecStopPost is done (UnitGone).
Stopping(u) == [u EXCEPT !.st = "stopping"]
Named(r) == {u \in units : u.name = UnitName(r.who, r.k)}

TypeOK ==
  /\ seat \in People \cup {None}
  /\ sstate \in {"none", "live", "closing"}
  /\ (seat = None) <=> (sstate = "none")
  /\ sid \in Nat
  /\ umgr \in [People -> BOOLEAN]
  /\ logins \in [People -> 0..MaxLogins]
  /\ store \in [People -> SUBSET Ident]
  /\ nreq \in 0..MaxReq
  /\ units \subseteq Unit
  /\ \A r \in reqs : r.who \in People /\ r.claim \in People /\ r.pc \in {"check", "start", "badopen"}
  /\ fake \in [People -> BOOLEAN]
  /\ lock \in [People -> BOOLEAN]
  /\ pending \in [People -> BOOLEAN]
  /\ ended \in [People -> {"none", "logout", "exit"}]

Init ==
  /\ seat = None /\ sstate = "none" /\ sid = 0
  /\ umgr = [p \in People |-> FALSE]
  /\ logins = [p \in People |-> 0]
  /\ store = [p \in People |-> {}]
  /\ reqs = {} /\ nreq = 0 /\ units = {}
  /\ fake = [p \in People |-> FALSE]
  /\ lock = [p \in People |-> FALSE]
  /\ pending = [p \in People |-> FALSE]
  /\ ended = [p \in People |-> "none"]

(* Card login: the issuer creates p's identity session in front of p; the *)
(* handoff puts it into p's own desktop store (signin_handoff begin and   *)
(* claim_from_pam: only the account the card was opened for).            *)
Login(p) ==
  /\ seat = None /\ logins[p] < MaxLogins
  /\ seat' = p /\ sstate' = "live" /\ sid' = sid + 1
  /\ umgr' = [umgr EXCEPT ![p] = TRUE]
  /\ logins' = [logins EXCEPT ![p] = @ + 1]
  /\ store' = [store EXCEPT ![p] = {[owner |-> p, n |-> logins[p] + 1]}]
  /\ nreq' = 0
  /\ UNCHANGED <<service, shell, ended>>

\* A sign-out (in either browser) or the issuer's expiry: the store keeps a dead value; ownership does not change.
\* The person opens the app from the grid: one request to the socket.
\* p's process asks: from p's live session, or a process of p that outlives p's session (fact 13), which has none (0).
Request(p, c) ==
  /\ (OnSeat(p) \/ umgr[p]) /\ nreq < MaxReq
  /\ reqs' = reqs \cup {[who |-> p, claim |-> c, sess |-> IF OnSeat(p) THEN sid ELSE 0, k |-> nreq + 1, pc |-> "check"]}
  /\ nreq' = nreq + 1
  /\ UNCHANGED <<seat, sstate, sid, umgr, logins, store, units, shell, ended>>

(* serve: the peer must have the live seat0 session the request came from; *)
(* a unit of that name answers "open" (ServeAnswersOpen), and the answer   *)
(* is wrong when no window is coming (it is kept as "badopen").           *)
Answer(r, u) == IF u.st = "stopping" THEN (reqs \ {r}) \cup {[r EXCEPT !.pc = "badopen"]} ELSE reqs \ {r}
ServeCheck(r) ==
  /\ r \in reqs /\ r.pc = "check"
  /\ IF ~(OnSeat(r.who) /\ sid = r.sess)
       THEN reqs' = reqs \ {r}
       ELSE IF \E u \in Named(r) : ServeAnswersOpen(u)
         THEN reqs' = Answer(r, CHOOSE u \in Named(r) : TRUE)
         ELSE reqs' = (reqs \ {r}) \cup {[r EXCEPT !.pc = "start"]}
  /\ UNCHANGED <<session, units, shell, ended>>

(* systemd-run (--collect): a unit of an existing name is refused, as  *)
(* fact 16 measured; serve then answers "open" or waits for a stopping    *)
(* unit to go. A unit bound to a session scope that is gone stops at once, *)
(* so it is not started.                                                  *)
ServeStart(r) ==
  /\ r \in reqs /\ r.pc = "start"
  /\ \A u \in Named(r) : ServeAnswersOpen(u)
  /\ reqs' = IF Named(r) = {} THEN reqs \ {r} ELSE Answer(r, CHOOSE u \in Named(r) : TRUE)
  /\ IF /\ Named(r) = {}
        /\ (UnitBinding = "session" => (Live /\ sid = r.sess))
       THEN units' = units \cup {[name |-> UnitName(r.who, r.k), user |-> UnitUser(r), who |-> r.who, claim |-> r.claim, sess |-> r.sess,
                                  st |-> "preparing", ck |-> {}, cg |-> "unit"]}
       ELSE units' = units
  /\ UNCHANGED <<session, shell, ended>>

\* ExecStartPre, as the unit's user: an empty profile, the issuer host's cookies copied from the desktop store.
Prepare(u) ==
  /\ u \in units /\ u.st = "preparing"
  /\ units' = (units \ {u}) \cup {[u EXCEPT !.st = "ready", !.ck = StoreRead(u)]}
  /\ UNCHANGED <<session, reqs, shell, ended>>

(* ExecStart: Chrome on wayland-0 of the unit user's runtime directory. It *)
(* shows a window only in that user's live session; otherwise it exits and *)
(* the unit ends.                                                          *)
ChromeStart(u) ==
  /\ u \in units /\ u.st = "ready"
  /\ IF OnSeat(u.user)
       THEN /\ units' = (units \ {u}) \cup {[u EXCEPT !.st = "running"]}
            /\ Touch(u.user)
       ELSE /\ units' = (units \ {u}) \cup {Stopping(u)}
            /\ UNCHANGED pending
  /\ UNCHANGED <<session, reqs, fake, lock, ended>>

\* W2: Chrome given the session bus asks the user manager for its own scope and leaves the unit's cgroup.
ChromeLeavesUnit(u) ==
  /\ UnitHasBus /\ u \in units /\ u.st \in {"ready", "running"} /\ u.cg = "unit" /\ umgr[u.user]
  /\ units' = (units \ {u}) \cup {[u EXCEPT !.cg = "scope"]}
  /\ UNCHANGED <<session, reqs, shell, ended>>

\* Exit (the exam extension's button or mastersos.exit()) goes through the exit host; closing the window or Chrome
\* crashing ends the unit without it.
WindowEnds(u, how) ==
  /\ u \in units /\ Shown(u)
  /\ units' = (units \ {u}) \cup {Stopping(u)}
  /\ Touch(u.user)
  /\ IF how = "exit" /\ ExitEnds(u) = "session" /\ OnSeat(u.user)
       THEN /\ sstate' = "closing"
            /\ ended' = [ended EXCEPT ![u.user] = "exit"]
       ELSE UNCHANGED <<sstate, ended>>
  /\ UNCHANGED <<seat, sid, umgr, logins, store, nreq, reqs, fake, lock>>

\* ExecStartPre fails, or Chrome fails before it shows a window: the unit ends.
UnitFails(u) ==
  /\ u \in units /\ u.st \in {"preparing", "ready"}
  /\ units' = (units \ {u}) \cup {Stopping(u)}
  /\ UNCHANGED <<session, reqs, shell, ended>>

\* ExecStopPost is done: the unit and its name are gone (--collect: also after a failure).
UnitGone(u) ==
  /\ u \in units /\ u.st = "stopping"
  /\ units' = units \ {u}
  /\ UNCHANGED <<session, reqs, shell, ended>>

\* Any program of the person can show a window claiming the app's id; it is never in a unit's cgroup (W1).
FakeWindow(p) ==
  /\ OnSeat(p) /\ ~fake[p]
  /\ fake' = [fake EXCEPT ![p] = TRUE]
  /\ Touch(p)
  /\ UNCHANGED <<session, service, lock, ended>>

\* The shell handles window-created and unmanaged: the lock follows its test of the windows.
ShellSync(p) ==
  /\ OnSeat(p) /\ pending[p]
  /\ lock' = [lock EXCEPT ![p] = Identified(p)]
  /\ pending' = [pending EXCEPT ![p] = FALSE]
  /\ UNCHANGED <<session, service, fake, ended>>

(* Logout: the compositor goes first; Chrome sees the broken connection and *)
(* exits (W5); then logind removes the session and stops the units bound to *)
(* its scope in the same step (W4).                                        *)
Logout(p) ==
  /\ OnSeat(p)
  /\ sstate' = "closing"
  /\ ended' = [ended EXCEPT ![p] = "logout"]
  /\ UNCHANGED <<seat, sid, umgr, logins, store, nreq, service, shell>>

ChromeLosesCompositor(u) ==
  /\ u \in units /\ Shown(u) /\ sstate = "closing"
  /\ units' = (units \ {u}) \cup {Stopping(u)}
  /\ UNCHANGED <<session, reqs, shell, ended>>

SessionRemoved ==
  /\ sstate = "closing"
  /\ seat' = None /\ sstate' = "none"
  /\ units' = IF UnitBinding = "session" THEN {IF u.sess = sid THEN Stopping(u) ELSE u : u \in units} ELSE units
  /\ fake' = [p \in People |-> FALSE]
  /\ lock' = [p \in People |-> FALSE]
  /\ pending' = [p \in People |-> FALSE]
  /\ UNCHANGED <<sid, umgr, logins, store, nreq, reqs, ended>>

\* W4: the user manager stops a delay after p's last session, unless p logged in again; units bound to it stop with it.
StopUserManager(p) ==
  /\ umgr[p] /\ seat # p
  /\ umgr' = [umgr EXCEPT ![p] = FALSE]
  /\ units' = IF UnitBinding = "user" THEN {IF u.user = p THEN Stopping(u) ELSE u : u \in units} ELSE units
  /\ UNCHANGED <<seat, sstate, sid, logins, store, nreq, reqs, shell, ended>>

\* The bound on logins is spent and nobody is on the seat: the run ends (a stutter, so TLC does not call it a deadlock).
Done ==
  /\ seat = None /\ \A p \in People : logins[p] = MaxLogins
  /\ UNCHANGED vars

Next ==
  \/ Done
  \/ \E p \in People : Login(p) \/ FakeWindow(p) \/ ShellSync(p) \/ Logout(p) \/ StopUserManager(p)
  \/ \E p, c \in People : Request(p, c)
  \/ \E r \in reqs : ServeCheck(r) \/ ServeStart(r)
  \/ \E u \in units : Prepare(u) \/ ChromeStart(u) \/ ChromeLeavesUnit(u) \/ UnitFails(u) \/ ChromeLosesCompositor(u)
  \/ \E u \in units : UnitGone(u)
  \/ \E u \in units, how \in {"exit", "close"} : WindowEnds(u, how)
  \/ SessionRemoved

Fair ==
  /\ \A p \in People : WF_vars(ShellSync(p)) /\ WF_vars(StopUserManager(p))
  /\ WF_vars(SessionRemoved)
  /\ WF_vars(\E u \in units : UnitGone(u))
  /\ WF_vars(\E r \in reqs : ServeCheck(r) \/ ServeStart(r))

Spec == Init /\ [][Next]_vars /\ Fair

(***************************************************************************)
(* Properties                                                              *)
(***************************************************************************)
\* I1: a window holds only identity sessions that its own person's sign-in created, runs as the person who asked for it,
\* and is shown only in that person's session.
Identity ==
  \A u \in units : (\A i \in u.ck : i.owner = u.user) /\ u.user = u.who /\ (Shown(u) => seat = u.user)

\* I2: a window unit belongs to its person's current session: none is left from an earlier session or without one.
NoWindowWithoutItsSession ==
  \A u \in units : u.st # "stopping" => (u.sess = sid /\ seat = u.user /\ sstate # "none")

\* An "open" answer means a window of that person and app is there or coming, never one that is stopping.
OpenMeansAWindow == \A r \in reqs : r.pc # "badopen"

\* I3: once the shell has handled the window events, the lock is on exactly while a kiosk window of the person is shown.
LockIsTheWindow ==
  \A p \in People : (OnSeat(p) /\ ~pending[p]) =>
                      (lock[p] <=> \E u \in units : Shown(u) /\ u.user = p)

\* I4: no exit and no crash of the window ends the person's session.
ExitIsLocal == \A p \in People : ended[p] # "exit"

\* I5: one window unit per person (and app).
OneWindow == \A p \in People : Cardinality(UnitsOf(p)) <= 1

\* Liveness: a shown window gets the lock, and the lock goes when the window has gone.
ShownGetsLock ==
  \A p \in People : [](KioskWindowIn(p) /\ OnSeat(p) ~> (lock[p] \/ ~KioskWindowIn(p) \/ ~OnSeat(p)))
LockLetsGo ==
  \A p \in People : []((lock[p] /\ ~KioskWindowIn(p)) => <>(~lock[p] \/ KioskWindowIn(p)))

\* States the properties depend on.
WindowShown == \E u \in units : Shown(u) /\ lock[u.user]
WindowShownAfterRelogin == \E u \in units : Shown(u) /\ lock[u.user] /\ logins[u.user] = 2
LingeringRequest == \E r \in reqs : r.sess = 0
RequestMeetsStopping == \E r \in reqs : r.pc \in {"check", "start"} /\ \E u \in Named(r) : u.st = "stopping"
TwoRequestsInFlight == \E r1, r2 \in reqs : r1 # r2 /\ r1.who = r2.who
ManagerOutlivesSession == \E p \in People : seat = None /\ logins[p] > 0 /\ umgr[p]
PreparingAtLogout == \E u \in units : u.st \in {"preparing", "ready"} /\ sstate = "closing"
FakeOnly == \E p \in People : fake[p] /\ ~pending[p] /\ OnSeat(p) /\ ~lock[p]
=============================================================================
