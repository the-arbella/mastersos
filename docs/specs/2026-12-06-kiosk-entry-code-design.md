# Kiosk entry code

**Status:** design approved 2026-12-06 (no settings field: the app's inject script is the trigger). Built on
`feat/kiosk-entry-code`; merged after a real run against a server that offers `POST kiosk-entry`.

A server may offer a kiosk entry: a web app that a kiosk app opens and that has to know the session runs on one of the
school's own Devices, without a person signing in. The Device proves it with a **kiosk entry code**: a one-time
secret that the agent fetches with the Device's credential (protocol §3.10) and hands to that one kiosk session. The
session's start page sends it to the server in a request body and gets its own sign-in in return.

The code is good once, for 60 seconds, and a new fetch voids the previous one. It is a secret: it is never in a URL, a
file, an environment variable, the `inject` script, `managed_config` or a log, and nothing keeps it after it is handed
over. `inject` and `managed_config` are 0644 on every Device and readable by every account, so the settings cannot
carry it.

## 1. Which app gets a code

No settings key. The server decides by the Device's Group alone (it gets no body), so the Device must decide which
session may have the code: only a kiosk app whose `inject` script calls `mastersos.entryCode()`. The inject script is
the school's own, signed in its settings, and runs before any script of the page; no page script can reach the
call. A school that does not use a kiosk entry changes nothing; format 3 does not change.

## 2. The way the code travels

```
inject script ── mastersos.entryCode() ──► relay.js ──► platform extension ──► exam extension ──► exit host ──► root service ──► server
  (MAIN world)     wrapper's MessagePort     (isolated)   (background)           (background)      (kiosk account)  (socket, root)
```

1. **Inject wrapper** (`kiosk-platform/inject-wrapper.js`): `mastersos.entryCode()` returns a Promise of the code or
   `null`. It sends `"entry_code"` on the wrapper's own MessagePort, the channel `mastersos.exit()` already uses
   (kiosk platform design §6): relay.js takes the first channel of the document, and no page script ever holds its
   other end. The answer comes back on the same port and is read with `MessageEvent.prototype.data`'s getter captured
   at `document_start`, so a page script that replaces the getter later sees nothing. One call per page: a second call,
   or a call in a frame, resolves `null` without asking.
2. **relay.js** turns `"entry_code"` into the background's `{cmd:"entry_code"}` and posts
   `{entry_code: <code> | null}` back on the port; nothing goes to the window.
3. **Platform extension** (`kiosk-platform/background.js`): takes `{cmd:"entry_code"}` only from relay.js in the top
   frame of a page whose origin is exactly the origin of the app's `url` (the same gate as `managed.js`): not from
   other allowed hosts, subdomains, frames or the start page. It forwards to the exam extension, as it forwards exit.
4. **Exam extension** (`kiosk-extension/background.js`): takes it only from the platform extension named in its managed
   storage, as for exit, and sends one native message `{cmd:"entry_code"}` to the exit host
   `org.mastersos.kiosk_exit`. Platform extension ids differ per Device, so they cannot be in the image's host
   manifests; the exam extension's id is. No new host and no new allowlist entry.
5. **Exit host** (`mastersos-kiosk exit-host`, as the kiosk account): connects to `/run/mastersos-kiosk-entry/entry.sock`
   and answers `{"ok":true,"entry_code":"…"}` or `{"ok":false}`. It cannot read the Device's credential itself.
6. **Root service** (`mastersos-agent kiosk-entry serve`, `mastersos-kiosk-entry.socket`, `Accept=yes`):
   - who is asking comes from the peer credentials only, by the Get help host's rules: a kiosk app's account
     (`kiosk-<id>`, a uid in the kiosk range, recorded by the kiosk step);
   - once per login session: a kiosk account has exactly one logind session; its id is marked in
     `/run/mastersos-kiosk-entry-issued/` (an empty file, created exclusively) before the server is asked, so a second
     or concurrent request in the session gets `null`. Session ids are not reused within a boot, `/run` starts empty;
   - then `POST <device API>/kiosk-entry` with the fetch token and the device headers, and the code onto the
     connection. One journal line says for which app a code was handed over, or why not; never the code.

Each step checks the code's shape (43 base64url characters) and passes on nothing else.

## 3. What the inject script does with it

The school's (or the server's sample) inject script, in the app's top frame:

```js
const post = window.fetch.bind(window); // captured before any page script
mastersos.entryCode().then((code) => {
  if (code === null) return; // no kiosk entry on this Device: show the page's own message
  post("https://<the server's entry endpoint>", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ entry_code: code }),
    credentials: "include",
  });
});
```

Capture what it uses (`fetch`, `JSON.stringify`) at the top, before the page's scripts run; do not store the code
anywhere. If that POST fails, the student leaves with Exit and opens the app again: a new session gets a new code.

## 4. Not covered

- The server's endpoint and its sample script are the server's.
- No retry inside a session, by design (§2, once per login session).
