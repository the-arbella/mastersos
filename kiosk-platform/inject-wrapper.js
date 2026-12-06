// MastersOS kiosk inject script (design docs/specs/2026-11-06-kiosk-platform-inject-design.md §3.4, §6). The agent
// puts the school's inject file where the marker line is and this whole file becomes the platform extension's inject.js:
// MAIN world, document_start, every frame on the app's hosts, before any page script.
//
// The school's script runs inside a function: its top-level var and function declarations are not globals (write
// window.name = ... for that). It gets one parameter, mastersos, frozen:
//   mastersos.exit()  ends the kiosk session, as the Exit button does but without asking (top frame only; in a frame
//                     it does nothing). Only code that holds mastersos can do this: relay.js takes the first channel
//                     of the document, which is this one, and no page script ever has its other end.
//   mastersos.entryCode()
//                     a Promise of this kiosk session's one-time entry code (a string), or null
//                     (docs/specs/2026-12-06-kiosk-entry-code-design.md). The Device asks its server for it, once per
//                     session, and only for the top frame of the app's own origin (the exact origin of its url); a
//                     second call in the page, a frame, another origin, or a Device without a kiosk entry gets null.
//                     The code is good once, for 60 seconds: send it at once, in a POST body, never in a URL, and do not
//                     keep it. It comes back on the same channel, read with the getter captured here.
// The captured functions below are taken before any page script can replace them.
(() => {
  const apply = Reflect.apply;
  const PromiseCtor = Promise;
  let send = null;
  let port = null;
  let asked = false;
  let pending = null;
  if (window === window.top) {
    try {
      send = MessagePort.prototype.postMessage;
      const dataOf = Object.getOwnPropertyDescriptor(MessageEvent.prototype, "data").get;
      const channel = new MessageChannel();
      port = channel.port1;
      port.onmessage = (m) => {
        const d = apply(dataOf, m, []);
        const done = pending;
        pending = null;
        if (!done) return;
        const code = d !== null && typeof d === "object" ? d.entry_code : null;
        done(typeof code === "string" ? code : null);
      };
      window.postMessage({ type: "MASTERSOS_EXIT_PORT" }, window.location.origin, [channel.port2]);
    } catch {
      port = null;
    }
  }
  const mastersos = Object.freeze({
    exit() {
      if (port && send) apply(send, port, ["exit"]);
    },
    entryCode() {
      if (asked || !port || !send) return PromiseCtor.resolve(null);
      asked = true;
      return new PromiseCtor((resolve) => {
        pending = resolve;
        apply(send, port, ["entry_code"]);
      });
    },
  });
  (function (mastersos) {
// @@MASTERSOS_INJECT@@
  }).call(window, mastersos);
})();
