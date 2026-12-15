// The signed-in kiosk window's lock, its pure logic (design docs/specs/2026-12-14-signed-in-kiosk-window-design.md,
// "Shell"): which window is the kiosk window, what happens to a new window and to focus while it is open, and which
// keybindings are blocked. No GNOME imports: image/tests/window-lock-model-test.mjs runs it under node; window-lock.js
// wires it into the shell.
//
// A window is the person's kiosk window when its process's cgroup is the unit the agent starts for it,
// system.slice/mastersos-kiosk-window-<id>-<own uid>.service: the person cannot move a process into a system unit's
// cgroup (fact 10), and the unit's Chrome stays in it (fact 11). An app id or WM_CLASS is never used: any program can
// claim one.

const UNIT_LINE = /^0::\/system\.slice\/mastersos-kiosk-window-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?-(\d+)\.service$/m;

// Whether `/proc/<pid>/cgroup` (its text) puts the process in a window unit of `uid`.
export function isWindowCgroup(text, uid) {
    const m = UNIT_LINE.exec(text);
    return m !== null && Number(m[1]) === uid;
}

// A window just created. `ours`: its process is in a window unit of this person; `normal`: Meta.WindowType.NORMAL;
// `transient`: it has a parent; `haveKiosk`: the kiosk window is already there. Returns
//   'kiosk'      the kiosk window (the first normal one of the unit): the lock goes on;
//   'dialog'     a dialog of the unit: it stays;
//   'when-shown' a later normal window of the unit: judged by onShown (the file chooser gets its parent only then, fact 15);
//   'other'      not the unit's: left to onFocus.
export function onCreated({ours, normal, transient, haveKiosk}) {
    if (!ours)
        return 'other';
    if (!normal || transient)
        return 'dialog';
    return haveKiosk ? 'when-shown' : 'kiosk';
}

// A later window of the unit, once shown: 'keep' a dialog, 'close' anything else (Ctrl+N, target=_blank, a desktop Chrome
// window the unit's Chrome opened, fact 12).
export function onShown({transient}) {
    return transient ? 'keep' : 'close';
}

// Focus moved. `locked`: the lock is on; `isKiosk`: the focus is the kiosk window; `ours`, `transient`: of the unit, a
// dialog; `none`: no window has focus. Returns 'none', 'raise' (the kiosk window again) or 'minimize-and-raise' (the
// focused window first). A window of the unit is never minimized: it is either a dialog or closed once shown.
export function onFocus({locked, isKiosk, ours, transient, none}) {
    if (!locked || isKiosk)
        return 'none';
    if (none)
        return 'raise';
    if (ours)
        return transient ? 'none' : 'raise';
    return 'minimize-and-raise';
}

const BLOCKED = new Set(['show-desktop', 'minimize', 'toggle-overview', 'toggle-application-view', 'toggle-message-tray',
    'focus-active-notification', 'toggle-quick-settings', 'open-application-menu', 'panel-run-dialog', 'panel-main-menu',
    'activate-window-menu', 'begin-move', 'begin-resize', 'unmaximize', 'toggle-fullscreen', 'toggle-maximized',
    'maximize', 'toggle-above', 'toggle-on-all-workspaces']);
const BLOCKED_PREFIX = ['switch-applications', 'switch-windows', 'switch-group', 'switch-panels', 'cycle-', 'switch-to-',
    'move-to-', 'shift-overview-'];

// Whether the lock blocks the keybinding `name` (mutter's and the shell's names). Closing the window, the lock screen,
// logging out, the input source and screenshots stay.
export function blocksKeybinding(name) {
    return BLOCKED.has(name) || BLOCKED_PREFIX.some(p => name.startsWith(p));
}
