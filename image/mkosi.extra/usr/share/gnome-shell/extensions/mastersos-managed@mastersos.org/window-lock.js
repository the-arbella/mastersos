// The signed-in kiosk window's lock in the person's session (design docs/specs/2026-12-14-signed-in-kiosk-window-design.md,
// "Shell", rule 4): while the person's kiosk window is open the session shows only it. Its decisions are
// window-lock-model.js (unit-tested under node); this file only wires them into GNOME Shell 50.
//
// While locked: the overview (Super, the hot corner, the app grid) does not open; the switching, workspace, minimize,
// overview and run-dialog keybindings are filtered out (ShellWM's filter-keybinding, so releasing the lock gives every
// keybinding its own handler back); notification banners are blocked; a window that takes focus and is not the kiosk
// window or its dialog is minimized and the kiosk window raised. Closing the window (Alt+F4) and the lock screen stay.
// The lock goes when the last kiosk window is gone, for whatever reason, and the windows it minimized come back.

import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import Meta from 'gi://Meta';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';

import {blocksKeybinding, isWindowCgroup, onCreated, onFocus, onShown} from './window-lock-model.js';

const UID = new Gio.Credentials().get_unix_user();

function ours(w) {
    const pid = w?.get_pid() ?? 0;
    if (pid <= 0)
        return false;
    try {
        const [, bytes] = GLib.file_get_contents(`/proc/${pid}/cgroup`);
        return isWindowCgroup(new TextDecoder().decode(bytes), UID);
    } catch (e) {
        return false;
    }
}

export class WindowLock {
    constructor() {
        this._kiosk = new Set();
        this._minimized = new Set();
        this._on = false;
        this._signals = [];
        this._lockSignals = [];
    }

    enable() {
        const d = global.display;
        this._signals.push([d, d.connect('window-created', (_d, w) => this._created(w))]);
        this._signals.push([d, d.connect('notify::focus-window', () => this._focus())]);
        for (const a of global.get_window_actors())
            this._created(a.meta_window);
    }

    disable() {
        for (const [o, id] of this._signals)
            o.disconnect(id);
        this._signals = [];
        this._kiosk.clear();
        this._release();
    }

    _created(w) {
        if (!w)
            return;
        const mine = ours(w);
        const what = onCreated({
            ours: mine,
            normal: w.get_window_type() === Meta.WindowType.NORMAL,
            transient: w.get_transient_for() !== null,
            haveKiosk: this._kiosk.size > 0,
        });
        if (what === 'kiosk') {
            this._kiosk.add(w);
            w.connect('unmanaged', () => {
                this._kiosk.delete(w);
                if (this._kiosk.size === 0)
                    this._release();
            });
            w.connect('notify::minimized', () => {
                if (this._on && w.minimized)
                    w.unminimize();
            });
            this._hold();
        } else if (what === 'when-shown') {
            const id = w.connect('shown', () => {
                w.disconnect(id);
                if (onShown({transient: w.get_transient_for() !== null}) === 'close')
                    w.delete(global.get_current_time());
            });
        } else if (what === 'other' && this._on) {
            GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
                this._focus();
                return GLib.SOURCE_REMOVE;
            });
        }
    }

    _hold() {
        if (this._on)
            return;
        this._on = true;
        Main.overview.hide();
        const ov = Main.overview;
        this._overview = {show: ov.show, toggle: ov.toggle, showApps: ov.showApps};
        ov.show = () => {};
        ov.toggle = () => {};
        ov.showApps = () => {};
        const wm = global.window_manager;
        this._lockSignals.push([wm, wm.connect('filter-keybinding', (_wm, binding) =>
            blocksKeybinding(binding.get_name()))]);
        this._banners = Main.messageTray.bannerBlocked;
        Main.messageTray.bannerBlocked = true;
        this._focus();
    }

    _release() {
        if (!this._on)
            return;
        this._on = false;
        for (const [o, id] of this._lockSignals)
            o.disconnect(id);
        this._lockSignals = [];
        Object.assign(Main.overview, this._overview);
        Main.messageTray.bannerBlocked = this._banners;
        for (const w of this._minimized)
            w.unminimize();
        this._minimized.clear();
    }

    _focus() {
        const f = global.display.focus_window;
        const [k] = this._kiosk;
        const what = onFocus({
            locked: this._on && k !== undefined,
            isKiosk: f === k,
            ours: f ? ours(f) : false,
            transient: f ? f.get_transient_for() !== null : false,
            none: !f,
        });
        if (what === 'none')
            return;
        GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
            if (!this._on || !this._kiosk.has(k))
                return GLib.SOURCE_REMOVE;
            if (what === 'minimize-and-raise' && f && !this._minimized.has(f) && f.get_compositor_private()) {
                f.minimize();
                this._minimized.add(f);
                f.connect('unmanaged', () => this._minimized.delete(f));
            }
            k.activate(global.get_current_time());
            return GLib.SOURCE_REMOVE;
        });
    }
}
