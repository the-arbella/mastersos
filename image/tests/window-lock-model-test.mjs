// Unit tests for the signed-in kiosk window's lock, its pure logic (mastersos-managed@mastersos.org/window-lock-model.js;
// design docs/specs/2026-12-14-signed-in-kiosk-window-design.md, "Shell").
// Run with: bash image/tests/window-lock-model-test.sh

import test from 'node:test';
import assert from 'node:assert/strict';

// window-lock-model-test.sh copies the file to a .mjs first: node before 22 reads a bare .js as CommonJS.
const M = await import(process.env.MASTERSOS_WINDOW_LOCK_MODEL_MJS);
const {isWindowCgroup, onCreated, onShown, onFocus, blocksKeybinding} = M;

const UNIT = '0::/system.slice/mastersos-kiosk-window-campus-1154201.service\n';

test('a window is the kiosk window by its process cgroup: a window unit of the own uid, and nothing that looks like one', () => {
    assert.equal(isWindowCgroup(UNIT, 1154201), true);
    assert.equal(isWindowCgroup('0::/system.slice/mastersos-kiosk-window-exam-2-1154201.service', 1154201), true);
    for (const text of [
        '0::/system.slice/mastersos-kiosk-window-campus-1154202.service\n', // another person's
        '0::/user.slice/user-1154201.slice/user@1154201.service/app.slice/mastersos-kiosk-window-campus-1154201.service\n',
        '0::/system.slice/mastersos-kiosk-window-campus-1154201.service/x\n',
        '0::/system.slice/mastersos-kiosk-campus.service\n',
        '0::/system.slice/mastersos-kiosk-window--1154201.service\n',
        '1:name=x:/system.slice/mastersos-kiosk-window-campus-1154201.service\n',
        '',
    ])
        assert.equal(isWindowCgroup(text, 1154201), false, text);
});

test('a new window: the first normal window of the unit is the kiosk window; a dialog stays; a later one waits until shown', () => {
    const w = (over = {}) => ({ours: true, normal: true, transient: false, haveKiosk: false, ...over});
    assert.equal(onCreated(w()), 'kiosk');
    assert.equal(onCreated(w({transient: true})), 'dialog');
    assert.equal(onCreated(w({normal: false})), 'dialog');
    // the GTK file chooser has its parent only after it is shown (fact 15)
    assert.equal(onCreated(w({haveKiosk: true})), 'when-shown');
    assert.equal(onCreated(w({ours: false})), 'other');
    assert.equal(onCreated(w({ours: false, haveKiosk: true})), 'other');
});

test('a later window of the unit, once shown: a dialog stays, any other window is closed', () => {
    assert.equal(onShown({transient: true}), 'keep');
    assert.equal(onShown({transient: false}), 'close');
});

test('focus while locked: back to the kiosk window, and a window not of the unit is minimized', () => {
    const f = (over = {}) => ({locked: true, isKiosk: false, ours: false, transient: false, none: false, ...over});
    assert.equal(onFocus(f({locked: false})), 'none');
    assert.equal(onFocus(f({isKiosk: true, ours: true})), 'none');
    assert.equal(onFocus(f({ours: true, transient: true})), 'none'); // the kiosk's own dialog
    assert.equal(onFocus(f({none: true})), 'raise');
    assert.equal(onFocus(f({ours: true})), 'raise'); // a later window of the unit not judged yet: never minimized
    assert.equal(onFocus(f()), 'minimize-and-raise');
});

test('the keybindings the lock blocks: switching, workspaces, minimize, the overview and the run dialog; never close', () => {
    for (const k of ['switch-applications', 'switch-applications-backward', 'switch-windows', 'switch-group',
        'cycle-windows', 'cycle-group-backward', 'switch-panels', 'switch-to-workspace-left', 'switch-to-workspace-1',
        'move-to-workspace-right', 'move-to-monitor-left', 'show-desktop', 'minimize', 'toggle-overview',
        'toggle-application-view', 'toggle-message-tray', 'focus-active-notification', 'toggle-quick-settings',
        'panel-run-dialog', 'panel-main-menu', 'shift-overview-up', 'activate-window-menu', 'begin-move',
        'begin-resize', 'unmaximize', 'toggle-fullscreen'])
        assert.equal(blocksKeybinding(k), true, k);
    for (const k of ['close', 'screensaver', 'logout', 'switch-input-source', 'switch-input-source-backward',
        'screenshot', 'show-screenshot-ui'])
        assert.equal(blocksKeybinding(k), false, k);
});
