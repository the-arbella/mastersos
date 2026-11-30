// Unit tests for the language screen's Tab order (mastersos-login@mastersos.org/setup-focus.js). Each list is one Tab stop,
// so Continue is a few presses away however long the lists are; Up and Down move inside a list.
// Run with: bash image/tests/setup-focus-test.sh

import test from 'node:test';
import assert from 'node:assert/strict';

// setup-focus-test.sh copies setup-focus.js to a .mjs first: node before 22 reads a bare .js as CommonJS.
const {nextStop} = await import(process.env.MASTERSOS_SETUP_FOCUS_MJS);

const firstRun = ['languages', 'keyboards', 'continue'];
const fromMenu = ['languages', 'keyboards', 'cancel', 'continue'];

test('Tab goes from the language list to the keyboard list to Continue, then back to the start', () => {
    assert.equal(nextStop(firstRun, 'languages', false), 'keyboards');
    assert.equal(nextStop(firstRun, 'keyboards', false), 'continue');
    assert.equal(nextStop(firstRun, 'continue', false), 'languages');
});

test('Shift-Tab goes the other way', () => {
    assert.equal(nextStop(firstRun, 'languages', true), 'continue');
    assert.equal(nextStop(firstRun, 'continue', true), 'keyboards');
    assert.equal(nextStop(firstRun, 'keyboards', true), 'languages');
});

test('opened from the menu, Cancel comes before Continue, as on screen', () => {
    assert.equal(nextStop(fromMenu, 'keyboards', false), 'cancel');
    assert.equal(nextStop(fromMenu, 'cancel', false), 'continue');
    assert.equal(nextStop(fromMenu, 'cancel', true), 'keyboards');
});

test('with the focus on none of the stops, Tab starts at the first and Shift-Tab at the last', () => {
    assert.equal(nextStop(firstRun, null, false), 'languages');
    assert.equal(nextStop(firstRun, null, true), 'continue');
});
