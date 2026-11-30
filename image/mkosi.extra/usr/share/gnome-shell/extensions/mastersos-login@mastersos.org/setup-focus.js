// The language screen's Tab order, apart from the shell so node can test it (image/tests/setup-focus-test.sh). Each list is
// one stop: with a row per stop, Continue sat behind hundreds of presses.

// The stop after `current` in `stops` (Shift-Tab: before it), round the end. From none of them: the first, or the last.
export function nextStop(stops, current, backward) {
    const i = stops.indexOf(current);
    if (i < 0)
        return stops[backward ? stops.length - 1 : 0];
    return stops[(i + (backward ? stops.length - 1 : 1)) % stops.length];
}
