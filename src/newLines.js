/**
 * For each line of `after`, its index in `before`, or -1 if it is new there.
 *
 * Lines that are alone of their kind in both texts tell which parts belong
 * together ("patience diff"), and what is between them is compared in the same
 * way. Where there are none, all of it is new.
 */
function linesBefore(before, after) {
    const [old, now] = [before, after].map(linesOf);
    const origin = now.map(() => -1);
    const parts = [[0, old.length, 0, now.length]];
    while (parts.length) {
        let [from, to, first, end] = parts.pop();
        while (from < to && first < end && old[from] === now[first]) origin[first++] = from++;
        while (from < to && first < end && old[to - 1] === now[end - 1]) origin[--end] = --to;
        const pairs = onlyPairs(old.slice(from, to), now.slice(first, end));
        if (!pairs.length) continue;
        // (each part after the first one starts with the two lines of a pair)
        const starts = [[from, first], ...pairs.map(([i, j]) => [from + i, first + j]), [to, end]];
        for (let n = 1; n < starts.length; n++) {
            parts.push([starts[n - 1][0], starts[n][0], starts[n - 1][1], starts[n][1]]);
        }
    }
    return origin;
}


/** The indexes of the lines that are once in `old` and once in `now`: the most that are in the same order. */
function onlyPairs(old, now) {
    const places = new Map();
    [old, now].forEach((lines, side) => lines.forEach((line, i) => {
        if (!places.has(line)) places.set(line, [[], []]);
        places.get(line)[side].push(i);
    }));
    const pairs = [...places.values()]
        .filter(([inOld, inNow]) => inOld.length === 1 && inNow.length === 1)
        .map(([[i], [j]]) => [i, j]);
    return longestRow(pairs.sort((a, b) => a[1] - b[1]));
}


/** Of pairs that go up in their second number, the most that go up in the first one, too. */
function longestRow(pairs) {
    const ends = [];  // for each length, the row of that length that ends with the lowest number
    for (const pair of pairs) {
        let [low, high] = [0, ends.length];
        while (low < high) {
            const middle = (low + high) >> 1;
            if (ends[middle].pair[0] < pair[0]) low = middle + 1; else high = middle;
        }
        ends[low] = { pair, previous: ends[low - 1] };
    }
    const row = [];
    for (let end = ends[ends.length - 1]; end; end = end.previous) row.unshift(end.pair);
    return row;
}


function linesOf(text) {
    return text.split(/\r\n|\r|\n/);
}


module.exports = linesBefore;
