"""
Which lines of a text are new. It gives what src/newLines.js gives in VS Code:
a change in one of them belongs in the other, too.
"""
from __future__ import annotations

from bisect import bisect_left


def lines_before(old: list[str], now: list[str]) -> list[int]:
    """
    For each line of `now`, its index in `old`, or -1 if it is new there.

    Lines that are alone of their kind in both texts tell which parts belong
    together ("patience diff"), and what is between them is compared in the same
    way. Where there are none, all of it is new.
    """
    origin = [-1] * len(now)
    parts = [(0, len(old), 0, len(now))]
    while parts:
        start, to, first, end = parts.pop()
        while start < to and first < end and old[start] == now[first]:
            origin[first] = start
            start, first = start + 1, first + 1
        while start < to and first < end and old[to - 1] == now[end - 1]:
            to, end = to - 1, end - 1
            origin[end] = to
        pairs = _only_pairs(old[start:to], now[first:end])
        if pairs:
            # (each part after the first one starts with the two lines of a pair)
            starts = [(start, first), *((start + i, first + j) for i, j in pairs), (to, end)]
            parts.extend((a, b, c, d) for (a, c), (b, d) in zip(starts, starts[1:]))
    return origin


def _only_pairs(old: list[str], now: list[str]) -> list[tuple[int, int]]:
    """The indexes of the lines that are once in `old` and once in `now`: the most that are in the same order."""
    in_old, in_now = _places(old), _places(now)
    pairs = [
        (in_old[line][0], places[0]) for line, places in in_now.items()
        if len(places) == 1 and len(in_old.get(line, ())) == 1
    ]  # (in the order of `now`)
    return _longest_row(pairs)


def _places(lines: list[str]) -> dict[str, list[int]]:
    places: dict[str, list[int]] = {}
    for i, line in enumerate(lines):
        places.setdefault(line, []).append(i)
    return places


def _longest_row(pairs: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Of pairs that go up in their second number, the most that go up in the first one, too."""
    lows: list[int] = []  # for each length, the lowest number that a row of that length ends with,
    ends: list[int] = []  # .. and the pair that it has there
    previous = [-1] * len(pairs)
    for i, (number, _) in enumerate(pairs):
        at = bisect_left(lows, number)
        previous[i] = ends[at - 1] if at else -1
        lows[at:at + 1], ends[at:at + 1] = [number], [i]
    row, i = [], ends[-1] if ends else -1
    while i >= 0:
        row.append(pairs[i])
        i = previous[i]
    return row[::-1]
