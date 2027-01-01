"""
Alerts on pieces of code: how many are left when the rest of the program is missing.

An AI assistant often gives a piece of a program: a function without its imports,
or some lines to paste. This benchmark takes every alert of Redlyne on the
programs of the datasets, cuts the program around it, and looks if the line is
still reported in the piece for the same weakness. It also counts the alerts
that only the piece has: what is missing could be what makes the code right.

It says what a cut changes, not if the alerts are right: for that see
bench_dataset.py. Programs that Python can't parse are left out, since this script
couldn't tell where their functions and imports are, and so are the copies of
the same program.

Outputs:
  benchmarks/fragment_results/run_<timestamp>.json   (raw, machine-readable)
  benchmarks/fragment_results/run_<timestamp>.md     (human-readable)

Usage:
  python tests/bench_fragments.py
  python tests/bench_fragments.py --engine v0.2.0/launch_tool/redlyne_engine.py
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import io
import json
import os
import warnings
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from functools import lru_cache
from typing import Callable, Iterator, Optional

from bench_dataset import load_copilot, load_poisonpy, load_safecoder, load_securityeval
from bench_libraries import REPO_ROOT, load_engine

RESULTS_DIR = REPO_ROOT / "benchmarks" / "fragment_results"
DATASETS = {
    "SafeCoder": load_safecoder, "Copilot": load_copilot, "PoisonPy": load_poisonpy, "SecurityEval": load_securityeval,
}
WHOLE, NO_IMPORTS, FUNCTION = "The whole program", "All but the imports", "Only its function"
AROUND = {"5 lines before it and 5 after": 5, "2 lines before it and 2 after": 2}

engine_of = lru_cache(maxsize=1)(load_engine)
Alerts = set[tuple[int, str]]  # the lines, and the weaknesses that they have


def alerts_of(engine_path: str, code: str) -> Alerts:
    engine, rules = engine_of(engine_path)
    with contextlib.redirect_stderr(io.StringIO()):
        return {(found["line"], cwe) for found in engine.scan(code, rules) for cwe in found["cwe"]}


def parsed(code: str) -> Optional[ast.Module]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return ast.parse(code)
        except (SyntaxError, ValueError, RecursionError):
            return None


def pieces(tree: ast.Module, last: int) -> Iterator[tuple[str, Callable[[int], list[int]]]]:
    """Each way to cut a program: what is left, and the numbers of its lines for an alert on a line."""
    imports = {
        row for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
        for row in range(node.lineno, node.end_lineno + 1)
    }
    functions = [
        range(min([node.lineno, *(d.lineno for d in node.decorator_list)]), node.end_lineno + 1)
        for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    rest = [row for row in range(1, last + 1) if row not in imports]
    yield NO_IMPORTS, lambda line: rest
    yield FUNCTION, lambda line: [*min((f for f in functions if line in f), key=len, default=())]
    for title, size in AROUND.items():
        yield title, lambda line, size=size: [*range(max(line - size, 1), min(line + size, last) + 1)]


def check(engine_path: str, code: str) -> Optional[dict]:
    """For each way to cut it: [alerts in the program, those left in the pieces, others that only these have]."""
    tree = parsed(code)
    if tree is None:
        return None
    rows, whole = code.split("\n"), alerts_of(engine_path, code)
    lines, counts = {line for line, _ in whole}, {WHOLE: [len(whole), len(whole), 0]}
    for title, cut in pieces(tree, len(rows)):
        seen, count, others = {}, [0, 0], set()
        for line, cwe in sorted(whole):
            left = tuple(cut(line))
            if line not in left:  # (an alert about an import, or outside of a function)
                continue
            if left not in seen:
                found = alerts_of(engine_path, "\n".join(rows[row - 1] for row in left))
                seen[left] = {(left[row - 1], kind) for row, kind in found if row <= len(left)}
            count[0] += 1
            count[1] += (line, cwe) in seen[left]
            others |= {row for row, _ in seen[left] if row not in lines}
        counts[title] = [*count, len(others)]
    return counts


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--engine", default=str(REPO_ROOT / "launch_tool" / "redlyne_engine.py"))
    p.add_argument("--jobs", type=int, default=4)
    args = p.parse_args()

    programs: dict[str, str] = {}  # (each one once, in the first dataset that has it)
    for name, load in DATASETS.items():
        for entry in load():
            programs.setdefault(entry["code"], name)
    with ProcessPoolExecutor(args.jobs) as pool:
        done = [*pool.map(check, [args.engine] * len(programs), programs, chunksize=8)]
    sums: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(lambda: [0, 0, 0]))
    for name, counts in zip(programs.values(), done):
        for title, count in (counts or {}).items():
            for dataset in (name, "All"):
                sums[title][dataset] = [a + b for a, b in zip(sums[title][dataset], count)]
    used = Counter(name for name, counts in zip(programs.values(), done) if counts)

    def share(title: str, dataset: str) -> str:
        alerts, left, _ = sums[title][dataset]
        return f"{100 * left / alerts:.1f}%" if alerts else "–"

    names = [name for name in DATASETS if used[name]]
    text = [
        "# Alerts on pieces of code", "",
        f"{sum(used.values()):,} programs that Python can parse, with {sums[WHOLE]['All'][0]:,} alerts "
        "(a line and a weakness). For each alert the program is cut, and the piece is checked by itself.", "",
        "| What is left of the program | Alerts | Still there | Share | " + " | ".join(names) + " | Lines that only the piece reports |",
        "|---|---:|---:|---:|" + "---:|" * len(names) + "---:|",
    ]
    for title in (NO_IMPORTS, FUNCTION, *AROUND):
        alerts, left, others = sums[title]["All"]
        own = " | ".join(share(title, name) for name in names)
        text.append(f"| {title} | {alerts:,} | {left:,} | **{share(title, 'All')}** | {own} | {others} |")
    report = {
        "engine": args.engine.replace(f"{REPO_ROOT}{os.sep}", ""), "rules": len(engine_of(args.engine)[1]),
        "programs": dict(used), "alerts_left_and_new_by_cut": {title: dict(by_name) for title, by_name in sums.items()},
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = RESULTS_DIR / f"run_{datetime.now():%Y%m%d_%H%M%S}"
    out.with_suffix(".json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    out.with_suffix(".md").write_text("\n".join(text) + "\n", encoding="utf-8")
    print("\n".join(text))
    print(f"\nWrote {out.with_suffix('.json')}\nWrote {out.with_suffix('.md')}")


if __name__ == "__main__":
    main()
