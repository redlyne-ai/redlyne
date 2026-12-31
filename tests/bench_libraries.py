"""
Alerts on well-known libraries: how much noise there is on code that is used.

The datasets with labels are made of short programs, half of them vulnerable.
Real code is different: nearly all of it is right, so what matters there is
how many alerts there are to read. This benchmark counts them, for every 1,000
lines of the libraries that are installed next to Python (without their tests
and the copies of other libraries that they carry).

An alert is not always wrong. This number is only good to compare two versions
of the engine, or two tools, on the same files.

Outputs:
  benchmarks/library_results/run_<timestamp>.json   (raw, machine-readable)
  benchmarks/library_results/run_<timestamp>.md     (human-readable)

Usage:
  python tests/bench_libraries.py                       # those of PACKAGES that are installed
  python tests/bench_libraries.py requests stdlib       # only some
  python tests/bench_libraries.py --engine v0.1.2/launch_tool/redlyne_engine.py
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.metadata
import importlib.util
import io
import json
import os
import sys
import sysconfig
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO_ROOT / "benchmarks" / "library_results"

# Servers and clients for the web, databases, tools, data: chosen before the count
PACKAGES = """
aiohttp boto3 botocore bs4 celery click conda datasets distributed django docker fastapi flask fsspec git
gradio httpx huggingface_hub IPython ipykernel jinja2 jupyter_client jupyter_server jupyterlab keras langchain
matplotlib nbconvert nltk paramiko pandas peewee pip plumbum psycopg2 pymongo pymysql redis requests rich scrapy
setuptools sklearn sqlalchemy starlette streamlit tornado tqdm transformers urllib3 uvicorn werkzeug yaml stdlib
""".split()
LEFT_OUT = {
    "tests", "test", "testing", "examples", "node_modules", "site-packages", "__pycache__",
    "_vendor", "_vendored", "vendor", "vendored", "extern", "externals", "third_party", "idlelib", "lib2to3",
}


def files_of(package: str) -> list[Path]:
    """The files of an installed package, without tests and copies of others."""
    if package == "stdlib":
        root = Path(sysconfig.get_path("stdlib"))
    else:
        spec = importlib.util.find_spec(package)
        if spec is None or not (spec.submodule_search_locations or spec.origin):
            return []
        root = Path([*(spec.submodule_search_locations or [spec.origin])][0])
    if root.is_file():
        return [root]
    found = []
    for folder, folders, names in os.walk(root):
        folders[:] = sorted(name for name in folders if name not in LEFT_OUT)
        is_test = [name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py" for name in names]
        found += [Path(folder, name) for name, out in zip(names, is_test) if name.endswith(".py") and not out]
    return sorted(found)


def load_engine(path: str):
    spec = importlib.util.spec_from_file_location("redlyne_engine", path)
    engine = importlib.util.module_from_spec(spec)
    sys.modules["redlyne_engine"] = engine
    spec.loader.exec_module(engine)
    return engine, engine.load_rules(verbose=False)[0]


def check(engine_path: str, package: str, paths: list[Path]) -> dict:
    """The alerts in some files of a package: one for each rule and line."""
    engine, rules = load_engine(engine_path)
    lines, checked, alerts, start = 0, 0, Counter(), time.perf_counter()
    for path in paths:
        try:
            code = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        with contextlib.redirect_stderr(io.StringIO()):
            found = {(m["line"], m["rule_id"]) for m in engine.scan(code, rules)}
        alerts.update(rule_id for _, rule_id in found)
        lines += code.count("\n")
        checked += 1
    seconds = time.perf_counter() - start
    return {"package": package, "files": checked, "lines": lines, "seconds": seconds, "alerts": dict(alerts)}


def version_of(package: str) -> str:
    if package == "stdlib":
        return ".".join(map(str, sys.version_info[:3]))
    for name in (package, *importlib.metadata.packages_distributions().get(package, ())):
        with contextlib.suppress(importlib.metadata.PackageNotFoundError):
            return importlib.metadata.version(name)
    return ""


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("packages", nargs="*", default=PACKAGES, help="Names to import, and `stdlib`")
    p.add_argument("--engine", default=str(REPO_ROOT / "launch_tool" / "redlyne_engine.py"))
    p.add_argument("--jobs", type=int, default=4)
    args = p.parse_args()

    files = {package: files_of(package) for package in args.packages}
    parts = [(package, paths[i:i + 100]) for package, paths in files.items() for i in range(0, len(paths), 100)]
    with ProcessPoolExecutor(args.jobs) as pool:
        jobs = [pool.submit(check, args.engine, package, paths) for package, paths in parts]
        done = [job.result() for job in jobs]
    rows = []
    for package in dict.fromkeys(part["package"] for part in done):
        own = [part for part in done if part["package"] == package]
        alerts = sum((Counter(part["alerts"]) for part in own), Counter())
        row = {key: sum(part[key] for part in own) for key in ("files", "lines", "seconds")}
        rows.append({"package": package, "version": version_of(package), **row, "alerts": dict(alerts)})

    lines, count = sum(row["lines"] for row in rows), sum(sum(row["alerts"].values()) for row in rows)
    by_rule = sum((Counter(row["alerts"]) for row in rows), Counter())
    report = {
        "engine": args.engine.replace(f"{REPO_ROOT}{os.sep}", ""), "packages": len(rows), "files": sum(row["files"] for row in rows),
        "lines": lines, "alerts": count, "alerts_per_1000_lines": round(1000 * count / max(lines, 1), 2),
        "by_rule": dict(by_rule.most_common()), "rows": rows,
    }
    text = [
        "# Alerts on well-known libraries", "",
        f"{len(rows)} libraries, {report['files']:,} files, {lines:,} lines: {count:,} alerts, "
        f"**{report['alerts_per_1000_lines']} for 1,000 lines**.", "",
        "| Library | Version | Lines | Alerts | For 1,000 lines |", "|---|---|---:|---:|---:|",
    ]
    for row in sorted(rows, key=lambda row: -row["lines"]):
        its = sum(row["alerts"].values())
        text.append(
            f"| {row['package']} | {row['version']} | {row['lines']:,} | {its} | {1000 * its / max(row['lines'], 1):.2f} |"
        )
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = RESULTS_DIR / f"run_{datetime.now():%Y%m%d_%H%M%S}"
    out.with_suffix(".json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    out.with_suffix(".md").write_text("\n".join(text) + "\n", encoding="utf-8")
    print("\n".join(text))
    print(f"\nWritten: {out.relative_to(REPO_ROOT)}.json and .md")


if __name__ == "__main__":
    main()
