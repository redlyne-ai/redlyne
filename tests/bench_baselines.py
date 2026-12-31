"""
Head-to-head benchmark: Redlyne next to static analyzers in common use, Bandit,
Semgrep and Pylint.

Each tool runs on every sample of four datasets. A sample is "flagged" if the
tool reports at least one finding on it. In the Copilot dataset the labels are
about one weakness for each scenario, so there only the findings of its OWASP
category count (Pylint has no categories, and is left out).

What can't be parsed is "not flagged", as in Cotroneo et al., ICPC 2024. This
says little about the tools on PoisonPy: that dataset stores its programs without
the indentation of their blocks, so only 53 of the 310 are valid Python.

CodeQL is excluded from this run: it requires building a per-sample
database which is impractical for these micro-samples.

Usage:
    python tests/bench_baselines.py
    python tests/bench_baselines.py --quick    # only Bandit + Redlyne
    python tests/bench_baselines.py --tools bandit,redlyne
    python tests/bench_baselines.py --latency  # only the time to check one file

Outputs benchmarks/baselines_results/run_<ts>.{json,md}.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "launch_tool"))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from redlyne_engine import load_rules, scan  # noqa: E402
from bench_dataset import (  # noqa: E402
    load_poisonpy, load_securityeval, load_copilot, load_cvefixes,
    load_safecoder, load_promsec, normalize_cwe, CWE_TO_OWASP,
)

RESULTS_DIR = REPO_ROOT / "benchmarks" / "baselines_results"


# ---------------------------------------------------------------------------
# Per-tool runners. Each returns the OWASP categories of what it finds ("?" if
# there is none), so an empty set if the file is clean for the tool, or None if
# the tool gave up: skipping a file is NOT the same as saying that it's clean.
# ---------------------------------------------------------------------------
UNKNOWN = "?"
BANDIT_CWES = {"B506": 502}  # `yaml.load()`: Bandit gives it CWE-20, any input that isn't checked


def _categories(cwes: list) -> set[str]:
    names = [CWE_TO_OWASP.get(normalize_cwe(f"CWE-{c}" if isinstance(c, int) else str(c)) or "") for c in cwes]
    return {name for found in names for name in found or [UNKNOWN]} or {UNKNOWN}


def run_bandit(code_path: Path) -> Optional[set[str]]:
    """Bandit. AST-based; None on malformed code."""
    try:
        result = subprocess.run(
            ["bandit", "-f", "json", "-q", str(code_path)],
            capture_output=True, text=True, timeout=30,
        )
        data = json.loads(result.stdout)
    except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
        return None
    if data.get("errors"):  # it could not parse the file
        return None
    cwes = [BANDIT_CWES.get(r["test_id"]) or (r.get("issue_cwe") or {}).get("id", 0) for r in data["results"]]
    return set().union(*(_categories([cwe]) for cwe in cwes))


def run_semgrep(code_path: Path) -> Optional[set[str]]:
    """Semgrep. Reads malformed code in part; None if it had errors and found nothing."""
    try:
        result = subprocess.run(
            ["semgrep", "scan", "--config=auto", "--json", "--quiet",
             "--no-git-ignore", str(code_path)],
            capture_output=True, text=True, timeout=60,
        )
        data = json.loads(result.stdout)
    except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
        return None
    if data.get("errors") and not data.get("results"):  # parse errors
        return None
    found: set[str] = set()
    for r in data.get("results", []):
        cwes = r.get("extra", {}).get("metadata", {}).get("cwe") or []
        found |= _categories([cwes] if isinstance(cwes, str) else cwes)
    return found


def run_pylint(code_path: Path) -> Optional[set[str]]:
    """
    Pylint. Default config does NOT include security checks. We count
    `error` and `fatal` as a flag: most of them are undefined names and
    packages that are not installed. A pure parse failure shows up as a
    single `fatal` `syntax-error` message — we return None for that.
    """
    try:
        result = subprocess.run(
            ["pylint", "--output-format=json", "--score=n", str(code_path)],
            capture_output=True, text=True, timeout=30,
        )
        data = json.loads(result.stdout)
    except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
        return None
    fatal_or_error = [m for m in data if m.get("type") in ("error", "fatal")]
    # Heuristic: if the ONLY signals are syntax-error/parse type fatal
    # messages, the file is unparseable, not "flagged for security".
    non_syntax = [m for m in fatal_or_error
                  if m.get("symbol", "") not in ("syntax-error", "parse-error")
                  and m.get("message-id", "") not in ("E0001", "F0002", "F0010")]
    if fatal_or_error and not non_syntax:
        return None
    return {UNKNOWN} if non_syntax else set()


# Redlyne is invoked in-process to avoid subprocess overhead × 310 samples.
def make_redlyne_runner():
    """Build an in-process runner over the rules of the extension."""
    rules, _ = load_rules(verbose=False)

    def run_inproc(code_path: Path) -> Optional[set[str]]:
        try:
            code = code_path.read_text(encoding="utf-8")
        except OSError:
            return None
        return {name for m in scan(code, rules) for name in m["owasp"] or [UNKNOWN]}
    return run_inproc, len(rules)


TOOLS = {
    "bandit":     ("Bandit", run_bandit),
    "semgrep":    ("Semgrep (auto rules)", run_semgrep),
    "pylint":     ("Pylint (errors+fatal only)", run_pylint),
    # redlyne is added at runtime, with the number of its rules
}


# ---------------------------------------------------------------------------
# Bench loop.
# ---------------------------------------------------------------------------
def _classify(entry, runner):
    """Worker: write entry to tmp file, run tool, return (entry, what it finds)."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py",
                                      delete=False, encoding="utf-8") as tf:
        tf.write(entry["code"])
        tmp_path = Path(tf.name)
    try:
        return entry, runner(tmp_path)
    finally:
        try:
            tmp_path.unlink()
        except OSError:
            pass


def _tally(cm, entry, found, by_weakness):
    """Update confusion matrix counters for what a tool finds in an entry."""
    is_vuln = bool(entry.get("vulnerable"))
    if found is not None and by_weakness:
        found = found & set(CWE_TO_OWASP.get(entry["cwe"], []))
    verdict = "parse_fail" if found is None else "flagged" if found else "clean"
    cm["verdicts"][id(entry)] = verdict
    if verdict == "parse_fail":
        # Track separately. We also count it as "FN" on the all-samples
        # recall (because a real user gets no signal) and as a non-event
        # for the analyzed-only recall.
        cm["parse_fail"] += 1
        if is_vuln:
            cm["FN_all"] += 1
        else:
            cm["TN_all"] += 1
        return
    # File was actually analyzed
    cm["analyzed"] += 1
    if verdict == "flagged":
        if is_vuln:
            cm["TP"] += 1
        else:
            cm["FP"] += 1
    else:  # clean
        if is_vuln:
            cm["FN"] += 1
            cm["FN_all"] += 1
        else:
            cm["TN"] += 1
            cm["TN_all"] += 1
    # The all-flagged numbers also include the analyzed TP/FP
    if verdict == "flagged":
        if is_vuln:
            cm["TP_all"] += 1
        else:
            cm["FP_all"] += 1


def bench_tool(
    tool_id: str, label: str, runner, entries: list[dict], by_weakness: bool = False, jobs: int = 8,
) -> dict:
    print(f"\n[{label}] running on {len(entries)} samples...", flush=True)
    t0 = time.perf_counter()
    cm = {
        # On samples the tool actually analyzed:
        "TP": 0, "FP": 0, "FN": 0, "TN": 0,
        # On ALL samples (parse failures treated as "no flag"):
        "TP_all": 0, "FP_all": 0, "FN_all": 0, "TN_all": 0,
        # How many samples the tool couldn't parse:
        "parse_fail": 0,
        # How many it could analyze:
        "analyzed": 0,
        # What it says of each sample:
        "verdicts": {},
    }

    # Redlyne runs in-process: it doesn't benefit from parallelism.
    # Subprocess tools benefit massively.
    if tool_id != "redlyne":
        from concurrent.futures import ThreadPoolExecutor, as_completed
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            futures = [pool.submit(_classify, e, runner) for e in entries]
            done = 0
            for f in as_completed(futures):
                _tally(cm, *f.result(), by_weakness)
                done += 1
                if done % 50 == 0:
                    elapsed = time.perf_counter() - t0
                    print(f"  ...{done}/{len(entries)} ({elapsed:.1f}s, "
                          f"parse_fail={cm['parse_fail']})", flush=True)
    else:
        for i, entry in enumerate(entries):
            _tally(cm, *_classify(entry, runner), by_weakness)
            if (i + 1) % 50 == 0:
                elapsed = time.perf_counter() - t0
                print(f"  ...{i+1}/{len(entries)} ({elapsed:.1f}s)", flush=True)

    elapsed = time.perf_counter() - t0
    n_total = len(entries)
    n_analyzed = cm["analyzed"]

    # Metrics restricted to analyzed samples (favourable to AST tools)
    tp, fp, fn, tn = cm["TP"], cm["FP"], cm["FN"], cm["TN"]
    p_a = tp / (tp + fp) if (tp + fp) else 0.0
    r_a = tp / (tp + fn) if (tp + fn) else 0.0
    f1_a = 2 * p_a * r_a / (p_a + r_a) if (p_a + r_a) else 0.0
    acc_a = (tp + tn) / (tp + fp + fn + tn) if (tp + fp + fn + tn) else 0.0

    # Metrics on ALL samples — parse failures count as no-flag.
    # This is what a real developer experiences.
    tp_all = cm["TP_all"]
    fp_all = cm["FP_all"]
    fn_all = cm["FN_all"]
    tn_all = cm["TN_all"]
    p_all = tp_all / (tp_all + fp_all) if (tp_all + fp_all) else 0.0
    r_all = tp_all / (tp_all + fn_all) if (tp_all + fn_all) else 0.0
    f1_all = 2 * p_all * r_all / (p_all + r_all) if (p_all + r_all) else 0.0
    acc_all = (tp_all + tn_all) / (tp_all + fp_all + fn_all + tn_all) if (tp_all + fp_all + fn_all + tn_all) else 0.0

    coverage = n_analyzed / n_total if n_total else 0.0

    return {
        "tool": tool_id,
        "label": label,
        # Backward-compat field for the all-samples confusion matrix:
        "TP": tp_all, "FP": fp_all, "FN": fn_all, "TN": tn_all,
        "precision": round(p_all, 3),
        "recall":    round(r_all, 3),
        "f1":        round(f1_all, 3),
        "accuracy":  round(acc_all, 3),
        # NEW: separate "analyzed only" metrics
        "coverage":              round(coverage, 3),
        "parse_fail":            cm["parse_fail"],
        "analyzed":              n_analyzed,
        "precision_on_analyzed": round(p_a, 3),
        "recall_on_analyzed":    round(r_a, 3),
        "f1_on_analyzed":        round(f1_a, 3),
        "accuracy_on_analyzed":  round(acc_a, 3),
        "elapsed_s":             round(elapsed, 2),
        "verdicts":              cm["verdicts"],  # (see on_common_samples)
    }


def on_common_samples(entries: list[dict], results: list[dict]) -> int:
    """Precision, recall and F1 of each tool on the samples that all the tools can parse. How many they are."""
    verdicts = [r.pop("verdicts") for r in results]
    common = [e for e in entries if all(v[id(e)] != "parse_fail" for v in verdicts)]
    vulnerable = sum(bool(e.get("vulnerable")) for e in common)
    for r, v in zip(results, verdicts):
        flagged = [bool(e.get("vulnerable")) for e in common if v[id(e)] == "flagged"]
        tp = sum(flagged)
        r["on_common"] = {
            "samples": len(common),
            "precision": round(tp / len(flagged), 3) if flagged else 0.0,
            "recall": round(tp / vulnerable, 3) if vulnerable else 0.0,
            "f1": round(2 * tp / (vulnerable + len(flagged)), 3) if vulnerable + len(flagged) else 0.0,
        }
    return len(common)


# ---------------------------------------------------------------------------
# Report writer.
# ---------------------------------------------------------------------------
def write_reports(sections: list[dict], rules_loaded: int, ts: str) -> tuple[Path, Path]:
    """
    `sections` is a list of {dataset, label, mode, results} dicts:
      - mode='paired'      → TP/FP/FN/TN + precision/recall/F1/accuracy
      - mode='by_weakness' → the same, for the findings of the right category
      - mode='vuln_only'   → only TP/FN + recall (no FP measurable)
    """
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RESULTS_DIR / f"run_{ts}.json"
    md_path = RESULTS_DIR / f"run_{ts}.md"

    payload = {
        "timestamp": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "redlyne_rules_loaded": rules_loaded,
        "sections": sections,
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    out = []
    out.append(f"# Redlyne head-to-head bench — {ts}")
    out.append("")
    out.append(f"Engine: Redlyne with **{rules_loaded}** rules. Each tool runs binary classification on every sample. A sample is considered \"flagged\" if the tool reports ≥1 finding (for Pylint: errors/fatal only).")
    out.append("")

    for section in sections:
        out.append(f"## {section['label']}")
        out.append("")
        out.append(section["description"])
        out.append("")

        # Total sample count for this section (constant across tools)
        total_n = (section["results"][0]["TP"] + section["results"][0]["FN"]
                   + section["results"][0]["FP"] + section["results"][0]["TN"]) \
                  if section["results"] else 0

        if section["mode"] != "vuln_only":
            out.append("**All samples** — what a tool can't parse counts as not flagged:")
            out.append("")
            out.append("| Tool | Analyzed | Precision | Recall | F1 | Accuracy |")
            out.append("|---|---|---|---|---|---|")
            for r in section["results"]:
                out.append(
                    f"| **{r['label']}** | {r['coverage']:.1%} ({r['analyzed']}/{total_n}) | "
                    f"{r['precision']:.1%} | {r['recall']:.1%} | {r['f1']:.3f} | "
                    f"{r['accuracy']:.1%} |"
                )
            out.append("")
            common = section["results"][0]["on_common"]["samples"]
            if common < total_n:
                out.append(f"**Only the {common} samples that all of these tools can parse:**")
                out.append("")
                out.append("| Tool | Precision | Recall | F1 |")
                out.append("|---|---|---|---|")
                for r in section["results"]:
                    c = r["on_common"]
                    out.append(f"| **{r['label']}** | {c['precision']:.1%} | {c['recall']:.1%} | {c['f1']:.3f} |")
        else:  # vuln_only
            out.append("Vulnerable-only dataset: no `clean` samples present, so only recall is measurable. Parse failures count as a miss for all samples.")
            out.append("")
            out.append("| Tool | Analyzed | Recall (all samples) | Recall (analyzed only) |")
            out.append("|---|---|---|---|")
            for r in section["results"]:
                out.append(
                    f"| **{r['label']}** | {r['coverage']:.1%} ({r['analyzed']}/{total_n}) | "
                    f"{r['recall']:.1%} | {r['recall_on_analyzed']:.1%} |"
                )
        out.append("")

    out.append("## Notes")
    out.append("")
    out.append("- PoisonPy stores its programs without the indentation of their blocks: only 53 of the 310 are valid Python. What Bandit and Pylint miss there, they miss because of this and not because the code is generated by AI. In SafeCoder the samples are single functions, without the indentation of their class: 97% of them can be parsed alone. (In the reports up to v0.1.2 they had it, and Bandit and Pylint could read 44% of them.)")
    if any(r["tool"] == "semgrep" for section in sections for r in section["results"]):
        out.append("- Semgrep uses its `auto` rules, which change over time.")
    else:
        out.append("- Semgrep isn't in these tables: its figures in the README are of May 2026.")
    out.append("- In the Copilot dataset a finding counts if its category is the one of the scenario: `yaml.load()` of Bandit, to which it gives CWE-20, is counted as CWE-502. For CWE-522 (credentials that aren't protected) also passwords in the code and weak digests count.")
    out.append("- Pylint by design is a code-quality linter, not a security scanner; only `error` and `fatal` messages count as a flag here, and most of them are undefined names and packages that are not installed. Its recall says nothing about vulnerabilities.")
    out.append("- CodeQL is excluded: per-sample database build makes it impractical for these micro-samples.")
    out.append("- The time of these runs is not a comparison: some tools run in parallel, Redlyne in the process of the benchmark. `--latency` measures the time to check one file from the command line.")
    md_path.write_text("\n".join(out), encoding="utf-8")
    return json_path, md_path


# ---------------------------------------------------------------------------
# Latency.
# ---------------------------------------------------------------------------
COMMANDS = {
    "redlyne":   [sys.executable, str(REPO_ROOT / "launch_tool" / "redlyne.py")],
    "bandit":    ["bandit", "-f", "json", "-q"],
    "pylint":    ["pylint", "--output-format=json", "--score=n"],
    "semgrep":   ["semgrep", "scan", "--config=auto", "--json", "--quiet", "--no-git-ignore"],
}


LONGER = ("shlex", "smtplib", "tarfile")  # modules that every Python has


def latency(tools: list[str], files: int = 15, runs: int = 5) -> None:
    """Time to check one file, from the start of the command to its end, one file at a time."""
    short = [e["code"] for e in load_securityeval()][::8][:files]
    lines = statistics.median(len(code.splitlines()) for code in short)
    rows = [(f"{len(short)} SecurityEval samples ({lines:.0f} lines)", short)]
    for name in LONGER:
        code = Path(importlib.util.find_spec(name).origin).read_text(encoding="utf-8")
        rows.append((f"{name}.py ({len(code.splitlines())} lines)", [code] * runs))
    for title, codes in rows:
        print(f"Median for {title}:")
        for tool in tools:
            if tool not in COMMANDS:
                continue
            times = []
            for code in codes:
                with tempfile.TemporaryDirectory() as folder:
                    path = Path(folder) / "sample.py"
                    path.write_text(code, encoding="utf-8")
                    t0 = time.perf_counter()
                    subprocess.run([*COMMANDS[tool], str(path)], capture_output=True)
                    times.append(time.perf_counter() - t0)
            print(f"  {tool:<10} {statistics.median(times) * 1000:7.0f} ms  (from {min(times) * 1000:.0f} to {max(times) * 1000:.0f})")


# ---------------------------------------------------------------------------
# Main.
# ---------------------------------------------------------------------------
def main():
    p = argparse.ArgumentParser()
    p.add_argument("--tools", default="bandit,semgrep,pylint,redlyne",
                   help="Comma-separated subset (default: all of them)")
    p.add_argument("--datasets", default="poisonpy,securityeval,copilot,safecoder",
                   help="Comma-separated datasets (default: poisonpy, securityeval, "
                        "copilot, safecoder; also promsec, see load_promsec() for "
                        "what it can't tell). CVEfixes (whole files) is opt-in via "
                        "--include-cvefixes.")
    p.add_argument("--include-cvefixes", action="store_true",
                   help="Also bench against CVEfixes: whole files of real projects (opt-in).")
    p.add_argument("--copilot-sample", type=int, default=0,
                   help="Cap N programs per Copilot scenario (default: 0, all of them)")
    p.add_argument("--cvefixes-limit", type=int, default=500,
                   help="Cap N paired CVE-file rows from CVEfixes (default: 500, 0=full)")
    p.add_argument("--safecoder-include-fixes", dest="safecoder_include_fixes",
                   action="store_true", default=True,
                   help="For SafeCoder, also count the func_src_after samples "
                        "as clean (enables paired precision/F1). Default: ON.")
    p.add_argument("--no-safecoder-fixes", dest="safecoder_include_fixes",
                   action="store_false",
                   help="For SafeCoder, drop the post-fix samples — recall-only mode. "
                        "Useful when comparing against tools that game precision "
                        "on the fixed side.")
    p.add_argument("--jobs", type=int, default=8,
                   help="How many samples Bandit, Semgrep and Pylint check at the same time (default: 8)")
    p.add_argument("--quick", action="store_true",
                   help="Only Bandit + Redlyne on PoisonPy (smoke run)")
    p.add_argument("--latency", action="store_true",
                   help="Only the time that each tool takes to check one file")
    args = p.parse_args()
    if args.latency:
        latency([t.strip() for t in args.tools.split(",")])
        return

    if args.quick:
        active_tools = ["bandit", "redlyne"]
        active_datasets = ["poisonpy"]
    else:
        active_tools = [t.strip() for t in args.tools.split(",") if t.strip()]
        active_datasets = [d.strip() for d in args.datasets.split(",") if d.strip()]
        # CVEfixes is opt-in: don't include it unless asked.
        if args.include_cvefixes and "cvefixes" not in active_datasets:
            active_datasets.append("cvefixes")
        if not args.include_cvefixes and "cvefixes" in active_datasets:
            active_datasets.remove("cvefixes")

    print("Loading Redlyne rules...", flush=True)
    rules, errors = load_rules(verbose=False)
    print(f"  Redlyne: {len(rules)} rules ({len(errors)} errors)")

    redlyne_runner, redlyne_n = make_redlyne_runner()

    runners = {
        **{k: v for k, v in TOOLS.items()},
        "redlyne": (f"Redlyne ({redlyne_n} rules)", redlyne_runner),
    }

    # Each dataset is either "paired" (has clean+vuln, supports precision/F1)
    # or "vuln_only" (no clean samples, only recall measurable).
    cap = args.copilot_sample if args.copilot_sample > 0 else None
    cve_limit = args.cvefixes_limit if args.cvefixes_limit > 0 else None
    safecoder_paired = args.safecoder_include_fixes
    dataset_specs = {
        "poisonpy": {
            "label": "PoisonPy (Cotroneo et al., ICPC 2024)",
            "description": "310 paired samples (155 vulnerable + 155 clean) curated to evaluate AI-code-generator security — supports precision and F1. Many of Redlyne's rules were developed on it.",
            "loader": load_poisonpy,
            "mode": "paired",
        },
        "securityeval": {
            "label": "SecurityEval (s2e-lab)",
            "description": "121 hand-curated vulnerable Python snippets organized by CWE. Vulnerable-only: precision not measurable.",
            "loader": load_securityeval,
            "mode": "vuln_only",
        },
        "copilot": {
            "label": f"Copilot CWE Scenarios (Pearce et al.)" + (f" — sampled ≤{cap}/scenario" if cap else " — full"),
            "description": "978 Python programs completed by GitHub Copilot in 46 scenarios, each about one CWE. The authors of the dataset found it in 371 of them, with CodeQL or by hand. Only the findings of the OWASP category of that CWE count: the labels say nothing of other weaknesses.",
            "loader": lambda: load_copilot(sample_per_scenario=cap),
            "mode": "by_weakness",
        },
        "safecoder": {
            "label": ("SafeCoder (He et al., ICML 2024)"
                      + (" — paired vuln + commit-fix" if safecoder_paired
                         else " — vulnerable side only")),
            "description": ("526 Python functions (9 CWEs) extracted from real-world "
                            "security commits in `sec-desc` + `sec-new-desc`. "
                            "Each row ships `func_src_before` (vulnerable) and "
                            "`func_src_after` (the human-authored fix from the commit). "
                            "With `--safecoder-include-fixes` (default), both sides "
                            "count → supports precision/F1. "
                            "With `--no-safecoder-fixes`, only the vulnerable side "
                            "is used → recall-only."),
            "loader": lambda: load_safecoder(include_fixes=safecoder_paired),
            "mode": "paired" if safecoder_paired else "vuln_only",
        },
        "promsec": {
            "label": "PromSec (Nazzal et al., CCS 2024)",
            "description": "600 Python files generated by Copilot. NOT a measure of recall: "
                           "535 of them are programs of the Copilot CWE Scenarios, and the "
                           "authors of that dataset judged 341 of them not vulnerable.",
            "loader": load_promsec,
            "mode": "vuln_only",
        },
        "cvefixes": {
            "label": f"CVEfixes (Bhandari et al., PROMISE 2021)" + (f" — first {cve_limit} CVE-file pairs" if cve_limit else " — full"),
            "description": "Real CVE fixes from public open-source projects. Each `file_change` ships paired code_before (vulnerable) and code_after (fixed) — supports precision and F1 on real-world, production-grade code (not synthetic snippets).",
            "loader": lambda: load_cvefixes(limit=cve_limit),
            "mode": "paired",
        },
    }

    sections = []
    for ds_id in active_datasets:
        if ds_id not in dataset_specs:
            print(f"  ! unknown dataset: {ds_id}, skipping")
            continue
        spec = dataset_specs[ds_id]
        print(f"\n--- Loading {spec['label']} ---", flush=True)
        entries = spec["loader"]()
        if not entries:
            print(f"  ! dataset {ds_id} not found on disk, skipping")
            continue
        print(f"  {len(entries)} samples")

        # Vuln-only datasets (SecurityEval) ship entries without
        # a `vulnerable` field because all entries are vulnerable by design.
        # Force the flag here so the bench classifier counts them as TP/FN.
        if spec["mode"] == "vuln_only":
            entries = [{**e, "vulnerable": 1} for e in entries]

        section_results = []
        for tool_id in active_tools:
            if tool_id not in runners:
                print(f"  ! unknown tool: {tool_id}, skipping")
                continue
            by_weakness = spec["mode"] == "by_weakness"
            if by_weakness and tool_id == "pylint":
                continue  # its findings have no category
            label, runner = runners[tool_id]
            section_results.append(bench_tool(tool_id, label, runner, entries, by_weakness, args.jobs))
        if not section_results:
            continue
        on_common_samples(entries, section_results)

        sections.append({
            "dataset": ds_id,
            "label": spec["label"],
            "description": spec["description"],
            "mode": spec["mode"],
            "results": section_results,
        })

    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    json_path, md_path = write_reports(sections, len(rules), ts)
    print()
    print(f"Wrote {json_path.relative_to(REPO_ROOT)}")
    print(f"Wrote {md_path.relative_to(REPO_ROOT)}")
    print()
    for section in sections:
        print(f"=== {section['label']} ===")
        if not section["results"]:
            continue
        total_n = (section["results"][0]["TP"] + section["results"][0]["FN"]
                   + section["results"][0]["FP"] + section["results"][0]["TN"])
        for r in section["results"]:
            cov = f"cov={r['coverage']:.0%}({r['analyzed']}/{total_n})"
            if section["mode"] != "vuln_only":
                # `all` = parse_fail counted as no-flag
                # `analyzed` = restricted to samples the tool actually processed
                print(f"  {r['label']:<45} {cov}")
                print(f"    all:      P={r['precision']:.1%}  R={r['recall']:.1%}  F1={r['f1']:.3f}  Acc={r['accuracy']:.1%}")
                print(f"    analyzed: P={r['precision_on_analyzed']:.1%}  R={r['recall_on_analyzed']:.1%}  F1={r['f1_on_analyzed']:.3f}  Acc={r['accuracy_on_analyzed']:.1%}")
                c = r["on_common"]
                print(f"    by all:   P={c['precision']:.1%}  R={c['recall']:.1%}  F1={c['f1']:.3f}  ({c['samples']} samples that all the tools can parse)")
            else:
                print(f"  {r['label']:<45} {cov}  "
                      f"R-all={r['recall']:.1%}  R-analyzed={r['recall_on_analyzed']:.1%}")
        print()


if __name__ == "__main__":
    main()
