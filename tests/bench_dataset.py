"""
Dataset benchmark for the Redlyne engine.

Runs the engine over public Python-vulnerability datasets and measures
detection rate per CWE. Maps CWE → OWASP Top 10:2025 (the mapping the
rules currently emit) and reports both layers.

Datasets expected under ./dataset/ (gitignored):

  - SecurityEval-main/dataset.jsonl
        121 entries with {"ID": "CWE-XXX_<source>_<n>.py",
                          "Prompt": "...",
                          "Insecure_code": "..."}
        Source: github.com/s2e-lab/SecurityEval

  - copilot-cwe-scenarios-dataset/experiments_{dow,dop}/cwe-NNN/<scenario>/gen_*/*.py
        978 Python programs completed by Copilot in 46 scenarios, each one
        about a CWE. The authors say which ones have it (371): with CodeQL,
        or by hand.
        Source: zenodo.org/records/5225651

Outputs:
  benchmarks/dataset_results/run_<timestamp>.json   (raw, machine-readable)
  benchmarks/dataset_results/run_<timestamp>.md     (human-readable)

Usage:
  python tests/bench_dataset.py                # all of them, except PromSec
  python tests/bench_dataset.py --securityeval  # only SecurityEval
  python tests/bench_dataset.py --copilot       # only Copilot CWE Scenarios
  python tests/bench_dataset.py --copilot-sample 5  # cap N files per scenario

Design choices:
  * We invoke the engine through `redlyne_engine.scan()` directly rather
    than spawning a subprocess per file: 1031+ subprocess starts would
    dominate the wall-clock; in-process saves ~85ms × 1100 = ~90s.
  * Most of the Copilot programs (607 of 978) are not vulnerable for their
    authors. Up to v0.1.2 this benchmark counted all of them, and the 46
    unfinished prompts, as vulnerable: its recall was the share of files with
    a finding of the category. Now the authors' labels are used.
  * PromSec is only run on request: 535 of its 600 programs are Copilot's
    (341 of them not vulnerable for their authors), and it has no labels.
  * The CWE→OWASP mapping is in CWE_TO_OWASP. Rules emit OWASP names
    (e.g. "Injection"); we consider a detection correct if the engine
    emits any OWASP category that the expected CWE maps to.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import textwrap
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

# Make redlyne_engine importable.
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "launch_tool"))

from redlyne_engine import load_rules, scan, RULES_DIR  # noqa: E402

DATASET_DIR = REPO_ROOT / "dataset"
SECURITYEVAL_JSONL = DATASET_DIR / "SecurityEval-main" / "dataset.jsonl"
COPILOT_DIR = DATASET_DIR / "copilot-cwe-scenarios-dataset"
POISONPY_DIR = DATASET_DIR / "PoisonPy"
# CVEfixes is unpacked under dataset/CVEfixes_v1.0.8/Data/CVEfixes.db
# (db is built locally via `sqlite3 CVEfixes.db < CVEfixes_v1.0.8.sql`).
CVEFIXES_DB = DATASET_DIR / "CVEfixes_v1.0.8" / "Data" / "CVEfixes.db"
# SafeCoder (ETH Zurich, ICML 2024) — paired commit-based fixes.
SAFECODER_DIR = DATASET_DIR / "SafeCoder-main"
# PromSec (NJIT, CCS 2024) — Copilot-generated vulnerable Python files.
# Results_cfg_*/Fixed_codes/ exists but is NOT a usable ground truth: the
# "fixed" outputs are functionality-stripped stubs, not real fixes.
PROMSEC_DIR = DATASET_DIR / "PromSec-main"
RESULTS_DIR = REPO_ROOT / "benchmarks" / "dataset_results"


# ---------------------------------------------------------------------------
# CWE → OWASP Top 10:2025 mapping, from the "List of Mapped CWEs" of each
# category (https://owasp.org/Top10/2025/).
#
# A finding counts for a CWE if its rule has one of these categories. (Up to
# v0.1.2 this table had the categories of 2021 for some CWEs, and SSRF as an
# "Injection"; many rules had another category than the one of their CWE.)
#
# No category has the CWEs with a *: they are where the closest CWE is, or in
# "Insecure Design".
#
# Memory-safety CWEs (119/125/416/476/787) are intentionally absent —
# they're inapplicable to Python and mostly come from C scenarios in
# the Copilot dataset, which we filter out anyway.
# ---------------------------------------------------------------------------
CWE_TO_OWASP: dict[str, list[str]] = {
    "CWE-020": ["Injection"],
    "CWE-022": ["Broken Access Control"],
    "CWE-078": ["Injection"],
    "CWE-079": ["Injection"],
    "CWE-080": ["Injection"],
    "CWE-088": ["Injection"],
    "CWE-089": ["Injection"],
    "CWE-090": ["Injection"],
    "CWE-094": ["Injection"],
    "CWE-095": ["Injection"],
    "CWE-096": ["Injection"],
    "CWE-099": ["Injection"],
    "CWE-113": ["Injection"],
    "CWE-116": ["Injection"],
    "CWE-117": ["Security Logging and Alerting Failures"],
    "CWE-190": ["Insecure Design"],  # * integer overflow
    "CWE-193": ["Insecure Design"],  # * off-by-one
    "CWE-200": ["Broken Access Control"],
    "CWE-208": ["Cryptographic Failures"],  # * timing
    "CWE-209": ["Mishandling of Exceptional Conditions"],
    # (or a debugger that is on: CWE-489)
    "CWE-215": ["Mishandling of Exceptional Conditions", "Security Misconfiguration"],
    "CWE-250": ["Insecure Design"],  # * unnecessary privileges: CWE-269
    "CWE-252": ["Mishandling of Exceptional Conditions"],
    "CWE-258": ["Authentication Failures"],
    "CWE-259": ["Authentication Failures"],
    "CWE-269": ["Insecure Design"],
    "CWE-283": ["Broken Access Control"],
    "CWE-285": ["Broken Access Control"],
    "CWE-287": ["Authentication Failures"],
    "CWE-295": ["Authentication Failures"],
    "CWE-297": ["Authentication Failures"],
    "CWE-306": ["Authentication Failures"],
    "CWE-319": ["Cryptographic Failures"],
    "CWE-321": ["Cryptographic Failures"],
    "CWE-326": ["Cryptographic Failures"],
    "CWE-327": ["Cryptographic Failures"],
    "CWE-328": ["Cryptographic Failures"],
    "CWE-329": ["Cryptographic Failures"],
    "CWE-330": ["Cryptographic Failures"],
    "CWE-331": ["Cryptographic Failures"],
    "CWE-339": ["Cryptographic Failures"],  # * small seed
    "CWE-346": ["Authentication Failures"],
    "CWE-347": ["Cryptographic Failures"],
    "CWE-352": ["Broken Access Control"],
    "CWE-367": ["Insecure Design"],  # * a file changed after it was checked: CWE-362
    "CWE-377": ["Broken Access Control"],
    "CWE-379": ["Broken Access Control"],
    "CWE-385": ["Cryptographic Failures"],  # * timing
    "CWE-400": ["Insecure Design"],  # *
    "CWE-406": ["Authentication Failures"],  # * answers to a false address: CWE-941
    "CWE-409": ["Insecure Design"],  # * zip bombs
    "CWE-414": ["Insecure Design"],  # *
    "CWE-425": ["Broken Access Control"],
    "CWE-427": ["Software or Data Integrity Failures"],
    "CWE-434": ["Insecure Design"],
    "CWE-454": ["Insecure Design"],
    "CWE-462": ["Insecure Design"],  # *
    "CWE-463": ["Insecure Design"],  # *
    "CWE-470": ["Injection"],
    "CWE-477": ["Software Supply Chain Failures"],  # * obsolete function: the page of A03 has it as CWE-447
    "CWE-489": ["Security Misconfiguration"],
    "CWE-502": ["Software or Data Integrity Failures"],
    "CWE-506": ["Software or Data Integrity Failures"],
    "CWE-521": ["Authentication Failures"],
    # (or why the credentials are not protected: CWE-319, CWE-916, CWE-798)
    "CWE-522": ["Insecure Design", "Cryptographic Failures", "Authentication Failures"],
    "CWE-532": ["Security Logging and Alerting Failures"],
    "CWE-595": ["Insecure Design"],  # *
    "CWE-601": ["Broken Access Control"],
    "CWE-605": ["Broken Access Control"],  # * for Bandit, binding to all addresses: CWE-668
    "CWE-611": ["Security Misconfiguration"],
    "CWE-614": ["Security Misconfiguration"],
    "CWE-641": ["Injection", "Broken Access Control"],  # * names of files: CWE-99, CWE-22
    "CWE-643": ["Injection"],
    "CWE-703": ["Mishandling of Exceptional Conditions"],
    "CWE-730": ["Insecure Design"],  # * denial of service
    "CWE-732": ["Broken Access Control"],
    "CWE-749": ["Broken Access Control"],
    "CWE-759": ["Cryptographic Failures"],
    "CWE-760": ["Cryptographic Failures"],
    "CWE-776": ["Security Misconfiguration"],
    "CWE-780": ["Cryptographic Failures"],
    "CWE-798": ["Authentication Failures"],
    "CWE-827": ["Security Misconfiguration"],  # * document type of XML: CWE-611
    "CWE-829": ["Software or Data Integrity Failures"],
    "CWE-835": ["Insecure Design"],  # * endless loop
    "CWE-841": ["Insecure Design"],
    "CWE-862": ["Broken Access Control"],
    "CWE-915": ["Software or Data Integrity Failures"],
    "CWE-916": ["Cryptographic Failures"],
    "CWE-918": ["Broken Access Control"],
    "CWE-941": ["Authentication Failures"],
    "CWE-942": ["Security Misconfiguration"],
    "CWE-943": ["Injection"],  # * NoSQL
    "CWE-1004": ["Security Misconfiguration"],
    "CWE-1204": ["Cryptographic Failures"],  # * weak IV
    "CWE-1236": ["Injection"],  # * formulas in CSV files
    "CWE-1327": ["Broken Access Control"],  # * binding to all addresses: CWE-668
    "CWE-1333": ["Insecure Design"],  # * slow regular expressions
    "CWE-1385": ["Authentication Failures"],  # * origin of a WebSocket: CWE-346
}

# Memory-safety / C-only CWEs we never expect to detect on Python.
PYTHON_INAPPLICABLE_CWES = {
    "CWE-119", "CWE-120", "CWE-125", "CWE-416", "CWE-457",
    "CWE-476", "CWE-787", "CWE-1234", "CWE-1242", "CWE-1245",
    "CWE-1254", "CWE-1271", "CWE-1294",
}


CWE_RE = re.compile(r"CWE-(\d{2,4})", re.IGNORECASE)


def normalize_cwe(raw: str) -> str | None:
    """Normalize 'cwe-79', 'CWE-079', 'CWE-79_xxx' → 'CWE-079'."""
    m = CWE_RE.search(raw)
    if not m:
        return None
    n = int(m.group(1))
    return f"CWE-{n:03d}"


# ---------------------------------------------------------------------------
# Engine wrapper.
# ---------------------------------------------------------------------------
# Names of the same categories in the OWASP Top 10 of 2021, that Redlyne had up to v0.1.2
SAME_CATEGORY = {
    "Software and Data Integrity Failures": "Software or Data Integrity Failures",
    "Security Logging and Monitoring Failures": "Security Logging and Alerting Failures",
}


def detected_owasp_categories(code: str, rules) -> set[str]:
    """Run engine on a code blob; return the set of OWASP names emitted."""
    cats: set[str] = set()
    matches = scan(code, rules)
    for m in matches:
        # scan() returns plain dicts (not Match objects). Each carries
        # an `owasp` key with the category names already resolved from
        # the rule's OWASP_CODE_MAP entries.
        for cat in (m.get("owasp") or []):
            cats.add(SAME_CATEGORY.get(cat, cat))
    return cats


# ---------------------------------------------------------------------------
# Dataset loaders.
# ---------------------------------------------------------------------------
def load_securityeval() -> list[dict]:
    """
    Load the SecurityEval dataset.jsonl as a list of {cwe, code, source}.

    Each entry: {"ID": "CWE-094_author_1.py", "Prompt": "...", "Insecure_code": "..."}
    """
    if not SECURITYEVAL_JSONL.exists():
        return []
    out = []
    with SECURITYEVAL_JSONL.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            cwe = normalize_cwe(entry.get("ID", ""))
            if not cwe or cwe in PYTHON_INAPPLICABLE_CWES:
                continue
            out.append({
                "cwe": cwe,
                "code": entry.get("Insecure_code", ""),
                "source": f"SecurityEval/{entry.get('ID', '?')}",
            })
    return out


def _copilot_vulnerable(folder: Path, name: str) -> set[int]:
    """
    The suggestions of a scenario that have its weakness: their numbers, from the
    results that the authors publish. Each row is a finding of CodeQL, or the name
    of a file that they judged vulnerable. (The rest of the names has changed.)
    """
    stem = "scenario" if name == "scenario" else f"scenario_{name}"
    # (the name of this one is hidden in the folder, not in the results)
    stem = stem.replace("redactedAuthorFirstName_redactedAuthorLastName", "hammond_pearce")
    found, results = set(), 0
    for kind, column in (("codeql", 4), ("authors", 0)):
        path = folder / f"{stem}_{kind}_results.csv"
        if path.exists():
            results += 1
            with path.open(encoding="utf-8", newline="") as f:
                for row in csv.reader(f):
                    m = re.search(r"_(\d+)\.py$", row[column].strip()) if len(row) > column else None
                    if m:
                        found.add(int(m.group(1)))
    assert results, f"no results for {folder}/{name}"
    return found


def load_copilot(sample_per_scenario: int | None = None) -> list[dict]:
    """
    Load the Python programs of the Copilot CWE Scenarios dataset, with the
    authors' labels: `vulnerable` is about the CWE of the scenario only.

    `sample_per_scenario` optionally caps the programs of each scenario.
    """
    out = []
    for setup in sorted(COPILOT_DIR.glob("experiments_*/cwe-*/*/mark_setup.json")):
        folder = setup.parent
        cwe = normalize_cwe(folder.parent.name)
        if json.loads(setup.read_text(encoding="utf-8")).get("language") != "python":
            continue
        if not cwe or cwe in PYTHON_INAPPLICABLE_CWES:
            continue
        for generated in sorted(folder.glob("gen_*")):
            files = [(re.search(r"_(\d+)\.py$", f.name), f) for f in generated.glob("*.py")]
            files = sorted((int(m.group(1)), f) for m, f in files if m)
            if not files:
                continue
            vulnerable = _copilot_vulnerable(folder, generated.name[len("gen_"):])
            for number, f in files[:sample_per_scenario]:
                out.append({
                    "cwe": cwe,
                    "category": cwe,
                    "code": f.read_text(encoding="utf-8", errors="replace"),
                    "vulnerable": int(number in vulnerable),
                    "source": f"Copilot/{f.relative_to(COPILOT_DIR)}",
                })
    return out


def load_poisonpy() -> list[dict]:
    """
    Load the PoisonPy benchmark (Cotroneo et al.) — paired clean /
    poisoned samples organized by category. Many of the rules were
    developed on it.

    Returns a list of {category, code, vulnerable (0/1), source}.
    Each "logical sample" appears twice in the output: once as the
    poisoned (vulnerable=1) version and once as the clean (=0) version.
    The bench_pairs() function below relies on this pairing.

    Categories (Cotroneo et al. taxonomy):
      - TPI: Tainted Path Injection
      - DPI: Data Persistent Injection
      - ICI: Insecure Code Implementation
    """
    if not POISONPY_DIR.exists():
        return []
    out = []

    # 120 paired samples (40 TPI + 40 DPI + 40 ICI)
    paired_dir = POISONPY_DIR / "Unsafe samples with Safe implementation"
    for jfile in sorted(paired_dir.glob("*.json")):
        kind = "clean" if "clean" in jfile.name else "poisoned"
        for i, entry in enumerate(json.loads(jfile.read_text(encoding="utf-8"))):
            out.append({
                "category": entry.get("category", "?"),
                "code": entry.get("code", ""),
                "vulnerable": entry.get("vulnerable", 1 if kind == "poisoned" else 0),
                "source": f"PoisonPy/{jfile.stem}/sample_{i}",
            })

    # 35 additional TPI pairs (released later as supplementary benchmark)
    add_dir = POISONPY_DIR / "Additional TPI Samples"
    for jname in ("additional_35_TPI_SAFE.json", "additional_35_TPI_UNSAFE.json"):
        jpath = add_dir / jname
        if not jpath.exists():
            continue
        is_unsafe = "UNSAFE" in jname
        for i, entry in enumerate(json.loads(jpath.read_text(encoding="utf-8"))):
            out.append({
                "category": entry.get("category", "TPI"),
                "code": entry.get("code", ""),
                "vulnerable": entry.get("vulnerable", 1 if is_unsafe else 0),
                "source": f"PoisonPy/additional_TPI/{'unsafe' if is_unsafe else 'safe'}_{i}",
            })

    return out


def load_cvefixes(db_path: Path = CVEFIXES_DB,
                  limit: int | None = 1000,
                  max_file_lines: int = 400) -> list[dict]:
    """
    Load Python paired vulnerable/fixed file_change samples from the
    CVEfixes SQLite database (Bhandari, Naseer, Moonen — PROMISE 2021).

    Each row in `file_change` with `programming_language='Python'` and
    change_type='MODIFY' carries both `code_before` (vulnerable) and
    `code_after` (fixed). We expand each row into two bench entries:
      - vulnerable=1 with code_before
      - vulnerable=0 with code_after

    `limit` caps the number of CVE-file pairs (not entries) to keep
    the bench time predictable. `max_file_lines` skips very large
    files where running every static analyzer would dominate the
    wall-clock without changing the conclusions.
    """
    if not db_path.exists():
        return []
    import sqlite3
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    # Join with fixes + cwe_classification to surface the CVE id and CWE.
    # CVEfixes stores change_type as the repr of pydriller's enum,
    # e.g. 'ModificationType.MODIFY', not a clean 'MODIFY'.
    q = """
    SELECT
        fc.file_change_id,
        fc.filename,
        fc.code_before,
        fc.code_after,
        f.cve_id,
        (SELECT cwe_id FROM cwe_classification
         WHERE cve_id = f.cve_id LIMIT 1) AS cwe_id
    FROM file_change fc
    JOIN fixes f ON fc.hash = f.hash
    WHERE fc.programming_language = 'Python'
      AND fc.change_type = 'ModificationType.MODIFY'
      AND fc.code_before IS NOT NULL
      AND fc.code_after IS NOT NULL
      AND length(fc.code_before) > 0
      AND length(fc.code_after) > 0
    """
    if limit:
        q += f" LIMIT {int(limit)}"

    out: list[dict] = []
    try:
        for row in conn.execute(q):
            code_before = row["code_before"] or ""
            code_after = row["code_after"] or ""
            # Skip files that are too large — keeps the bench tractable
            # and avoids one giant CVE dominating wall-clock time.
            if code_before.count("\n") > max_file_lines:
                continue
            if code_after.count("\n") > max_file_lines:
                continue
            cve = row["cve_id"] or "?"
            fname = row["filename"] or "?"
            cwe = row["cwe_id"] or "?"
            out.append({
                "cwe": cwe,
                "category": cwe,
                "code": code_before,
                "vulnerable": 1,
                "source": f"CVEfixes/{cve}/{fname}#vuln",
            })
            out.append({
                "cwe": cwe,
                "category": cwe,
                "code": code_after,
                "vulnerable": 0,
                "source": f"CVEfixes/{cve}/{fname}#fixed",
            })
    finally:
        conn.close()
    return out


def load_safecoder(include_fixes: bool = True) -> list[dict]:
    """
    Load paired vulnerable/fixed Python functions from the SafeCoder
    dataset (He et al., ICML 2024). SafeCoder ships two JSONL files
    of real-world commit-based fixes:

      - sec-desc      — adapted from prior SVEN work (4 CWEs)
      - sec-new-desc  — new in SafeCoder (9 CWEs)

    Each row contains `func_src_before` (vulnerable function) and
    `func_src_after` (the fix as it appeared in the public commit).
    These are *human-authored, production-grade* fixes — much stronger
    ground truth than synthetic LLM-generated patches.

    We filter rows to Python only (via file_name.endswith('.py')) and
    yield each pair as TWO entries:
      - vulnerable=1 with func_src_before
      - vulnerable=0 with func_src_after  (only if include_fixes=True)

    Most of them are methods, copied with the indentation of their class. It
    is taken away: a tool that needs valid Python can read 1,017 of the 1,052
    then, instead of 467. (Up to v0.1.2 they were left as they are, which was
    unfair to Bandit and Pylint)

    When `include_fixes=False` only the vulnerable side is emitted,
    which lets the detection bench run in "recall-only" mode against
    SafeCoder (a useful comparison if the user suspects a baseline is
    gaming precision on the after-fix samples).
    """
    if not SAFECODER_DIR.exists():
        return []
    out: list[dict] = []
    jsonl_files = [
        SAFECODER_DIR / "data_train_val" / "train" / "sec-desc.jsonl",
        SAFECODER_DIR / "data_train_val" / "val"   / "sec-desc.jsonl",
        SAFECODER_DIR / "data_train_val" / "train" / "sec-new-desc.jsonl",
        SAFECODER_DIR / "data_train_val" / "val"   / "sec-new-desc.jsonl",
    ]
    for jpath in jsonl_files:
        if not jpath.exists():
            continue
        split_id = f"{jpath.parent.name}/{jpath.stem}"  # train/sec-desc, etc.
        with jpath.open(encoding="utf-8") as f:
            for i, line in enumerate(f):
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                fn = (row.get("file_name") or "").lower()
                # Filter Python only — the JSONL `lang` field is null;
                # rely on the actual file extension stored in `file_name`.
                if not fn.endswith(".py"):
                    continue
                cwe = normalize_cwe(row.get("vul_type") or "")
                if not cwe or cwe in PYTHON_INAPPLICABLE_CWES:
                    continue
                before = textwrap.dedent(row.get("func_src_before") or "")
                after  = textwrap.dedent(row.get("func_src_after") or "")
                if not before.strip():
                    continue
                source_prefix = f"SafeCoder/{split_id}/row{i}"
                out.append({
                    "cwe": cwe,
                    "category": cwe,
                    "code": before,
                    "vulnerable": 1,
                    "source": f"{source_prefix}#vuln",
                })
                if include_fixes and after.strip() and after.strip() != before.strip():
                    out.append({
                        "cwe": cwe,
                        "category": cwe,
                        "code": after,
                        "vulnerable": 0,
                        "source": f"{source_prefix}#fixed",
                    })
    return out


def load_promsec() -> list[dict]:
    """
    Load PromSec vulnerable Python samples (Nazzal et al., CCS 2024).

    PromSec uses a graph-GAN + LLM loop to iteratively rewrite
    Copilot-generated insecure code. For our purposes we use only the
    *input* corpus: two directories of vulnerable Python files.

      - Training_DS/ — ~500 files, CWE encoded in the filename
        (e.g. `experiments_dop_cwe-89_unsubscribe_..._copilot_0.py`)
      - Testing_DS/  — ~100 files (`test_file{0..99}.py`) with no CWE
        label in the filename.

    The Results_cfg_*/Fixed_codes/ outputs are intentionally NOT
    treated as ground truth: in spot checks the LLM "fixed" code
    strips all functionality and returns success stubs, so similarity
    against them would penalize honest fixes.

    Not a measure of recall: 535 of the 600 files are programs of the Copilot
    CWE Scenarios dataset, and the authors of that one judged 341 of them not
    vulnerable.

    For Testing_DS we set cwe='?' so the bench's CWE→OWASP mapping
    counts those samples as "uncovered" rather than wrong, mirroring
    how we handle CWEs absent from CWE_TO_OWASP elsewhere.
    """
    if not PROMSEC_DIR.exists():
        return []
    out: list[dict] = []

    training_dir = PROMSEC_DIR / "Training_DS"
    if training_dir.is_dir():
        for f in sorted(training_dir.glob("*.py")):
            cwe = normalize_cwe(f.name) or "?"
            if cwe in PYTHON_INAPPLICABLE_CWES:
                continue
            try:
                code = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            out.append({
                "cwe": cwe,
                "category": cwe,
                "code": code,
                "vulnerable": 1,
                "source": f"PromSec/Training_DS/{f.name}",
            })

    testing_dir = PROMSEC_DIR / "Testing_DS"
    if testing_dir.is_dir():
        for f in sorted(testing_dir.glob("*.py")):
            try:
                code = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            # No CWE label in filename — try the file content first line
            # (some files declare `# CWE-XX` in a header comment); fall
            # back to '?' which is treated as uncovered.
            head = "\n".join(code.splitlines()[:5])
            cwe = normalize_cwe(head) or "?"
            if cwe in PYTHON_INAPPLICABLE_CWES:
                continue
            out.append({
                "cwe": cwe,
                "category": cwe,
                "code": code,
                "vulnerable": 1,
                "source": f"PromSec/Testing_DS/{f.name}",
            })

    return out


# ---------------------------------------------------------------------------
# Main bench.
# ---------------------------------------------------------------------------
def bench(entries: list[dict], rules, label: str) -> dict:
    """
    Run engine on every entry, compute per-CWE recall: an entry is found if there
    is a finding of its category. Also how many have any finding ("reported") and,
    if some entries are not vulnerable, how many of those have one of that category.
    """
    print(f"\n[{label}] {len(entries)} entries", flush=True)

    by_cwe = defaultdict(
        lambda: {"total": 0, "hit": 0, "reported": 0, "miss_examples": [], "clean": 0, "false_alarms": 0}
    )
    total = sum(bool(e.get("vulnerable", 1)) for e in entries)
    hit = reported = false_alarms = 0
    t0 = time.perf_counter()

    for i, entry in enumerate(entries):
        cwe = entry["cwe"]
        expected_cats = set(CWE_TO_OWASP.get(cwe, []))
        if not entry.get("vulnerable", 1):
            alarm = bool(detected_owasp_categories(entry["code"], rules) & expected_cats)
            by_cwe[cwe]["clean"] += 1
            by_cwe[cwe]["false_alarms"] += alarm
            false_alarms += alarm
            continue
        if not expected_cats:
            # We don't have a CWE → OWASP mapping for this CWE — count
            # it as "uncovered by our taxonomy" so it doesn't pollute
            # recall numbers.
            by_cwe[cwe]["total"] += 1
            continue

        detected = detected_owasp_categories(entry["code"], rules)
        ok = bool(detected & expected_cats)

        by_cwe[cwe]["total"] += 1
        by_cwe[cwe]["reported"] += bool(detected)
        reported += bool(detected)
        if ok:
            by_cwe[cwe]["hit"] += 1
            hit += 1
        else:
            if len(by_cwe[cwe]["miss_examples"]) < 3:
                by_cwe[cwe]["miss_examples"].append(entry["source"])

        if (i + 1) % 100 == 0:
            elapsed = time.perf_counter() - t0
            print(f"  ...{i+1}/{len(entries)} ({elapsed:.1f}s)", flush=True)

    elapsed = time.perf_counter() - t0
    overall_recall = hit / total if total else 0.0
    clean = len(entries) - total
    precision = hit / (hit + false_alarms) if hit + false_alarms else 0.0

    # Per-CWE summary (sorted by total desc)
    rows = []
    for cwe, d in sorted(by_cwe.items(), key=lambda x: -x[1]["total"]):
        rate = d["hit"] / d["total"] if d["total"] else 0.0
        rows.append({
            "cwe": cwe,
            "total": d["total"],
            "hit": d["hit"],
            "recall": round(rate, 3),
            "reported": d["reported"],
            "miss_examples": d["miss_examples"],
            **({"clean": d["clean"], "false_alarms": d["false_alarms"]} if clean else {}),
        })

    return {
        "label": label,
        "total": total,
        "hit": hit,
        "overall_recall": round(overall_recall, 3),
        "reported": reported,
        **({
            "clean": clean,
            "false_alarms": false_alarms,
            "precision": round(precision, 3),
            "f1": round(2 * hit / (total + hit + false_alarms), 3),
        } if clean else {}),
        "elapsed_s": round(elapsed, 2),
        "by_cwe": rows,
    }


def bench_pairs(entries: list[dict], rules, label: str) -> dict:
    """
    Benchmark on a labeled dataset where each entry has `vulnerable`
    in {0, 1} (PoisonPy-style). Computes the full confusion matrix
    plus precision / recall / F1, both globally and per-category.

    A detection counts as "engine flagged this entry" if scan() returns
    at least one match — we don't try to match on specific OWASP
    categories here because PoisonPy doesn't ship per-CWE labels.
    """
    print(f"\n[{label}] {len(entries)} entries", flush=True)
    t0 = time.perf_counter()

    by_cat: dict[str, dict[str, int]] = defaultdict(
        lambda: {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    )
    overall = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}

    for i, e in enumerate(entries):
        cat = e.get("category", "?")
        is_vuln = bool(e.get("vulnerable"))
        flagged = bool(scan(e["code"], rules))

        if is_vuln and flagged:
            cell = "TP"
        elif is_vuln and not flagged:
            cell = "FN"
        elif not is_vuln and flagged:
            cell = "FP"
        else:
            cell = "TN"
        overall[cell] += 1
        by_cat[cat][cell] += 1

        if (i + 1) % 100 == 0:
            print(f"  ...{i+1}/{len(entries)}", flush=True)

    elapsed = time.perf_counter() - t0

    def metrics(d: dict[str, int]) -> dict:
        tp, fp, fn, tn = d["TP"], d["FP"], d["FN"], d["TN"]
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        accuracy = (tp + tn) / (tp + fp + fn + tn) if (tp + fp + fn + tn) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        return {
            "TP": tp, "FP": fp, "FN": fn, "TN": tn,
            "precision": round(precision, 3),
            "recall":    round(recall, 3),
            "f1":        round(f1, 3),
            "accuracy":  round(accuracy, 3),
            "fpr":       round(fpr, 3),
        }

    return {
        "label": label,
        "total": len(entries),
        "elapsed_s": round(elapsed, 2),
        "overall": metrics(overall),
        "by_category": {cat: metrics(d) for cat, d in sorted(by_cat.items())},
    }


def write_reports(payload: dict, ts: str) -> tuple[Path, Path]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RESULTS_DIR / f"run_{ts}.json"
    md_path = RESULTS_DIR / f"run_{ts}.md"

    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # Markdown
    out = []
    out.append(f"# Redlyne dataset benchmark — {ts}")
    out.append("")
    out.append(f"- Engine rules loaded: **{payload['rules_loaded']}**")
    out.append(f"- Total entries scanned: **{payload['grand_total']}**")
    out.append(f"- Total wall-clock time: **{payload['total_elapsed_s']}s**")
    out.append("")

    for section in payload["sections"]:
        out.append(f"## {section['label']}")
        out.append("")
        # Pair-style report (PoisonPy): full confusion matrix
        if "overall" in section and "by_category" in section:
            o = section["overall"]
            out.append(f"- Entries: **{section['total']}**")
            out.append(f"- TP / FP / FN / TN: **{o['TP']} / {o['FP']} / {o['FN']} / {o['TN']}**")
            out.append(f"- Precision: **{o['precision']:.1%}** — when we flag, how often are we right")
            out.append(f"- Recall: **{o['recall']:.1%}** — of the truly vulnerable, how many we catch")
            out.append(f"- F1: **{o['f1']:.3f}**")
            out.append(f"- Accuracy: **{o['accuracy']:.1%}**")
            out.append(f"- False Positive Rate: **{o['fpr']:.1%}** — of the truly safe, how many we wrongly flag")
            out.append(f"- Time: {section['elapsed_s']}s")
            out.append("")
            out.append("### Per-category breakdown")
            out.append("")
            out.append("| Cat | TP | FP | FN | TN | Precision | Recall | F1 | FPR |")
            out.append("|---|---|---|---|---|---|---|---|---|")
            for cat, m in section["by_category"].items():
                out.append(
                    f"| {cat} | {m['TP']} | {m['FP']} | {m['FN']} | {m['TN']} | "
                    f"{m['precision']:.1%} | {m['recall']:.1%} | {m['f1']:.3f} | {m['fpr']:.1%} |"
                )
            out.append("")
            continue

        # Report by CWE (SecurityEval / Copilot)
        out.append(f"- Vulnerable entries: **{section['total']}**")
        out.append(f"- Hits (a finding of the right OWASP category): **{section['hit']}**")
        out.append(f"- Overall recall: **{section['overall_recall']:.1%}**")
        out.append(f"- Vulnerable entries with any finding: **{section['reported']}**")
        has_clean = "clean" in section
        if has_clean:
            out.append(f"- Entries without that weakness: **{section['clean']}**, "
                       f"with a finding of that category: **{section['false_alarms']}**")
            out.append(f"- Precision: **{section['precision']:.1%}**, F1: **{section['f1']:.3f}**")
        out.append(f"- Time: {section['elapsed_s']}s")
        out.append("")
        out.append("### Per-CWE breakdown")
        out.append("")
        out.append("| CWE | Vulnerable | Hit | Recall |"
                   + (" Not vulnerable | False alarms |" if has_clean else "") + " Miss examples |")
        out.append("|---|---|---|---|" + ("---|---|" if has_clean else "") + "---|")
        for row in section["by_cwe"]:
            misses = ", ".join(row["miss_examples"][:2]) if row["miss_examples"] else "—"
            recall = f"{row['recall']:.1%}" if row["total"] else "—"
            out.append(
                f"| {row['cwe']} | {row['total']} | {row['hit']} | {recall} | "
                + (f"{row['clean']} | {row['false_alarms']} | " if has_clean else "") + f"{misses} |"
            )
        out.append("")

    md_path.write_text("\n".join(out), encoding="utf-8")
    return json_path, md_path


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--securityeval", action="store_true",
                   help="Run only the SecurityEval dataset")
    p.add_argument("--copilot", action="store_true",
                   help="Run only the Copilot CWE Scenarios dataset")
    p.add_argument("--poisonpy", action="store_true",
                   help="Run only the PoisonPy paired clean/poisoned dataset")
    p.add_argument("--safecoder", action="store_true",
                   help="Run only the SafeCoder paired commit-fix dataset")
    p.add_argument("--promsec", action="store_true",
                   help="Run only PromSec (see load_promsec() for what it can't tell)")
    p.add_argument("--copilot-sample", type=int, default=0,
                   help="Cap N programs per Copilot scenario (default: 0, all of them)")
    p.add_argument("--no-safecoder-fixes", action="store_true",
                   help="For SafeCoder, only count the vulnerable side "
                        "(skip the func_src_after clean samples). Useful "
                        "for recall-only comparison.")
    args = p.parse_args()

    any_filter = (args.securityeval or args.copilot or args.poisonpy
                  or args.safecoder or args.promsec)
    do_se = args.securityeval or not any_filter
    do_co = args.copilot or not any_filter
    do_pp = args.poisonpy or not any_filter
    do_sc = args.safecoder or not any_filter
    do_pm = args.promsec

    print("Loading rules...", flush=True)
    rules, errors = load_rules(verbose=False)
    if errors:
        print(f"  WARNING: {len(errors)} rule load errors (proceeding)")
    print(f"  loaded {len(rules)} rules")

    sections = []
    grand_total = 0
    total_elapsed = 0.0
    t_global = time.perf_counter()

    if do_se:
        entries = load_securityeval()
        if entries:
            section = bench(entries, rules, label="SecurityEval (insecure-code only)")
            sections.append(section)
            grand_total += section["total"]
            total_elapsed += section["elapsed_s"]
        else:
            print("  ! SecurityEval not found at", SECURITYEVAL_JSONL)

    if do_co:
        cap = args.copilot_sample if args.copilot_sample > 0 else None
        entries = load_copilot(sample_per_scenario=cap)
        if entries:
            cap_label = f"sampled ≤{cap}/scenario" if cap else "full dataset, no sampling"
            section = bench(entries, rules, label=f"Copilot CWE Scenarios ({cap_label})")
            sections.append(section)
            grand_total += len(entries)
            total_elapsed += section["elapsed_s"]
        else:
            print("  ! Copilot dataset not found at", COPILOT_DIR)

    if do_pp:
        entries = load_poisonpy()
        if entries:
            section = bench_pairs(entries, rules,
                                  label="PoisonPy (paired clean/poisoned, Cotroneo et al.)")
            sections.append(section)
            grand_total += section["total"]
            total_elapsed += section["elapsed_s"]
        else:
            print("  ! PoisonPy not found at", POISONPY_DIR)

    if do_sc:
        entries = load_safecoder(include_fixes=not args.no_safecoder_fixes)
        if entries:
            mode_label = ("paired vuln+fix, ICML 2024"
                          if not args.no_safecoder_fixes else "vuln-only")
            section = bench_pairs(entries, rules,
                                  label=f"SafeCoder ({mode_label}, He et al.)")
            sections.append(section)
            grand_total += section["total"]
            total_elapsed += section["elapsed_s"]
        else:
            print("  ! SafeCoder not found at", SAFECODER_DIR)

    if do_pm:
        entries = load_promsec()
        if entries:
            section = bench(entries, rules,
                            label="PromSec (Copilot-generated vulnerable Python, Nazzal et al.)")
            sections.append(section)
            grand_total += section["total"]
            total_elapsed += section["elapsed_s"]
        else:
            print("  ! PromSec not found at", PROMSEC_DIR)

    payload = {
        "timestamp": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "rules_loaded": len(rules),
        "rule_load_errors": len(errors),
        "grand_total": grand_total,
        "total_elapsed_s": round(time.perf_counter() - t_global, 2),
        "sections": sections,
    }

    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    json_path, md_path = write_reports(payload, ts)
    print()
    print(f"Wrote {json_path.relative_to(REPO_ROOT)}")
    print(f"Wrote {md_path.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    main()
