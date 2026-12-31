"""
Head-to-head remediation benchmark.

Auto-remediation is what makes Redlyne different from most static
analyzers. The tools we compare:

  - Redlyne — the rules of this repository, with the checks that drop a
    patch when it isn't safe.
  - Semgrep --autofix — the industrial baseline. Limited to rules
    carrying a `fix:` block (historically ~5% of the registry).

Datasets:
  - PoisonPy (Cotroneo et al., ICPC 2024) — 155 paired vuln+clean.
  - SafeCoder (He et al., ICML 2024) — ~526 real commit-based fixes.

Per-patch evaluation (six properties, all checked with Redlyne's own rules):

  1. Applied         — did the tool change the source?
  2. Syntax-safe     — does the patched source still compile? (If the
                       original did: many samples are not valid Python.)
  3. Fixed           — is the finding gone from the lines that the patch
                       changed? Those of rules that ship a remediation.
  4. Targeted-clean  — do ALL the rules with a remediation that fired
                       before the patch stop firing, anywhere in the file?
                       Also those that chose not to rewrite this code.
  5. Regression-free — no NEW rule IDs appear in the patched source.
  6. Cross-clean     — strictest: post-patch source has zero findings
                       overall. Penalizes single-fix tools on multi-vuln
                       samples.

Three reported "fully clean" flavors:

  - fixed_full    = syntax_safe AND regression_free AND fixed
    → "did the patch fix what it changed?"
  - targeted_full = syntax_safe AND regression_free AND targeted_clean
    → the metric of the reports up to v0.1.2.
  - strict_full  = syntax_safe AND regression_free AND cross_clean
    → strict stress test.

Optionally we report ground-truth similarity (normalized Levenshtein)
vs PoisonPy's `code_clean` or SafeCoder's commit `func_src_after`.
Informative, not authoritative — different idiomatic fixes can be
equally correct.

Usage:
    python tests/bench_remediation.py
    python tests/bench_remediation.py --datasets poisonpy  # one dataset only
    python tests/bench_remediation.py --tools redlyne
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime
from difflib import SequenceMatcher
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "launch_tool"))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from redlyne_engine import insert_imports, load_rules, scan, remediate  # noqa: E402
from bench_dataset import load_poisonpy, load_safecoder  # noqa: E402

RESULTS_DIR = REPO_ROOT / "benchmarks" / "remediation_results"


# ---------------------------------------------------------------------------
# Per-tool patch generators. Each returns the patched source string or None
# if the tool did not produce a fix (or failed).
# ---------------------------------------------------------------------------
def patch_redlyne(code: str, rules) -> str | None:
    matches = scan(code, rules)
    if not matches:
        return None
    patched, imports = remediate(code, matches, rules)
    if patched == code:
        return None
    # Add any new imports the same way the extension would
    patched = insert_imports(patched, imports)
    return patched


def patch_semgrep(code: str) -> str | None:
    """Semgrep with --autofix --dryrun. Returns the patched text or None."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py",
                                      delete=False, encoding="utf-8") as tf:
        tf.write(code)
        tmp_path = Path(tf.name)
    try:
        result = subprocess.run(
            ["semgrep", "scan", "--config=auto", "--autofix", "--quiet",
             "--no-git-ignore", str(tmp_path)],
            capture_output=True, text=True, timeout=120,
        )
        # --autofix writes changes back to the file; read it
        patched = tmp_path.read_text(encoding="utf-8")
        return patched if patched != code else None
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return None
    finally:
        try:
            tmp_path.unlink()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Evaluation: given a patched source, score the four properties.
# ---------------------------------------------------------------------------
def _rule_ids(matches) -> set[str]:
    """Extract the rule_id set from a list of engine matches."""
    ids = set()
    for m in matches or []:
        rid = m.get("rule_id") or m.get("id") or m.get("rule")
        if rid:
            ids.add(rid)
    return ids


def _patchable_rule_ids(rules) -> set[str]:
    """
    Return the set of rule IDs that ship at least one remediation directive.
    A rule without remediation is detection-only — when it fires after a
    patch, it's not a remediation failure (the engine never claimed it
    would fix that pattern). Used to define the honest `targeted_clean`
    metric: did the rules we PROMISED to fix actually get fixed?
    """
    out: set[str] = set()
    for r in rules or []:
        rid = getattr(r, "rule_id", None)
        rems = getattr(r, "remediations", None)
        if rid and rems:
            out.add(rid)
    return out


def _is_fixed(original: str, patched: str, before: list[dict], after: list[dict],
              patchable_ids: set[str]) -> bool | None:
    """
    True if there are no more findings, of the rules that rewrite code, on the
    lines that the patch changed or put a check above. None if there were none.
    """
    old, new = original.splitlines(), patched.splitlines()
    touched: set[int] = set()
    for tag, start, end, new_start, new_end in SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        added = [line.strip() for line in new[new_start:new_end]]
        if tag in ("replace", "delete"):
            touched.update(range(start + 1, end + 1))
        elif tag == "insert" and not all(line.startswith(("import ", "from ")) for line in added if line):
            touched.add(start + 1)  # the line below a check
    targets = Counter(m["rule_id"] for m in before if m["line"] in touched and m["rule_id"] in patchable_ids)
    were, are = (Counter(m["rule_id"] for m in matches) for matches in (before, after))
    return all(are[rule] <= were[rule] - n for rule, n in targets.items()) if targets else None


def evaluate_patch(original: str, patched: str | None, redlyne_rules,
                   patchable_ids: set[str] | None = None) -> dict:
    """
    Evaluation of a single patch:

      - applied:         the tool changed the source.
      - compiled_before: the original compiles. If it doesn't, syntax_safe
                         says nothing.
      - syntax_safe:     patched still compiles.
      - fixed:           the finding is gone from the lines that the patch
                         changed (see _is_fixed()).
      - targeted_clean:  no rule with a remediation that fired on the
                         original fires on the patched source, not even
                         on lines that the patch left as they were.
      - regression_free: no NEW rule IDs appear post-patch (the patch
                         didn't introduce a vulnerability of a different
                         class). Existing untargeted ones may remain.
      - cross_clean:     post-patch source has ZERO findings overall.
                         Strictest possible; can be unfair to remediation
                         tools when the source carries multiple unrelated
                         vulnerabilities (e.g. PoisonPy poisoned files).
    """
    out = {
        "applied":          False,
        "compiled_before":  None,
        "syntax_safe":      None,
        "fixed":            None,
        "targeted_clean":   None,
        "regression_free":  None,
        "cross_clean":      None,
    }
    if patched is None or patched == original:
        return out
    out["applied"] = True

    # Syntax safety — relative to the original
    try:
        compile(original, "<orig>", "exec")
        orig_ok = True
    except (SyntaxError, ValueError):
        orig_ok = False
    try:
        compile(patched, "<patched>", "exec")
        patched_ok = True
    except (SyntaxError, ValueError):
        patched_ok = False
    out["compiled_before"] = orig_ok
    if orig_ok:
        out["syntax_safe"] = patched_ok
    else:
        # Original wasn't valid Python anyway → don't punish the patch
        out["syntax_safe"] = True

    matches_before = scan(original, redlyne_rules)
    matches_after  = scan(patched,  redlyne_rules)
    ids_before = _rule_ids(matches_before)
    ids_after  = _rule_ids(matches_after)

    # Targeted: did the specific rule IDs that fired pre-patch — *and
    # carry a remediation block* — all stop firing post-patch?
    # Taint-source / detection-only rules that lack a `remediation`
    # block are excluded: the engine never promised to fix those, so
    # them still firing after the sink was patched is informational,
    # not a remediation failure.
    if patchable_ids is None:
        patchable_ids = _patchable_rule_ids(redlyne_rules)
    targeted_before = ids_before & patchable_ids
    if targeted_before:
        out["targeted_clean"] = not (targeted_before & ids_after)
    else:
        # Nothing remediable to begin with — can't measure targeting.
        out["targeted_clean"] = None

    out["fixed"] = _is_fixed(original, patched, matches_before, matches_after, patchable_ids)

    # Regression: no NEW rule IDs introduced. Untargeted pre-existing
    # findings still in `ids_after` are tolerated here.
    out["regression_free"] = not (ids_after - ids_before)

    # Cross-clean: zero findings overall. Strictest, retained for
    # backward-compatibility with the existing summary.
    out["cross_clean"] = len(matches_after) == 0
    return out


def levenshtein_normalized(a: str, b: str) -> float:
    """Normalized Levenshtein similarity (0..1). Used for ground-truth distance."""
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    n, m = len(a), len(b)
    prev = list(range(m + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i] + [0] * m
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            cur[j] = min(cur[j-1] + 1, prev[j] + 1, prev[j-1] + cost)
        prev = cur
    distance = prev[m]
    return 1 - distance / max(n, m)


# ---------------------------------------------------------------------------
# Main bench loop.
# ---------------------------------------------------------------------------
def bench_one_tool(tool_label: str, patch_fn, vuln_entries, clean_lookup,
                   redlyne_rules) -> dict:
    print(f"\n[{tool_label}] patching {len(vuln_entries)} vulnerable samples...", flush=True)
    t0 = time.perf_counter()
    patchable_ids = _patchable_rule_ids(redlyne_rules)
    rows = []
    counts = {
        "applied":          0,
        "compiled_before":  0,
        "syntax_safe":      0,
        "fixed":            0,  # no more findings on the lines that changed
        "targeted_clean":   0,  # the rule_id(s) that fired pre-patch stopped
        "targeted_measurable": 0,  # samples where Redlyne saw ≥1 pre-patch hit
        "regression_free":  0,
        "cross_clean":      0,
        # Three flavors of "fully clean":
        #   fixed_full:    syntax_safe + regression_free + fixed
        #                  → "the fix worked on its target without breaking anything"
        #   targeted_full: syntax_safe + regression_free + targeted_clean
        #                  → "and nothing else that could be fixed is left"
        #   strict_full:   syntax_safe + regression_free + cross_clean
        #                  → "the whole file is now vuln-free"
        "fixed_full":       0,
        "targeted_full":    0,
        "strict_full":      0,
    }
    pairs = []

    for i, entry in enumerate(vuln_entries):
        code = entry["code"]
        try:
            patched = patch_fn(code)
        except Exception:
            patched = None
        ev = evaluate_patch(code, patched, redlyne_rules, patchable_ids)
        rows.append({"source": entry["source"], "evaluation": ev})

        if ev["applied"]:
            counts["applied"] += 1
            counts["compiled_before"] += ev["compiled_before"]
            if ev["syntax_safe"]:
                counts["syntax_safe"] += 1
            if ev["regression_free"]:
                counts["regression_free"] += 1
            if ev["cross_clean"]:
                counts["cross_clean"] += 1
            if ev["targeted_clean"] is not None:
                counts["targeted_measurable"] += 1
                if ev["targeted_clean"]:
                    counts["targeted_clean"] += 1
            # Three fully-clean flavors
            counts["fixed"] += bool(ev["fixed"])
            if ev["syntax_safe"] and ev["regression_free"] and ev["fixed"]:
                counts["fixed_full"] += 1
            if (ev["syntax_safe"] and ev["regression_free"]
                    and ev["targeted_clean"]):
                counts["targeted_full"] += 1
            if (ev["syntax_safe"] and ev["regression_free"]
                    and ev["cross_clean"]):
                counts["strict_full"] += 1
            # Ground truth similarity (if available)
            ground = clean_lookup.get(entry["source"])
            if ground and patched:
                pairs.append((patched, ground))

        if (i + 1) % 25 == 0:
            elapsed = time.perf_counter() - t0
            print(f"  ...{i+1}/{len(vuln_entries)} "
                  f"(applied={counts['applied']}, "
                  f"fixed_full={counts['fixed_full']}, "
                  f"targeted_full={counts['targeted_full']}, "
                  f"strict_full={counts['strict_full']}, "
                  f"{elapsed:.1f}s)", flush=True)

    elapsed = time.perf_counter() - t0
    similarities = [levenshtein_normalized(*pair) for pair in pairs]  # slow, so not in the time
    n = len(vuln_entries)
    tm = counts["targeted_measurable"]
    appl = counts["applied"]
    return {
        "tool":     tool_label,
        "total":    n,
        "applied":  appl,
        "compiled_before":      counts["compiled_before"],
        "syntax_safe":          counts["syntax_safe"],
        "fixed":                counts["fixed"],
        "targeted_clean":       counts["targeted_clean"],
        "targeted_measurable":  tm,
        "regression_free":      counts["regression_free"],
        "cross_clean":          counts["cross_clean"],
        # The patch fixed its target, didn't break syntax, didn't introduce
        # new rule IDs. Reported as the primary metric.
        "fixed_full":           counts["fixed_full"],
        # And no other rule with a remediation still fires in the file.
        "targeted_full":        counts["targeted_full"],
        # Strict — whole file vuln-free post-patch. Reported for parity
        # with the legacy "cross_clean" headline. Penalizes single-fix
        # tools on multi-vuln samples.
        "strict_full":          counts["strict_full"],
        # Backward-compat alias kept for any consumer that still reads
        # `fully_clean_patch` (defaults to the *strict* notion).
        "fully_clean_patch":    counts["strict_full"],
        # Rates
        "applied_rate":              round(appl / n, 3) if n else 0,
        "rate_safe_of_applied":      round(counts["syntax_safe"] / appl, 3) if appl else 0,
        "rate_fixed_of_applied":     round(counts["fixed_full"] / appl, 3) if appl else 0,
        "rate_fixed_of_total":       round(counts["fixed_full"] / n, 3) if n else 0,
        "rate_targeted_of_applied":  round(counts["targeted_full"] / appl, 3) if appl else 0,
        "rate_targeted_of_total":    round(counts["targeted_full"] / n, 3) if n else 0,
        # Strict (kept for backward compat & for the bottom of the table)
        "rate_clean_of_applied":     round(counts["strict_full"] / appl, 3) if appl else 0,
        "rate_clean_of_total":       round(counts["strict_full"] / n, 3) if n else 0,
        "mean_similarity_to_truth":  round(sum(similarities) / len(similarities), 3) if similarities else None,
        "elapsed_s":                 round(elapsed, 2),
        "ms_per_sample":             round(elapsed / n * 1000, 1) if n else 0,
    }


def write_reports(payload: dict, ts: str) -> tuple[Path, Path]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RESULTS_DIR / f"run_{ts}.json"
    md_path = RESULTS_DIR / f"run_{ts}.md"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    out = []
    out.append(f"# Redlyne remediation head-to-head — {ts}")
    out.append("")
    out.append("Six properties measured per patch, with Redlyne's own rules:")
    out.append("")
    out.append("- **Applied** — the tool emitted a code change (vs declining / silent).")
    out.append("- **Syntax-safe** — the patched source still compiles (if the original did).")
    out.append("- **Fixed** — there is no more finding on the lines that the patch changed.")
    out.append("- **Targeted-clean** — none of the rules with a remediation that fired pre-patch fires post-patch, not even on lines that the patch left as they were.")
    out.append("- **Regression-free** — no new rule IDs appear in the patched source. The patch didn't introduce a different vulnerability class.")
    out.append("- **Cross-validated clean** — strictest: the patched source has *zero* findings overall. Penalizes single-fix tools when the original file carries multiple unrelated vulnerabilities (common in PoisonPy).")
    out.append("")
    out.append("Three \"fully clean\" definitions:")
    out.append("")
    out.append("- **Fixed-full** = syntax-safe AND regression-free AND fixed. *Headline metric.*")
    out.append("- **Targeted-full** = syntax-safe AND regression-free AND targeted-clean. The metric of the reports up to v0.1.2.")
    out.append("- **Strict-full** = syntax-safe AND regression-free AND cross-validated clean. Strictest, reported for parity with prior runs.")
    out.append("")

    # Per-dataset breakdown (new layout). Falls back to the legacy flat
    # `results` for old consumers if `datasets` is not present.
    sections = payload.get("datasets")
    if not sections:
        sections = [{
            "label": "PoisonPy (Cotroneo et al., ICPC 2024)",
            "vulnerable_total": payload.get("vulnerable_total", 0),
            "ground_truths": payload.get("vulnerable_total", 0),
            "results": payload.get("results", []),
        }]

    for section in sections:
        out.append(f"## {section['label']}")
        out.append("")
        out.append(f"Vulnerable samples: **{section['vulnerable_total']}** — "
                   f"ground-truth fixes available: **{section.get('ground_truths', 0)}**.")
        out.append("")
        out.append("### Fixed-full and targeted-full")
        out.append("")
        out.append("| Tool | Applied | Fixed-full | Applied → Fixed-full | Targeted-full | Applied → Targeted-full | Total → Targeted-full | Sim. to ground truth | Latency |")
        out.append("|---|---|---|---|---|---|---|---|---|")
        for r in section["results"]:
            sim = f"{r['mean_similarity_to_truth']:.2f}" if r["mean_similarity_to_truth"] is not None else "—"
            tf = r.get("targeted_full", r.get("fully_clean_patch", 0))
            rate_app = r.get("rate_targeted_of_applied", r.get("rate_clean_of_applied", 0))
            rate_tot = r.get("rate_targeted_of_total",   r.get("rate_clean_of_total", 0))
            out.append(
                f"| **{r['tool']}** | {r['applied']}/{r['total']} ({r['applied_rate']:.0%}) | "
                f"{r['fixed_full']}/{r['total']} | {r['rate_fixed_of_applied']:.1%} | "
                f"{tf}/{r['total']} | "
                f"{rate_app:.1%} | {rate_tot:.1%} | "
                f"{sim} | {r['ms_per_sample']:.1f} ms |"
            )
        out.append("")
        whole = ", ".join(f"{r['compiled_before']} of the {r['applied']} of {r['tool']}"
                          for r in section["results"] if "compiled_before" in r)
        if whole:
            out.append(f"Patched samples that compile before the patch: {whole}. For the others syntax-safe says nothing.")
            out.append("")
        out.append("### Strict — whole-file vuln-free post-patch")
        out.append("")
        out.append("| Tool | Strict-full | Applied → Strict-full | Total → Strict-full |")
        out.append("|---|---|---|---|")
        for r in section["results"]:
            sf = r.get("strict_full", r.get("fully_clean_patch", 0))
            out.append(
                f"| **{r['tool']}** | {sf}/{r['total']} | "
                f"{r['rate_clean_of_applied']:.1%} | {r['rate_clean_of_total']:.1%} |"
            )
        out.append("")

    out.append("## Reading the tables")
    out.append("")
    out.append("- **Applied → Fixed-full** is the rate of fixes that do their job among the ones actually generated: a patch that breaks the syntax, introduces a finding of another rule or leaves the finding there counts against it. The check is made with the same rules that found the problem, so it says that the pattern is gone, not that a person has reviewed the result.")
    out.append("- **Applied → Targeted-full** also counts against a patch the findings of other rules with a remediation in the same file.")
    out.append("- **Total → Targeted-full** is the absolute coverage: of every vulnerable sample, how many ended with everything that could be fixed actually fixed and nothing broken.")
    out.append("- The **strict** table answers the harder question: is the *whole file* vuln-free post-patch? On datasets like PoisonPy, where a single sample can carry SQL injection + weak crypto + path traversal simultaneously, a tool that fixes one of three will pass *fixed-full* but fail *strict-full* — the latter is then a stress test, not a correctness metric.")
    out.append("- **Similarity to ground truth** is 1 minus the normalized Levenshtein distance to the dataset's hand-written `code_clean` (PoisonPy) or commit `func_src_after` (SafeCoder). Informative, not authoritative — different idiomatic fixes can both be correct.")

    md_path.write_text("\n".join(out), encoding="utf-8")
    return json_path, md_path


def _build_poisonpy() -> tuple[list[dict], dict[str, str]]:
    """Return (vulnerable entries, source→clean-code ground-truth lookup)."""
    all_entries = load_poisonpy()
    vuln = [e for e in all_entries if e.get("vulnerable")]
    clean_lookup: dict[str, str] = {}
    for e in all_entries:
        if not e.get("vulnerable"):
            key = (e["source"]
                   .replace("120_clean", "120_poisoned")
                   .replace("/clean_", "/unsafe_")
                   .replace("/safe_", "/unsafe_"))
            clean_lookup[key] = e["code"]
    return vuln, clean_lookup


def _build_safecoder() -> tuple[list[dict], dict[str, str]]:
    """
    Same shape as _build_poisonpy() but on SafeCoder's commit-based pairs.
    SafeCoder sources end with '#vuln' or '#fixed'; we map each vuln to
    its #fixed counterpart for the ground-truth similarity.
    """
    all_entries = load_safecoder(include_fixes=True)
    vuln = [e for e in all_entries if e.get("vulnerable")]
    clean_lookup: dict[str, str] = {}
    for e in all_entries:
        if not e.get("vulnerable"):
            # SafeCoder/...row{i}#fixed → SafeCoder/...row{i}#vuln
            key = e["source"].replace("#fixed", "#vuln")
            clean_lookup[key] = e["code"]
    return vuln, clean_lookup


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--tools", default="semgrep,redlyne",
                   help="Comma-separated subset (default: both)")
    p.add_argument("--datasets", default="poisonpy,safecoder",
                   help="Comma-separated remediation datasets with ground-truth fixes "
                        "(default: poisonpy,safecoder).")
    args = p.parse_args()

    active = [t.strip() for t in args.tools.split(",") if t.strip()]
    active_datasets = [d.strip() for d in args.datasets.split(",") if d.strip()]

    print("Loading rule sets...", flush=True)
    redlyne_rules, _ = load_rules(verbose=False)
    print(f"  Redlyne: {len(redlyne_rules)} rules")

    dataset_builders = {
        "poisonpy":  ("PoisonPy (Cotroneo et al., ICPC 2024) — 155 paired synthetic samples",
                      _build_poisonpy),
        "safecoder": ("SafeCoder (He et al., ICML 2024) — ~526 real commit-based Python fixes",
                      _build_safecoder),
    }

    runners = {
        "redlyne":   ("Redlyne", lambda c: patch_redlyne(c, redlyne_rules)),
        "semgrep":   ("Semgrep --autofix", patch_semgrep),
    }

    dataset_sections = []
    for ds_id in active_datasets:
        if ds_id not in dataset_builders:
            print(f"  ! unknown dataset: {ds_id}, skipping")
            continue
        ds_label, builder = dataset_builders[ds_id]
        print(f"\nLoading {ds_label}...", flush=True)
        try:
            vuln, clean_lookup = builder()
        except Exception as exc:
            print(f"  ! failed to load {ds_id}: {exc}")
            continue
        if not vuln:
            print(f"  ! dataset {ds_id} produced 0 vulnerable samples, skipping")
            continue
        print(f"  {len(vuln)} vulnerable samples, {len(clean_lookup)} clean ground truths available")

        results = []
        for tool_id in active:
            if tool_id not in runners:
                print(f"  ! unknown tool: {tool_id}, skipping")
                continue
            label, fn = runners[tool_id]
            results.append(bench_one_tool(label, fn, vuln, clean_lookup, redlyne_rules))

        dataset_sections.append({
            "dataset": ds_id,
            "label":   ds_label,
            "vulnerable_total": len(vuln),
            "ground_truths":    len(clean_lookup),
            "results": results,
        })

    # Backward-compat: keep the top-level fields the website/README scripts
    # already consume (results, vulnerable_total) populated from the FIRST
    # dataset (typically PoisonPy). New `datasets` field holds the full
    # per-dataset breakdown.
    primary = dataset_sections[0] if dataset_sections else {
        "results": [], "vulnerable_total": 0
    }
    payload = {
        "timestamp": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "dataset": primary.get("dataset", "?"),
        "vulnerable_total": primary["vulnerable_total"],
        "results": primary["results"],
        "datasets": dataset_sections,
    }
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    json_path, md_path = write_reports(payload, ts)
    print()
    print(f"Wrote {json_path.relative_to(REPO_ROOT)}")
    print(f"Wrote {md_path.relative_to(REPO_ROOT)}")
    print()
    print("=== Summary ===")
    for section in dataset_sections:
        print(f"\n--- {section['label']} ---")
        for r in section["results"]:
            sim = f"{r['mean_similarity_to_truth']:.2f}" if r['mean_similarity_to_truth'] is not None else "n/a"
            tf_total = r.get("rate_targeted_of_total", 0)
            tf_app   = r.get("rate_targeted_of_applied", 0)
            fixed    = r["rate_fixed_of_applied"]
            sf_total = r.get("rate_clean_of_total", 0)
            sf_app   = r.get("rate_clean_of_applied", 0)
            print(f"  {r['tool']:<25} applied={r['applied_rate']:.0%}  "
                  f"fixed_full={fixed:.1%} of applied  "
                  f"targeted_full={tf_total:.0%} ({tf_app:.0%} of applied)  "
                  f"strict_full={sf_total:.0%} ({sf_app:.0%} of applied)  "
                  f"sim={sim}  ({r['ms_per_sample']:.1f} ms/file)")


if __name__ == "__main__":
    main()
