"""
Write the figures of the benchmarks in an Excel workbook.

Usage:
    pip install openpyxl
    python tests/build_benchmark_xlsx.py

It reads the last reports, benchmarks/baselines_results/baseline_<year>-<month>.json
and the one with the same name in remediation_results/, so after a new measurement
there is nothing to copy by hand. Semgrep isn't in them: its figures, of May 2026,
are below. The workbook is benchmarks/excel_archive/benchmark.xlsx, that git ignores,
with three sheets:

  1. Detection   each tool on each dataset
  2. Patches     what Redlyne and Semgrep --autofix rewrite, and how it ends
  3. Notes       what the columns mean, and what the figures don't say
"""
import json
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCHMARKS = REPO_ROOT / "benchmarks"
OUT = BENCHMARKS / "excel_archive" / "benchmark.xlsx"

# Semgrep with its `auto` rules of May 2026: (dataset, precision, recall, F1)
SEMGREP_DETECTION = {
    "poisonpy": (0.696, 0.206, 0.318),
    "securityeval": (None, 0.347, None),
    "safecoder": (0.851, 0.369, 0.515),
}
# Semgrep --autofix, May 2026: (programs, patched, of these not broken).
# How many of its patches solve the problem was judged with the rules that Redlyne
# had then, so it isn't here.
SEMGREP_PATCHES = {"poisonpy": (155, 7, 7), "safecoder": (526, 15, 15)}

BODY = Font(name="Arial", size=11)
BOLD = Font(name="Arial", size=11, bold=True)
HEAD = Font(name="Arial", size=11, bold=True, color="FFFFFF")
TITLE = Font(name="Arial", size=14, bold=True)
FILL_HEAD = PatternFill("solid", start_color="0F3D5C")
FILL_REDLYNE = PatternFill("solid", start_color="E6F4FF")
THIN = Side(border_style="thin", color="C0C0C0")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)


def last_report(folder: str) -> dict:
    reports = sorted((BENCHMARKS / folder).glob("baseline_2*.json"))
    if not reports:
        raise SystemExit(f"No baseline_<year>-<month>.json in benchmarks/{folder}/")
    return json.loads(reports[-1].read_text(encoding="utf-8"))


def write_table(ws, title: str, columns: list[tuple[str, str | None]], rows: list[list]) -> None:
    """`columns` are the names with the number format of each."""
    ws["A1"] = title
    ws["A1"].font = TITLE
    ws.row_dimensions[1].height = 22
    for c, (name, _) in enumerate(columns, start=1):
        cell = ws.cell(row=3, column=c, value=name)
        cell.font, cell.fill, cell.border = HEAD, FILL_HEAD, BORDER
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        ws.column_dimensions[get_column_letter(c)].width = 30 if c <= 2 else 16
    ws.row_dimensions[3].height = 34
    for r, row in enumerate(rows, start=4):
        for c, value in enumerate(row, start=1):
            cell = ws.cell(row=r, column=c, value=value)
            cell.font, cell.border = BOLD if c == 1 else BODY, BORDER
            cell.alignment = Alignment(horizontal="left" if c <= 2 else "center", vertical="center")
            if columns[c - 1][1]:
                cell.number_format = columns[c - 1][1]
            if str(row[1]).startswith("Redlyne"):
                cell.fill = FILL_REDLYNE
    ws.auto_filter.ref = f"A3:{get_column_letter(len(columns))}{3 + len(rows)}"
    ws.freeze_panes = "C4"


def detection_rows(report: dict) -> list[list]:
    rows = []
    for section in report["sections"]:
        paired = section["mode"] != "vuln_only"
        name = section["label"].split(" (")[0]
        for r in section["results"]:
            samples = r["TP"] + r["FN"] + r["FP"] + r["TN"]
            common = r["on_common"]
            some = common["samples"] < samples
            rows.append([
                name, r["label"], samples, r["analyzed"],
                r["precision"] if paired else None, r["recall"], r["f1"] if paired else None,
                common["samples"] if some else None,
                common["precision"] if some and paired else None,
                common["recall"] if some else None,
                common["f1"] if some and paired else None,
            ])
        if section["dataset"] in SEMGREP_DETECTION:
            precision, recall, f1 = SEMGREP_DETECTION[section["dataset"]]
            rows.append([name, "Semgrep (May 2026)", samples, None, precision, recall, f1, None, None, None, None])
    return rows


def patch_rows(report: dict) -> list[list]:
    rows = []
    for section in report["datasets"]:
        name = section["label"].split(" (")[0]
        for r in section["results"]:
            rows.append([
                name, r["tool"], r["total"], r["applied"], r["applied"] / r["total"], r["syntax_safe"],
                r["fixed_full"], r["fixed_full"] / r["applied"] if r["applied"] else None,
                r["targeted_full"], r["strict_full"], r["mean_similarity_to_truth"],
            ])
        if section["dataset"] in SEMGREP_PATCHES:
            total, applied, safe = SEMGREP_PATCHES[section["dataset"]]
            rows.append([name, "Semgrep --autofix (May 2026)", total, applied, applied / total, safe] + [None] * 5)
    return rows


NOTES = [
    ("Datasets", None),
    ("PoisonPy", "155 vulnerable programs and their corrected versions. They have lost the indentation of their blocks: "
                 "Python can parse only 53 of the 310."),
    ("SecurityEval", "121 vulnerable programs, none that is correct: only the recall can be measured."),
    ("Copilot", "978 programs completed by GitHub Copilot in 46 scenarios, each about one weakness. For the authors of the "
                "dataset 371 of them have it. Only a finding of the OWASP category of that weakness counts."),
    ("SafeCoder", "526 functions of real projects, before and after their security fix."),
    ("Detection", None),
    ("All programs", "What a tool can't parse counts as not reported: it is what a user sees."),
    ("In common", "The same figures on the programs only that all these tools can parse (Semgrep aside). Empty when they can "
                  "parse them all."),
    ("Pylint", "Only its errors. It looks for bugs, not for vulnerabilities: most of what it finds here are undefined names "
               "and missing packages."),
    ("Semgrep", "Its `auto` rules change over time. On the Copilot programs it wasn't measured with these labels."),
    ("Patches", None),
    ("Not broken", "It counts as broken if it was valid Python and no longer is. Of the 50 programs of PoisonPy that Redlyne "
                   "patches only 8 were."),
    ("Solved", "It isn't broken, what was found on the lines that the patch changed is gone, and no rule fires that didn't "
               "before."),
    ("Solved, whole file", "Also, none of the rules that have a patch fires in the file any more."),
    ("Nothing left", "Also, nothing at all is found in the file any more."),
    ("Similarity", "To the correction in the dataset, from 0 to 1. Two different patches can both be right."),
    ("What they don't say", None),
    ("New code", "The rules of Redlyne were developed with all four datasets: on other code expect less."),
    ("Judge", "Whether a patch solves the problem is judged with the rules that found it: the pattern is gone, but nobody has "
              "reviewed the result."),
]


def write_notes(ws) -> None:
    ws["A1"] = "Notes"
    ws["A1"].font = TITLE
    for r, (name, text) in enumerate(NOTES, start=3):
        cell = ws.cell(row=r, column=1, value=name)
        cell.font = BOLD
        cell.alignment = Alignment(vertical="top")
        if text is None:
            cell.font, cell.fill = HEAD, FILL_HEAD
            ws.cell(row=r, column=2).fill = FILL_HEAD
            continue
        cell = ws.cell(row=r, column=2, value=text)
        cell.font = BODY
        cell.alignment = Alignment(wrap_text=True, vertical="top")
    ws.column_dimensions["A"].width = 24
    ws.column_dimensions["B"].width = 110


def main() -> None:
    whole, percent, decimal = "0", "0.0%", "0.000"
    wb = Workbook()
    write_table(wb.active, "Detection", [
        ("Dataset", None), ("Tool", None), ("Programs", whole), ("Parsed", whole),
        ("Precision", percent), ("Recall", percent), ("F1", decimal),
        ("Programs in common", whole), ("Precision, in common", percent), ("Recall, in common", percent),
        ("F1, in common", decimal),
    ], detection_rows(last_report("baselines_results")))
    wb.active.title = "Detection"
    write_table(wb.create_sheet("Patches"), "Patches", [
        ("Dataset", None), ("Tool", None), ("Vulnerable programs", whole), ("Patched", whole),
        ("Patched, of all", percent), ("Not broken", whole), ("Solved", whole),
        ("Solved, of the patched", percent), ("Solved, whole file", whole), ("Nothing left", whole),
        ("Similarity", "0.00"),
    ], patch_rows(last_report("remediation_results")))
    write_notes(wb.create_sheet("Notes"))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    wb.save(OUT)
    print(f"Wrote {OUT.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    main()
