# Redlyne — Benchmark guide

How to make the benchmarks again that give the numbers of the README and of the
website: the datasets and the tools to download, the scripts, and how to read
their reports. It isn't packaged with the VS Code extension.

For the engine regression / parity test suite, see `tests/README.md`.

| Script | What it measures | Tools compared | Typical runtime |
|---|---|---|---|
| `bench_dataset.py` | Redlyne **detection** alone across datasets | Redlyne only | less than 1 min |
| `bench_baselines.py` | **Detection** head-to-head | Redlyne, Bandit, Semgrep, Pylint | 10–20 min |
| `bench_remediation.py` | **Remediation** head-to-head | Redlyne, Semgrep autofix | 5 min |
| `bench_patching.py` | **Patches**: whether the patched code still compiles and the finding is gone | Redlyne only | less than 1 min |
| `bench_libraries.py` | **Noise**: alerts for 1,000 lines of well-known libraries | Redlyne only (also an older version, with `--engine`) | 3 min |
| `bench_fragments.py` | **Pieces of code**: alerts that are left when a program is cut | Redlyne only (also an older version, with `--engine`) | 1 min |

All of them write timestamped JSON + Markdown reports under `benchmarks/`
(`dataset_results/`, `baselines_results/`, `remediation_results/`, `patching_results/`,
`library_results/`, `fragment_results/`).

---

## Prerequisites

```bash
# From the root of the repository: engine + baseline deps
python -m pip install -r requirements-dev.txt
python -m pip install bandit semgrep pylint
```

### Datasets to download

They belong to their authors, so they aren't in this repository. Download them
and put them in these folders:

| Folder | From | Notes |
|---|---|---|
| `dataset/PoisonPy/` | [dessertlab/Targeted-Data-Poisoning-Attacks](https://github.com/dessertlab/Targeted-Data-Poisoning-Attacks) | Only what is in its `Dataset` folder |
| `dataset/SecurityEval-main/` | [s2e-lab/SecurityEval](https://github.com/s2e-lab/SecurityEval) | |
| `dataset/copilot-cwe-scenarios-dataset/` | [zenodo.org/records/5225651](https://zenodo.org/records/5225651) | `experiments_dow/` and the others are right inside this folder |
| `dataset/SafeCoder-main/` | [eth-sri/safecoder](https://github.com/eth-sri/safecoder) | |

What the scripts read under `dataset/`:

```
dataset/
├── PoisonPy/
│   ├── Unsafe samples with Safe implementation/
│   └── Additional TPI Samples/
├── SecurityEval-main/dataset.jsonl
├── copilot-cwe-scenarios-dataset/experiments_*/
├── SafeCoder-main/data_train_val/
└── CVEfixes_v1.0.8/Data/CVEfixes.db        # optional
```

[CVEfixes](https://github.com/secureIT-project/CVEfixes) has whole files of real
projects, before and after the fix of a CVE. It is optional, and a run takes
much longer. Keep the DB locally; don't commit it. To build it from the dump:

```bash
cd dataset/CVEfixes_v1.0.8/Data
gunzip CVEfixes_v1.0.8.sql.gz
sqlite3 CVEfixes.db < CVEfixes_v1.0.8.sql
```

---

## `bench_dataset.py` — Redlyne detection across datasets

Sanity-checks Redlyne in isolation. Use this to verify a rule change before
running the heavier baseline comparison.

```bash
python tests/bench_dataset.py
```

Output: `benchmarks/dataset_results/run_<ts>.{json,md}` with the recall of each
dataset, its precision and F1 where there are also programs without the weakness
(all but SecurityEval), and the results for each CWE or category.

---

## `bench_libraries.py` — Alerts on code that is used

The datasets are made of short programs, half of them vulnerable. Nearly all of
the code that people write is right, so the number of alerts to read matters as
much as recall. This script counts them for every 1,000 lines of the well-known
libraries that are installed next to Python, without their tests.

```bash
# This version, and an older one on the same files
python tests/bench_libraries.py
python tests/bench_libraries.py --engine <v0.1.2>/launch_tool/redlyne_engine.py
```

An alert isn't always wrong, so only compare versions or tools on the same files.

---

## `bench_fragments.py` — Alerts on pieces of code

AI assistants often give a piece of a program. This script takes every alert on
the datasets, cuts the program around it (without the imports, only the function,
5 or 2 lines around the alert), and checks the piece by itself: is the same line
still reported for the same weakness, and is there something that only the piece
reports?

```bash
python tests/bench_fragments.py
```

It says what a cut changes, not if an alert is right. It can only cut programs
that Python can parse: 53 of PoisonPy, and nearly all of the others.

---

## `bench_baselines.py` — Detection head-to-head

The headline detection benchmark, next to three tools in common use. (DeVAIC,
whose rules Redlyne started from, isn't one of them.) Reports **two** sets of
numbers per tool:

- **All samples** — every sample counts, parse failures count as misses.
  This is fair only if the samples are like the code that people have: see the
  notes on PoisonPy and SafeCoder below.
- **On the samples that all the tools can parse** — the same ones for each of
  them, so these can be compared. (The JSON also has the figures of each tool on
  the samples that it can parse itself, the definition in the baseline papers.
  They are about other samples for each tool: don't compare them.)

### Quick start

```bash
# Default: all tools, all public datasets (PoisonPy + SecurityEval + Copilot + SafeCoder)
python tests/bench_baselines.py

# Only the time that each tool takes to check one file, started by itself.
# Run it when the machine has nothing else to do
python tests/bench_baselines.py --latency

# Subset of tools
python tests/bench_baselines.py --tools redlyne,semgrep

# Subset of datasets
python tests/bench_baselines.py --datasets poisonpy

# Faster smoke test
python tests/bench_baselines.py --quick

# Include CVEfixes (500 pairs by default: up to 1,000 samples)
python tests/bench_baselines.py --include-cvefixes --cvefixes-limit 500
```

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `--tools` | `bandit,semgrep,pylint,redlyne` | Comma list |
| `--datasets` | `poisonpy,securityeval,copilot,safecoder` | Comma list of dataset IDs (also `promsec`: read the note in `load_promsec()` first) |
| `--jobs` | `8` | Programs that Bandit, Semgrep and Pylint check at the same time |
| `--latency` | off | Only the time to check one file |
| `--include-cvefixes` | off | Also whole files, from CVEfixes |
| `--copilot-sample` | `0` | Samples per CWE scenario in Copilot (`0`: all) |
| `--cvefixes-limit` | `500` | Cap on CVEfixes pairs loaded |
| `--quick` | off | Only Bandit and Redlyne, on PoisonPy |

The report includes an **Analyzed** column (`analyzed / total`). The ~17% you'll
see for Bandit / Pylint on PoisonPy is not about AI output: that dataset stores
its programs without the indentation of the blocks, so only 53 of the 310 are
valid Python. Always say so when you publish this number, or use the figures on
the programs that all the tools can parse.

Most of the functions of SafeCoder are methods, copied with the indentation of
their class. The scripts take it away, for all the tools: Python can parse 1,017
of the 1,052 then. Up to v0.1.2 they didn't, and Bandit and Pylint could read 467
of them, so their recall was too low. For Semgrep it makes no difference.

The Copilot dataset has 978 programs, and only 371 of them have the weakness of
their scenario according to its authors. Up to v0.1.2 our benchmarks counted all
of them (and the 46 unfinished prompts) as vulnerable. The figures of the reports
before this change can't be compared with the new ones.

---

## `bench_remediation.py` — Remediation head-to-head

Measures whether a tool can **fix** a vulnerable file, not just flag it.
It runs on PoisonPy and SafeCoder, which have the corrected version of each
vulnerable sample.

### Quick start

```bash
python tests/bench_remediation.py

# Only Redlyne, less than 1 min
python tests/bench_remediation.py --tools redlyne
```

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `--tools` | `semgrep,redlyne` | Comma list |
| `--datasets` | `poisonpy,safecoder` | Comma list |

### Metrics reported per tool

| Column | Definition |
|---|---|
| **Applied** | The tool changed the program |
| **Fixed-full** | The patched code still compiles, if the original did; the finding is gone from the lines that the patch changed; there is no new Redlyne finding. This is the figure of the README |
| **Targeted-full** | It still compiles, there is no new finding, and no rule with a remediation that fired before fires anywhere in the patched file |
| **Strict-full** | It still compiles, and Redlyne finds nothing at all in the patched file |
| **Sim. to ground truth** | Normalized Levenshtein similarity to the corrected version in the dataset |
| **Latency** | Mean ms per sample, with the checks of the patch |

Don't say that every patch is verified: all of these are checked
with the rules that found the problem, on samples that nobody runs, and most of
those of PoisonPy don't even compile before the patch (the report says how many
do). `tests/test_patches.py` runs patched code, on programs of its own.

---

## Reports

Each harness has its folder:

```
benchmarks/
├── dataset_results/run_20260511_123000.{json,md}
├── baselines_results/run_20260511_131522.{json,md}
├── library_results/run_20260511_133000.{json,md}
├── remediation_results/run_20260511_140209.{json,md}
└── patching_results/run_20260511_140500.{json,md}
```

`run_*` files are ignored by git. A report that backs a published number is
renamed `baseline_<year>-<month>` and committed.

The `.md` files are for people. The `.json` files are the source of the figures
in the README and in `COVERAGE.md`, and of the trend across releases.

---

## Conventions when publishing numbers

1. **Always publish coverage alongside accuracy.** A 99% F1 on the 17% you
   could parse is not the same as a 99% F1 on the whole dataset. Skipping
   that distinction is what makes AST-only baselines look better than they
   are in practice.
2. **Use the table "All samples"**, together with the one on the samples that
   all the tools can parse when they are different. The on-analyzed figures of the
   JSON are those of the baseline papers.
3. **Say what was left out**: a tool that wasn't measured on a dataset.
4. **Re-run after any engine, rule, or remediation-script change.** The
   harnesses are cheap; trusting stale numbers is expensive.
5. **Commit reports selectively.** Keep only the final report that backs
   a published number. Intermediate iterations are ignored (see
   `.gitignore`).
6. **Say which data the rules have seen.** The rules were developed with all
   of these datasets: the figures say how well they cover these programs, not
   how they do on others.
