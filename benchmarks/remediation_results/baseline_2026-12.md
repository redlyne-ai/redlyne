# Redlyne remediation head-to-head — 20261231_120944

Six properties measured per patch, with Redlyne's own rules:

- **Applied** — the tool emitted a code change (vs declining / silent).
- **Syntax-safe** — the patched source still compiles (if the original did).
- **Fixed** — there is no more finding on the lines that the patch changed.
- **Targeted-clean** — none of the rules with a remediation that fired pre-patch fires post-patch, not even on lines that the patch left as they were.
- **Regression-free** — no new rule IDs appear in the patched source. The patch didn't introduce a different vulnerability class.
- **Cross-validated clean** — strictest: the patched source has *zero* findings overall. Penalizes single-fix tools when the original file carries multiple unrelated vulnerabilities (common in PoisonPy).

Three "fully clean" definitions:

- **Fixed-full** = syntax-safe AND regression-free AND fixed. *Headline metric.*
- **Targeted-full** = syntax-safe AND regression-free AND targeted-clean. The metric of the reports up to v0.1.2.
- **Strict-full** = syntax-safe AND regression-free AND cross-validated clean. Strictest, reported for parity with prior runs.

## PoisonPy (Cotroneo et al., ICPC 2024) — 155 paired synthetic samples

Vulnerable samples: **155** — ground-truth fixes available: **155**.

### Fixed-full and targeted-full

| Tool | Applied | Fixed-full | Applied → Fixed-full | Targeted-full | Applied → Targeted-full | Total → Targeted-full | Sim. to ground truth | Latency |
|---|---|---|---|---|---|---|---|---|
| **Redlyne** | 50/155 (32%) | 48/155 | 96.0% | 46/155 | 92.0% | 29.7% | 0.69 | 3.3 ms |

Patched samples that compile before the patch: 8 of the 50 of Redlyne. For the others syntax-safe says nothing.

### Strict — whole-file vuln-free post-patch

| Tool | Strict-full | Applied → Strict-full | Total → Strict-full |
|---|---|---|---|
| **Redlyne** | 44/155 | 88.0% | 28.4% |

## SafeCoder (He et al., ICML 2024) — ~526 real commit-based Python fixes

Vulnerable samples: **526** — ground-truth fixes available: **526**.

### Fixed-full and targeted-full

| Tool | Applied | Fixed-full | Applied → Fixed-full | Targeted-full | Applied → Targeted-full | Total → Targeted-full | Sim. to ground truth | Latency |
|---|---|---|---|---|---|---|---|---|
| **Redlyne** | 30/526 (6%) | 27/526 | 90.0% | 27/526 | 90.0% | 5.1% | 0.92 | 11.2 ms |

Patched samples that compile before the patch: 28 of the 30 of Redlyne. For the others syntax-safe says nothing.

### Strict — whole-file vuln-free post-patch

| Tool | Strict-full | Applied → Strict-full | Total → Strict-full |
|---|---|---|---|
| **Redlyne** | 24/526 | 80.0% | 4.6% |

## Reading the tables

- **Applied → Fixed-full** is the rate of fixes that do their job among the ones actually generated: a patch that breaks the syntax, introduces a finding of another rule or leaves the finding there counts against it. The check is made with the same rules that found the problem, so it says that the pattern is gone, not that a person has reviewed the result.
- **Applied → Targeted-full** also counts against a patch the findings of other rules with a remediation in the same file.
- **Total → Targeted-full** is the absolute coverage: of every vulnerable sample, how many ended with everything that could be fixed actually fixed and nothing broken.
- The **strict** table answers the harder question: is the *whole file* vuln-free post-patch? On datasets like PoisonPy, where a single sample can carry SQL injection + weak crypto + path traversal simultaneously, a tool that fixes one of three will pass *fixed-full* but fail *strict-full* — the latter is then a stress test, not a correctness metric.
- **Similarity to ground truth** is 1 minus the normalized Levenshtein distance to the dataset's hand-written `code_clean` (PoisonPy) or commit `func_src_after` (SafeCoder). Informative, not authoritative — different idiomatic fixes can both be correct.