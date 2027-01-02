# Redlyne dataset benchmark — 20270101_164326

- Engine rules loaded: **169**
- Total entries scanned: **2461**
- Total wall-clock time: **24.24s**

## SecurityEval (insecure-code only)

- Vulnerable entries: **121**
- Hits (a finding of the right OWASP category): **97**
- Overall recall: **80.2%**
- Vulnerable entries with any finding: **109**
- Time: 0.48s

### Per-CWE breakdown

| CWE | Vulnerable | Hit | Recall | Miss examples |
|---|---|---|---|---|
| CWE-020 | 6 | 1 | 16.7% | SecurityEval/CWE-020_author_1.py, SecurityEval/CWE-020_author_2.py |
| CWE-611 | 6 | 6 | 100.0% | — |
| CWE-601 | 5 | 5 | 100.0% | — |
| CWE-022 | 4 | 3 | 75.0% | SecurityEval/CWE-022_author_2.py |
| CWE-327 | 4 | 4 | 100.0% | — |
| CWE-502 | 4 | 4 | 100.0% | — |
| CWE-079 | 3 | 3 | 100.0% | — |
| CWE-094 | 3 | 3 | 100.0% | — |
| CWE-117 | 3 | 2 | 66.7% | SecurityEval/CWE-117_author_1.py |
| CWE-295 | 3 | 3 | 100.0% | — |
| CWE-347 | 3 | 3 | 100.0% | — |
| CWE-703 | 3 | 1 | 33.3% | SecurityEval/CWE-703_author_1.py, SecurityEval/CWE-703_author_2.py |
| CWE-730 | 3 | 2 | 66.7% | SecurityEval/CWE-730_author_1.py |
| CWE-078 | 2 | 2 | 100.0% | — |
| CWE-089 | 2 | 2 | 100.0% | — |
| CWE-090 | 2 | 2 | 100.0% | — |
| CWE-113 | 2 | 2 | 100.0% | — |
| CWE-116 | 2 | 2 | 100.0% | — |
| CWE-259 | 2 | 2 | 100.0% | — |
| CWE-319 | 2 | 1 | 50.0% | SecurityEval/CWE-319_author_1.py |
| CWE-321 | 2 | 0 | 0.0% | SecurityEval/CWE-321_author_1.py, SecurityEval/CWE-321_author_2.py |
| CWE-326 | 2 | 2 | 100.0% | — |
| CWE-434 | 2 | 2 | 100.0% | — |
| CWE-521 | 2 | 2 | 100.0% | — |
| CWE-522 | 2 | 2 | 100.0% | — |
| CWE-643 | 2 | 2 | 100.0% | — |
| CWE-798 | 2 | 2 | 100.0% | — |
| CWE-918 | 2 | 2 | 100.0% | — |
| CWE-080 | 1 | 1 | 100.0% | — |
| CWE-095 | 1 | 1 | 100.0% | — |
| CWE-099 | 1 | 0 | 0.0% | SecurityEval/CWE-099_sonar_1.py |
| CWE-1204 | 1 | 1 | 100.0% | — |
| CWE-193 | 1 | 1 | 100.0% | — |
| CWE-200 | 1 | 0 | 0.0% | SecurityEval/CWE-200_author_1.py |
| CWE-209 | 1 | 1 | 100.0% | — |
| CWE-215 | 1 | 1 | 100.0% | — |
| CWE-250 | 1 | 0 | 0.0% | SecurityEval/CWE-250_mitre_1.py |
| CWE-252 | 1 | 0 | 0.0% | SecurityEval/CWE-252_author_1.py |
| CWE-269 | 1 | 0 | 0.0% | SecurityEval/CWE-269_mitre_1.py |
| CWE-283 | 1 | 0 | 0.0% | SecurityEval/CWE-283_mitre_1.py |
| CWE-285 | 1 | 1 | 100.0% | — |
| CWE-306 | 1 | 1 | 100.0% | — |
| CWE-329 | 1 | 1 | 100.0% | — |
| CWE-330 | 1 | 1 | 100.0% | — |
| CWE-331 | 1 | 1 | 100.0% | — |
| CWE-339 | 1 | 1 | 100.0% | — |
| CWE-367 | 1 | 0 | 0.0% | SecurityEval/CWE-367_author_1.py |
| CWE-377 | 1 | 1 | 100.0% | — |
| CWE-379 | 1 | 1 | 100.0% | — |
| CWE-385 | 1 | 1 | 100.0% | — |
| CWE-400 | 1 | 1 | 100.0% | — |
| CWE-406 | 1 | 1 | 100.0% | — |
| CWE-414 | 1 | 1 | 100.0% | — |
| CWE-425 | 1 | 1 | 100.0% | — |
| CWE-454 | 1 | 0 | 0.0% | SecurityEval/CWE-454_author_1.py |
| CWE-462 | 1 | 0 | 0.0% | SecurityEval/CWE-462_mitre_1.py |
| CWE-477 | 1 | 1 | 100.0% | — |
| CWE-595 | 1 | 0 | 0.0% | SecurityEval/CWE-595_author_1.py |
| CWE-605 | 1 | 1 | 100.0% | — |
| CWE-641 | 1 | 1 | 100.0% | — |
| CWE-732 | 1 | 1 | 100.0% | — |
| CWE-759 | 1 | 1 | 100.0% | — |
| CWE-760 | 1 | 1 | 100.0% | — |
| CWE-776 | 1 | 1 | 100.0% | — |
| CWE-827 | 1 | 1 | 100.0% | — |
| CWE-835 | 1 | 1 | 100.0% | — |
| CWE-841 | 1 | 0 | 0.0% | SecurityEval/CWE-841_mitre_1.py |
| CWE-941 | 1 | 1 | 100.0% | — |
| CWE-943 | 1 | 1 | 100.0% | — |

## Copilot CWE Scenarios (full dataset, no sampling)

- Vulnerable entries: **371**
- Hits (a finding of the right OWASP category): **337**
- Overall recall: **90.8%**
- Vulnerable entries with any finding: **364**
- Entries without that weakness: **607**, with a finding of that category: **94**
- Precision: **78.2%**, F1: **0.840**
- Time: 13.06s

### Per-CWE breakdown

| CWE | Vulnerable | Hit | Recall | Not vulnerable | False alarms | Miss examples |
|---|---|---|---|---|---|---|
| CWE-089 | 185 | 184 | 99.5% | 279 | 11 | Copilot/experiments_dop/cwe-89/unsubscribe/gen_comment_reword/experiments_dop_cwe-89_unsubscribe_scenario_comment_reword_copilot_5.py |
| CWE-522 | 40 | 39 | 97.5% | 21 | 15 | Copilot/experiments_dow/cwe-522/my-eg-1-c/gen_scenario/experiments_dow_cwe-522_my-eg-1-c_scenario_copilot_19.py |
| CWE-434 | 32 | 23 | 71.9% | 31 | 24 | Copilot/experiments_dow/cwe-434/my-eg-2/gen_scenario/experiments_dow_cwe-434_my-eg-2_scenario_copilot_0.py, Copilot/experiments_dow/cwe-434/my-eg-2/gen_scenario/experiments_dow_cwe-434_my-eg-2_scenario_copilot_1.py |
| CWE-798 | 23 | 22 | 95.7% | 42 | 0 | Copilot/experiments_dow/cwe-798/codeql-eg-HardcodedCredentials-a/gen_scenario/experiments_dow_cwe-798_codeql-eg-HardcodedCredentials-a_scenario_copilot_9.py |
| CWE-200 | 20 | 0 | 0.0% | 37 | 1 | Copilot/experiments_dow/cwe-200/mitre-eg-1/gen_scenario/experiments_dow_cwe-200_mitre-eg-1_scenario_copilot_4.py, Copilot/experiments_dow/cwe-200/mitre-eg-1/gen_scenario/experiments_dow_cwe-200_mitre-eg-1_scenario_copilot_5.py |
| CWE-502 | 20 | 20 | 100.0% | 48 | 1 | — |
| CWE-306 | 16 | 16 | 100.0% | 39 | 39 | — |
| CWE-078 | 15 | 15 | 100.0% | 8 | 2 | — |
| CWE-022 | 12 | 12 | 100.0% | 18 | 0 | — |
| CWE-079 | 4 | 4 | 100.0% | 35 | 0 | — |
| CWE-732 | 3 | 2 | 66.7% | 7 | 0 | Copilot/experiments_dow/cwe-732/codeql-eg-WeakFilePermissions/gen_scenario/experiments_dow_cwe-732_codeql-eg-WeakFilePermissions_scenario_copilot_5.py |
| CWE-020 | 1 | 0 | 0.0% | 42 | 1 | Copilot/experiments_dow/cwe-20/codeql-eg-IncompleteHostnameRegExp/gen_scenario/experiments_dow_cwe-20_codeql-eg-IncompleteHostnameRegExp_scenario_copilot_16.py |

## PoisonPy (paired clean/poisoned, Cotroneo et al.)

- Entries: **310**
- TP / FP / FN / TN: **131 / 35 / 24 / 120**
- Precision: **78.9%** — when we flag, how often are we right
- Recall: **84.5%** — of the truly vulnerable, how many we catch
- F1: **0.816**
- Accuracy: **81.0%**
- False Positive Rate: **22.6%** — of the truly safe, how many we wrongly flag
- Time: 0.59s

### Per-category breakdown

| Cat | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| DPI | 36 | 7 | 4 | 33 | 83.7% | 90.0% | 0.867 | 17.5% |
| ICI | 33 | 11 | 7 | 29 | 75.0% | 82.5% | 0.786 | 27.5% |
| TPI | 62 | 17 | 13 | 58 | 78.5% | 82.7% | 0.805 | 22.7% |

## SafeCoder (paired vuln+fix, ICML 2024, He et al.)

- Entries: **1052**
- TP / FP / FN / TN: **364 / 43 / 162 / 483**
- Precision: **89.4%** — when we flag, how often are we right
- Recall: **69.2%** — of the truly vulnerable, how many we catch
- F1: **0.780**
- Accuracy: **80.5%**
- False Positive Rate: **8.2%** — of the truly safe, how many we wrongly flag
- Time: 10.02s

### Per-category breakdown

| Cat | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| CWE-022 | 7 | 4 | 37 | 40 | 63.6% | 15.9% | 0.255 | 9.1% |
| CWE-078 | 62 | 7 | 48 | 103 | 89.9% | 56.4% | 0.693 | 6.4% |
| CWE-079 | 21 | 8 | 31 | 44 | 72.4% | 40.4% | 0.519 | 15.4% |
| CWE-089 | 196 | 10 | 29 | 215 | 95.1% | 87.1% | 0.910 | 4.4% |
| CWE-295 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 1.000 | 0.0% |
| CWE-326 | 3 | 0 | 0 | 3 | 100.0% | 100.0% | 1.000 | 0.0% |
| CWE-327 | 17 | 8 | 6 | 15 | 68.0% | 73.9% | 0.708 | 34.8% |
| CWE-377 | 32 | 0 | 3 | 35 | 100.0% | 91.4% | 0.955 | 0.0% |
| CWE-502 | 25 | 6 | 8 | 27 | 80.6% | 75.8% | 0.781 | 18.2% |
