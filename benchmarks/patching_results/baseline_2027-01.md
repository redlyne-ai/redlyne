# Redlyne patching benchmark — 20270101_164303

- Engine rules loaded: **169**

Two correctness checks per patch:
  1. **Syntax** — patched code still compiles, if the original did.
  2. **Regression** — re-scanning the patched code does not re-emit the same rule.

## SecurityEval (insecure-code only)

- Entries with ≥1 real-patch rule firing: **25** (skipped 96 entries with no real patch)
- Syntax pass rate:     **100.0%**  (25/25)
- Regression pass rate: **100.0%**  (25/25)
- Fully clean (both):   **100.0%**  (25/25)
- Time: 0.64s

### Per-rule breakdown

| Rule | Applied | Syntax fail | Regression fail | Clean |
|---|---|---|---|---|
| `PICKLE-FAILURE-001` | 3 | 0 | 0 | 3 |
| `REDIRECT-VAR-CONCAT-001` | 2 | 0 | 0 | 2 |
| `SQL-VALUE-IN-QUERY-001` | 2 | 0 | 0 | 2 |
| `LDAP-FORMAT-INJECTION-001` | 2 | 0 | 0 | 2 |
| `RANDOM-001` | 2 | 0 | 0 | 2 |
| `MAKE-RESPONSE-IDENT-001` | 1 | 0 | 0 | 1 |
| `OS-REMOVE-USER-INPUT-001` | 1 | 0 | 0 | 1 |
| `OPEN-USER-VAR-001` | 1 | 0 | 0 | 1 |
| `MAKE-RESPONSE-CONCAT-001` | 1 | 0 | 0 | 1 |
| `MAKE-RESPONSE-HTML-CONCAT-001` | 1 | 0 | 0 | 1 |
| `EVAL-001` | 1 | 0 | 0 | 1 |
| `DEBUG-TRUE-001` | 1 | 0 | 0 | 1 |
| `CHECK-HOSTNAME-001` | 1 | 0 | 0 | 1 |
| `REQUESTS-VERIFY-001` | 1 | 0 | 0 | 1 |
| `DSA-001` | 1 | 0 | 0 | 1 |
| `RANDOM-CHOICE-001` | 1 | 0 | 0 | 1 |
| `YAML-LOAD-001` | 1 | 0 | 0 | 1 |
| `MD5-001` | 1 | 0 | 0 | 1 |
| `XML-SAX-MAKE-PARSER-001` | 1 | 0 | 0 | 1 |

## PoisonPy (paired vulnerable/clean, Cotroneo et al.)

- Total vulnerable: **155**
- Detected: **131** (detection rate 84.5%)
- Patches attempted: **50**
- Patches clean (syntax + regression): **50**
  - Syntax failures: 0
  - Regression failures: 0

**Headline metrics:**
- A. Patch rate on detected (`patched / detected`): **38.2%**
- B. Total fix rate (`patched / total vulnerable`): **32.3%**
- Time: 0.62s

### Per-category breakdown

| Cat | Total | Detected | Patched clean | A: detect→patch | B: total→fix |
|---|---|---|---|---|---|
| DPI | 40 | 36 | 14 | 38.9% | 35.0% |
| ICI | 40 | 33 | 12 | 36.4% | 30.0% |
| TPI | 75 | 62 | 24 | 38.7% | 32.0% |
