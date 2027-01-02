# Contributing to Redlyne

Thanks for your interest in contributing. This document explains how to get a development environment running, the kinds of contributions we're looking for, and the process for submitting changes.

By participating in this project you agree to abide by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to Contribute

We welcome contributions of all sizes:

- **Bug reports** — open an [issue](https://github.com/redlyne-ai/redlyne/issues) with a clear repro
- **Feature requests** — open a [discussion](https://github.com/redlyne-ai/redlyne/discussions) first to align on direction
- **Detection rules** — submit new vulnerability patterns or improve existing ones
- **Documentation** — fix typos, clarify steps, add examples
- **Code** — bug fixes, performance improvements, new features

If you're not sure where to start, browse issues tagged [`good first issue`](https://github.com/redlyne-ai/redlyne/labels/good%20first%20issue).

## Development Setup

### Prerequisites

- **Windows, macOS or Linux**
- Python 3.10+, with `pip install -r requirements-dev.txt` for the tests
- [Node.js](https://nodejs.org/) 18+
- [VS Code](https://code.visualstudio.com/) 1.89+
- [`@vscode/vsce`](https://github.com/microsoft/vscode-vsce) for packaging: `npm install -g @vscode/vsce`

### Get the code

```bash
git clone https://github.com/redlyne-ai/redlyne.git
cd redlyne
npm install
```

### Run from source

The fastest iteration loop is the **Extension Development Host**:

1. Open the cloned folder in VS Code
2. Press `F5`
3. A second VS Code window opens with the extension loaded
4. Edit code in the original window, press `Ctrl+R` in the dev window to reload

Console logs from the extension appear in the original VS Code's `Debug Console`.

### Build a `.vsix`

```bash
vsce package
```

This produces `redlyne-ai-x.y.z.vsix` in the project root. Install it locally with:

```bash
code --install-extension redlyne-ai-x.y.z.vsix
```

### Run the command from source

```bash
python -m launch_tool app.py
```

`pip install .` installs it as `redlyne`. Its version, in `pyproject.toml`, must be the same as in `package.json`.

### Publish a version

Only the maintainers can. Put the new version in `package.json`, `package-lock.json` and `pyproject.toml`, and its text, with the date, at the top of `CHANGELOG.md`. After the merge to `main`, [release.yml](.github/workflows/release.yml) runs the tests, builds the packages and waits for an approval, then publishes them. `python scripts/release.py check` says if something is missing.

### Project structure

```
extension.js                # entry point, command registration, activation hooks
src/                        # JavaScript: command handlers, remediation flow
  RunPatchitpyFromText.js   #   analyses the lines that the user has selected
  CheckNewLines.js          #   checks the new lines of a file when it is opened or saved
  newLines.js               #   tells which lines of a text are new
  execPatchitpy.js          #   prepares the temp file, spawns the Python engine and parses its JSON output
  Diagnostics.js            #   marks the findings on their lines (Problems panel)
  Remediation.js            #   applies the fix to the buffer (atomic WorkspaceEdit)
launch_tool/                # Python rule engine
  redlyne.py                #   starts the engine on one file, for the extension
  cli.py                    #   the command `redlyne` for the terminal
  mcp_server.py             #   `redlyne --mcp`, for AI assistants (Model Context Protocol)
  new_lines.py              #   tells which lines of a text are new, as src/newLines.js does
  redlyne_engine.py         #   detection + remediation engine, single file
  rules/                    #   Devaic v2.0 schema rules + Redlyne extensions (169 rules)
tests/                      # parity tests + fixtures + bench harness
  bench_dataset.py          #   recall/precision benchmark on 4 datasets
  bench_baselines.py        #   the same datasets with Bandit, Semgrep and Pylint
  bench_remediation.py      #   how many findings the patches remove
  bench_patching.py         #   patch syntax + regression safety benchmark
  bench_libraries.py        #   alerts on well-known libraries
  bench_fragments.py        #   alerts that are left when a program is cut
benchmarks/                 # baseline snapshots (committed) + run results (gitignored)
pyproject.toml              # the package for pip: launch_tool/ is called `redlyne` in it
scripts/preflight.sh        # local pre-vsce-package sanity check
images/icon.png             # marketplace icon
```

## Submitting Changes

1. **Open an issue first** for non-trivial changes so we can align before you spend time
2. **Fork** the repository and create a branch from `main` (e.g., `fix/wsl-path-spaces`, `feat/rule-jwt-none-alg`)
3. **Write code** with the existing style as a reference
4. **Test** locally before opening the PR — run `bash scripts/preflight.sh` (Python 3.10+ with pytest, and Node.js 18+)
5. **Open a Pull Request** with a clear title, a summary of the change, and a screenshot or short description of the user-visible behavior if applicable
6. Be ready to iterate on review feedback

### Commit messages

Use clear, present-tense commit messages. We don't enforce a strict format, but [Conventional Commits](https://www.conventionalcommits.org/) (`fix:`, `feat:`, `docs:`, `refactor:`, `perf:`) make changelog generation easier.

### Sign-off (DCO)

Each commit must be signed off using the [Developer Certificate of Origin](https://developercertificate.org/), confirming you have the right to contribute the code. Add `-s` to your commits:

```bash
git commit -s -m "feat: detect unsafe yaml.load"
```

This appends a `Signed-off-by:` line. By signing off you agree to the DCO and to [License of Your Contributions](#license-of-your-contributions) below. Where the DCO says "the open source license indicated in the file", read the license described there.

## Submitting a New Detection Rule

Rules are the most welcome contribution category. A good rule submission includes:

- The vulnerability pattern (regex or AST shape) and where it appears in real-world AI-generated code
- A short example of vulnerable code
- The proposed remediation (replacement code), with a snippet in `tests/test_patches.py` that runs the patched code
- An example in `tests/fixtures/rules.txt`, with `#!` at the end of the lines to report
- Edge cases that should NOT trigger the rule (false-positive guard), in the same example without `#!`. A rule must point at something that can be wrong: a function that is right by itself needs no rule
- If the rule is about a function that does harm only with some values: `"calls": ["os.system"]`, so that calls with what is written in the code, or was checked, are not reported
- If it is about a value that comes from outside: `"scan": "uses"`, so that `print(name)` or `if name in NAMES` are not reported
- If it is about what a function gets, whatever the function is called in the file: `"scan": "calls"`, such as `new paramiko.SSHClient.exec_command\\(.*\\)`, and `pattern_text` for what must be in the text
- If only the structure of the code tells what is wrong, such as a loop that never ends: `"scan": "code"`, no `pattern`, and `"check"` with the name of a function in `_CHECKS_OF_CODE`, at the end of `redlyne_engine.py`. If it only tells that a match is right: `"unless"`
- What begins in a string is only text: a rule doesn't find `AES.MODE_ECB` in `"never use AES.MODE_ECB"`. If the text is what it looks for, such as `localhost`: `"in_strings": ["pattern"]`, or `["pattern_not"]`
- If it depends on more than one line, or on how a string is built: a rule with `"scan": "statements"` (see the docstring of `redlyne_engine.py`, and `SQL-VALUE-IN-QUERY-001` in `rules/sql.json`), with safe and unsafe snippets like those in `tests/test_sql_detection.py`
- The weakness: its CWE in `"cwe"`, and in `"vulnerabilities"` the category that OWASP gives to it (`CWE_TO_OWASP` in `tests/bench_dataset.py` has them). Add the rule to the line of that CWE in [COVERAGE.md](COVERAGE.md), too

Open a [discussion](https://github.com/redlyne-ai/redlyne/discussions) first so we can decide on the rule format together — the rule schema is still evolving.

## License of Your Contributions

By contributing to Redlyne (code, rules, tests or documentation) you agree that your contribution is under the **Functional Source License** (FSL-1.1-ALv2), the license of the project, and that the maintainers of Redlyne, and any person or company they pass the project to, may also license it under other terms, for example to a company that needs a commercial license. This permission is worldwide, permanent and free of charge. You keep the copyright on what you write.

See [LICENSE.md](LICENSE.md) for the full text.

## Getting Help

- **Bugs / feature requests**: [GitHub Issues](https://github.com/redlyne-ai/redlyne/issues)
- **Questions / ideas / showcase**: [GitHub Discussions](https://github.com/redlyne-ai/redlyne/discussions)
- **Commercial license / partnership / press**: [info@redlyne.io](mailto:info@redlyne.io)
