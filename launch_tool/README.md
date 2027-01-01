# Redlyne

Finds vulnerabilities in Python code, above all in what AI assistants write. It
checks a piece of code that you paste, a file, or only the lines that are new in
your Git repository. Pieces that Python can't parse are checked, too.

It runs on your machine and uses no AI: the same code always gives the same
result. It never runs the code that it reads, and sends it nowhere.

```bash
pip install redlyne
```

It needs Python 3.10 or newer, and nothing else. For the lines that are new it
asks Git.

## Use

| Command | What it checks |
|---|---|
| `redlyne` | the code that you paste |
| `redlyne app.py` | a file, or more than one |
| `redlyne --changed` | only what has changed since the last commit |
| `redlyne --staged` | only what the next commit will change |
| `redlyne --since main` | only what has changed since you left the branch `main` |
| `some-command \| redlyne` | the code that another command gives: on macOS `pbpaste \| redlyne` checks what you have copied |

```text
$ redlyne --changed
app.py:12: data = yaml.load(f)
  CWE-502: yaml.load() may run code that is in the file
    load it with yaml.safe_load(), which only builds plain data ..

There is something wrong on 1 line, in the new lines of 1 file.
```

With `--changed`, `--staged` and `--since` an old line is only reported if the
change makes it unsafe, for instance when the command that it runs takes a value
from a new line. They read the files that end in `.py` or `.pyw`, also those that
you haven't added to Git yet (not `--staged`). A file that you have renamed is as
new as a whole until you `git add` it. Notebooks are only for the extension.

`redlyne` ends with 0 if it has found nothing, 1 if it has found something and 2
if it couldn't check something, so it can stop a commit that adds a problem.
For that the file `.git/hooks/pre-commit`, which must be executable, needs two lines:

```sh
#!/bin/sh
redlyne --staged
```

Where the command isn't on `PATH`, use `python -m redlyne`.

## For other programs

`--json` gives the same as JSON:

```json
{
  "files": 1,
  "problems": [
    {
      "file": "app.py",
      "line": 12,
      "code": "data = yaml.load(f)",
      "rule": "YAML-LOAD-001",
      "cwe": ["CWE-502"],
      "owasp": ["Software or Data Integrity Failures"],
      "description": "yaml.load() may run code that is in the file",
      "advice": "load it with yaml.safe_load(), which only builds plain data .."
    }
  ],
  "errors": []
}
```

`file` is `null` for code that was pasted, and `advice` is `null` where the
description says it all. `errors` has the files that couldn't be checked, each
with a `message`.

## More

- The [VS Code extension](https://marketplace.visualstudio.com/items?itemName=redlyne.redlyne-ai) has the same rules, and can rewrite the code.
- [What the rules find, and what they don't](https://github.com/redlyne-ai/redlyne/blob/main/COVERAGE.md)
- [How it was measured](https://github.com/redlyne-ai/redlyne#measured-performance)
- Something is wrong? [Tell us](https://github.com/redlyne-ai/redlyne/issues).

Anyone can use Redlyne for free, also at work. Its license is the
[FSL-1.1-ALv2](https://github.com/redlyne-ai/redlyne/blob/main/LICENSE.md): it doesn't
allow to offer Redlyne to others in a commercial product or service that competes
with it. Two years after its release each version is also available under
Apache 2.0.
