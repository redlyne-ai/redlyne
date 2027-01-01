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
you haven't added to Git yet (not `--staged`). All of a file that you have moved
counts as new until you `git add` it. Notebooks are only for the extension.

`redlyne` ends with 0 if it has found nothing, 1 if it has found something and 2
if it couldn't check something, so it can stop a commit that adds a problem.
For that the file `.git/hooks/pre-commit`, which must be executable, needs two lines:

```sh
#!/bin/sh
redlyne --staged
```

Where the command isn't on `PATH`, use `python -m redlyne`.

## For AI assistants

`redlyne --mcp` is a server for the Model Context Protocol (MCP), the way in which
coding assistants use other programs. With it an assistant can check the code that
it has just written, and correct it. The assistant starts the
server by itself: you only tell it once that it exists.

| Assistant | What to do |
|---|---|
| Claude Code | `claude mcp add redlyne -- redlyne --mcp`, for the project you are in. For all of them add `--scope user` after `add` |
| Codex | `codex mcp add redlyne -- redlyne --mcp` |
| VS Code with Copilot | put the text below in `.mcp.json`, in the folder of the project |
| Cursor | put it in `.cursor/mcp.json`, in the folder of the project or in yours |

```json
{
  "mcpServers": {
    "redlyne": {
      "type": "stdio",
      "command": "redlyne",
      "args": ["--mcp"]
    }
  }
}
```

If the assistant can't find the command, write all of its path instead of
`redlyne`: `which redlyne` tells it (`where redlyne` on Windows).

It has two tools, and both only read:

- `check_files` checks the files that the assistant has written or changed. Like
  `redlyne --changed` it reports only what is new since the last commit, or since
  another one. Where Git can't tell, it checks all of the file and says so.
- `check_code` checks a piece of code that isn't in a file.

Each report says how to correct the code. Where Redlyne only knows what is wrong, it
says what must be true afterwards and asks the assistant to rewrite the code. So an
assistant may also correct code that you have just written, when you ask it for
something else in the same file. It is asked to tell you what it has changed.

The server opens no connection, but what it finds goes to the assistant, with the
lines of code that are wrong, and an assistant may send what it reads to the company
that runs it. A line with a password or a key that Redlyne has found isn't repeated,
only its number. Many assistants ask you before they use a tool for the first time.
Whether they use it each time is up to them. To be sure, write in the instructions of
your project (`CLAUDE.md`, `AGENTS.md`): "Check the Python code that you write with Redlyne."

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
