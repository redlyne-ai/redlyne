"""
The command `redlyne`: checks a piece of code, files, or only what is new in
them for Git. It runs none of the code that it reads, and sends nothing.

It ends with 0 if nothing was found, 1 if something was, and 2 if something
couldn't be checked.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Iterator, NamedTuple, Optional

from .new_lines import lines_before
from .redlyne_engine import _Regex, check, decode, load_rules

_PYTHON = (".py", ".pyw")
_NOTEBOOK = "is a notebook: Redlyne reads those only in VS Code"
_LONGEST_LINE = 160  # of the code that is shown


class _Problem(Exception):
    """Something that the user has to know, and that ends the command."""


class _Source(NamedTuple):
    name: Optional[str]  # None for the code that is pasted
    code: str
    old: Optional[str] = None  # what it was before, if only what is new counts


def main(argv: Optional[list[str]] = None) -> int:
    args = _arguments(argv)
    errors: list[dict] = []
    try:
        if args.changed or args.since:
            sources = list(_changed(args.paths, args.since, errors))
        else:
            sources = list(_given(args.paths, errors))
    except _Problem as problem:
        errors.append({"file": None, "message": str(problem)})
        sources = []

    rules = load_rules(compiled=_Regex)[0] if sources else []
    problems: list[dict] = []
    checked = 0
    for source in sources:
        try:
            found = _new_in(source, rules) if source.old is not None else check(source.code, rules)
        except Exception as error:  # the other files can still be checked
            errors.append({"file": source.name, "message": f"can't be checked: {error!r}"})
            continue
        checked += 1
        said = {(finding["line"], finding["rule_id"]) for finding in found}
        problems += [
            _for_users(source.name, finding) for finding in found
            if (finding["line"], finding["same_as"]) not in said
        ]

    if args.json:
        print(json.dumps({"files": checked, "problems": problems, "errors": errors}, indent=2))
    else:
        for error in errors:
            name = f"{error['file']}: " if error["file"] else ""
            print(_printable(f"redlyne: {name}{error['message']}"), file=sys.stderr)
        if checked or not errors:
            _show(problems, checked, is_only_new=args.changed or bool(args.since))
    return 2 if errors else 1 if problems else 0


def _arguments(argv: Optional[list[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="redlyne",
        description="Finds vulnerabilities in Python code: a piece of it, whole files or only the new lines.",
        epilog="It ends with 0 if nothing was found, 1 if something was, 2 if something couldn't be checked.",
    )
    parser.add_argument(
        "paths", nargs="*", metavar="FILE",
        help="the files to check, or - for the code that comes from another command. "
             "Without files, paste the code. With --changed also folders",
    )
    parser.add_argument(
        "--changed", action="store_true",
        help="check only what has changed since the last commit, in the whole Git repository or in the files given",
    )
    parser.add_argument(
        "--since", metavar="COMMIT",
        help="the same, but since this commit, or since this branch was left: --since main",
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON, for other programs")
    parser.add_argument("--version", action="version", version=f"redlyne {_version()}")
    args = parser.parse_args(argv)
    if "-" in args.paths and (args.changed or args.since or len(args.paths) > 1):
        parser.error("- goes alone: the code that comes from another command has no Git and no name")
    return args


def _version() -> str:
    from importlib.metadata import PackageNotFoundError, version
    try:
        return version("redlyne")
    except PackageNotFoundError:
        return "(not installed)"


# ---------------------------------------------------------------------------
# What to check
# ---------------------------------------------------------------------------

def _given(paths: list[str], errors: list[dict]) -> Iterator[_Source]:
    if not paths or paths == ["-"]:
        if sys.stdin.isatty():
            end = "Ctrl+Z and Enter" if os.name == "nt" else "Ctrl+D"
            print(f"Paste the code, go to a new line and press {end}.", file=sys.stderr)
        yield _Source(None, decode(sys.stdin.buffer.read()))
        return
    for name in dict.fromkeys(paths):
        path = Path(name)
        if path.is_dir():
            message = "is a folder. Name the files, or add --changed to check what is new in it"
        elif path.suffix == ".ipynb":
            message = _NOTEBOOK
        else:
            try:
                yield _Source(name, decode(path.read_bytes()))
                continue
            except OSError as error:
                message = f"can't be read: {error.strerror or error}"
        errors.append({"file": name, "message": message})


def _changed(paths: list[str], since: Optional[str], errors: list[dict]) -> Iterator[_Source]:
    """The Python files that have changed since the commit `since` or the last one, with what they were then."""
    top = Path(os.fsdecode(_git("rev-parse", "--show-toplevel").rstrip(b"\r\n")))
    wanted = [_inside(top, name) for name in paths]
    before: dict[Path, Optional[str]] = {}  # the files that are there now, and the names that they had
    base = _commit(since, top)
    if base:
        fields = iter(_names(_git(
            "diff", "--name-status", "-z", "-M", "--no-ext-diff", "--no-relative", base, "--",
            cwd=top,
        )))
        for status in fields:
            old = next(fields)
            before[Path(next(fields) if status[0] in "RC" else old)] = None if status[0] == "A" else old
    for name in _names(_git("ls-files", "-z", "--others", "--exclude-standard", *([] if base else ["--cached"]), cwd=top)):
        before.setdefault(Path(name), None)

    for path, old in sorted(before.items()):
        is_named = path in wanted
        if not is_named and (path.suffix not in _PYTHON or wanted and not any(w in path.parents for w in wanted)):
            continue
        if not (top / path).is_file():  # (deleted, another repository inside this one, a link to nowhere)
            continue
        name = os.path.relpath(top / path)
        try:
            code = decode((top / path).read_bytes())
        except OSError as error:
            errors.append({"file": name, "message": f"can't be read: {error.strerror or error}"})
            continue
        was = decode(_git("cat-file", "blob", f"{base}:{old}", cwd=top)) if old else ""
        if code != was:
            yield _Source(name, code, was)


def _commit(since: Optional[str], top: Path) -> Optional[str]:
    """The commit to compare with. None if there is none yet."""
    def find(name: str) -> Optional[str]:
        try:
            found = _git("rev-parse", "--verify", "--quiet", "--end-of-options", f"{name}^{{commit}}", cwd=top)
        except _Problem:
            return None
        return os.fsdecode(found.strip())

    if since is None:
        return find("HEAD")
    commit = find(since)
    if commit is None:
        raise _Problem(f"Git knows no commit or branch called {since}")
    try:  # what others have added to `main` in the meantime isn't new here
        return os.fsdecode(_git("merge-base", commit, "HEAD", cwd=top).strip())
    except _Problem:
        return commit


def _inside(top: Path, name: str) -> Path:
    """Where a file is in the repository."""
    path = Path(name)
    if not path.exists():
        raise _Problem(f"{name}: there is no such file or folder")
    if path.suffix == ".ipynb":
        raise _Problem(f"{name}: {_NOTEBOOK}")
    try:  # (only the folder is resolved: a file can be a link that Git knows as such)
        place = path.resolve() if path.is_dir() else path.parent.resolve() / path.name
        return place.relative_to(top.resolve())
    except ValueError:
        raise _Problem(f"{name}: is outside of the Git repository {top}") from None


def _names(answer: bytes) -> list[str]:
    return [os.fsdecode(name) for name in answer.split(b"\0") if name]


def _git(*args: str, cwd: Optional[Path] = None) -> bytes:
    """What Git answers."""
    name = "git.exe" if os.name == "nt" else "git"
    # Never one that is in the folder to check, where Windows would look first.
    found = (os.path.join(folder, name) for folder in os.get_exec_path() if os.path.isabs(folder))
    program = next((path for path in found if os.path.isfile(path) and os.access(path, os.X_OK)), None)
    if program is None:
        raise _Problem("Git is needed to know which lines are new, and it isn't on PATH")
    # (fsmonitor is a program that the settings of a repository can name)
    answer = subprocess.run([program, "-c", "core.fsmonitor=false", *args], cwd=cwd, capture_output=True)
    if answer.returncode:
        raise _Problem(answer.stderr.decode(errors="replace").strip() or f"git {args[0]} has failed")
    return answer.stdout


def _new_in(source: _Source, rules: list) -> list[dict]:
    """
    What is wrong on the lines that are new, and on the others if it wasn't there
    before, as in a command that gets its text from a new line.
    """
    found = check(source.code, rules)
    origins = lines_before(source.old.split("\n"), source.code.split("\n"))
    if all(origins[finding["line"] - 1] < 0 for finding in found):
        return found
    there = {(finding["line"] - 1, finding["rule_id"]) for finding in check(source.old, rules)}
    return [finding for finding in found if (origins[finding["line"] - 1], finding["rule_id"]) not in there]


# ---------------------------------------------------------------------------
# What to say
# ---------------------------------------------------------------------------

def _for_users(name: Optional[str], finding: dict) -> dict:
    """A finding as --json gives it. Other programs read this: don't rename what is there."""
    description, advice = finding["description"], finding["comment"]
    return {
        "file": name,
        "line": finding["line"],
        "code": finding["code"],
        "rule": finding["rule_id"],
        "cwe": [f"CWE-{int(cwe.replace('CWE-', ''))}" for cwe in finding["cwe"]],
        "owasp": finding["owasp"],
        "description": description,
        "advice": None if advice == description else advice,
    }


def _show(problems: list[dict], checked: int, is_only_new: bool) -> None:
    last, lines = None, 0
    for problem in problems:
        place = (problem["file"], problem["line"])
        if place != last:
            lines += 1
            code = problem["code"].strip()
            if len(code) > _LONGEST_LINE:
                code = code[:_LONGEST_LINE] + " .."
            where = f"{place[0]}:{place[1]}" if place[0] else f"line {place[1]}"
            print(_printable(f"{where}: {code}"))
        last = place
        print(_printable(f"  {', '.join(problem['cwe'])}: {problem['description']}"))
        if problem["advice"]:
            print(_printable(f"    {problem['advice']}"))
    if problems:
        print()
    files = "1 file" if checked == 1 else f"{checked} files"
    where = f"the new lines of {files}" if is_only_new else files
    if is_only_new and not checked:
        print("There are no new lines of Python.")
    elif problems:
        print(f"There is something wrong on {lines} line{'s' * (lines > 1)}, in {where}.")
    else:
        print(f"Nothing found in {where}.")


def _printable(text: str) -> str:
    """Without the signs that could give orders to a terminal: the code may come from anywhere."""
    return "".join(
        char if char.isprintable() else " " if char == "\t" else char.encode("unicode_escape").decode()
        for char in text
    )


def run() -> None:
    """The command, as the terminal starts it."""
    for stream in (sys.stdout, sys.stderr):
        # (the code can have letters that the terminal doesn't know)
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    try:
        status = main()
        sys.stdout.flush()
    except KeyboardInterrupt:
        status = 130
    except BrokenPipeError:  # `redlyne app.py | head -3`
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        status = 1
    sys.exit(status)
