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
    if args.mcp:
        from .mcp_server import serve
        serve()
        return 0
    errors: list[dict] = []
    notes: list[str] = []
    try:
        if args.only_new:
            sources = list(_changed(args.paths, args.since, args.staged, errors, notes))
        else:
            sources = list(_given(args.paths, errors))
    except _Problem as problem:
        errors.append({"file": None, "message": str(problem)})
        sources = []
    for note in notes:
        print(f"redlyne: {note}", file=sys.stderr)

    rules = load_rules(compiled=_Regex)[0] if sources else []
    found = [_problems_in(source, rules, errors) for source in sources]
    checked = len(found) - found.count(None)
    problems = [problem for problems in found for problem in problems or ()]

    if args.json:
        print(json.dumps({"files": checked, "problems": problems, "errors": errors}, indent=2))
    else:
        for error in errors:
            name = f"{error['file']}: " if error["file"] else ""
            print(_printable(f"redlyne: {name}{error['message']}"), file=sys.stderr)
        if checked or not errors:
            if args.only_new and not checked:
                print("There are no new lines of Python.")
            else:
                print(_report(problems, _files(checked, args.only_new)))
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
             "Without files, paste the code. With the next three options also folders",
    )
    which = parser.add_mutually_exclusive_group()
    which.add_argument(
        "--changed", action="store_true",
        help="check only what has changed since the last commit, in the whole Git repository or in the files given",
    )
    which.add_argument(
        "--staged", action="store_true",
        help="check only what the next commit will change: for a pre-commit hook",
    )
    parser.add_argument(
        "--since", metavar="COMMIT",
        help="the same, but since this commit, or since this branch was left: --since main",
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON, for other programs")
    parser.add_argument(
        "--mcp", action="store_true",
        help="let an AI assistant check the code that it writes: it starts this command by itself (Model Context Protocol)",
    )
    parser.add_argument("--version", action="version", version=f"redlyne {_version()}")
    args = parser.parse_args(argv)
    args.only_new = args.changed or args.staged or args.since is not None
    if "-" in args.paths and (args.only_new or len(args.paths) > 1):
        parser.error("- goes alone: the code that comes from another command has no Git and no name")
    if args.mcp and (args.paths or args.only_new or args.json):
        parser.error("--mcp goes alone: the assistant says what to check")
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
        try:
            if path.is_dir():
                message = "is a folder. Name the files, or add --changed to check what is new in it"
            elif path.suffix == ".ipynb":
                message = _NOTEBOOK
            else:
                yield _Source(name, decode(path.read_bytes()))
                continue
        except OSError as error:
            message = f"can't be read: {error.strerror or error}"
        errors.append({"file": name, "message": message})


def _changed(
    paths: list[str], since: Optional[str], is_staged: bool, errors: list[dict], notes: list[str],
    folder: Optional[Path] = None,
) -> Iterator[_Source]:
    """
    The Python files that have changed since the commit `since` or the last one, with
    what they were then. With `is_staged` as they will be in the next commit.
    The repository is the one of `folder`, or of the current one.

    We ask Git only for what it has written down, and read the files ourselves:
    `git diff` would start the programs that the settings of a repository name.
    """
    top = _top(folder)
    wanted = {_inside(top, name): name for name in paths}
    # (an empty folder is what there was before the first commit)
    base = _commit(since, top) or _git("hash-object", "-t", "tree", "--stdin", cwd=top).decode().strip()
    changes = {change.path: change for change in _changes(top, "diff-index", "--cached", "-M", base)}
    if not is_staged:
        for change in _changes(top, "diff-files"):
            if change.is_gone:
                changes.pop(change.path, None)
            else:
                changes.setdefault(change.path, change)
        for name in _names(_git("ls-files", "-z", "--others", "--exclude-standard", cwd=top)):
            changes.setdefault(Path(name), _Change(Path(name), None, None, False))

    for path, name in wanted.items():
        is_known = path == Path() or any(path in (change, *change.parents) for change in changes)
        if not is_known and not _is_followed(path, top):
            errors.append({"file": name, "message": "Git ignores it or knows it by another name, so nobody can tell what is new"})

    notebooks = 0
    for path, change in sorted(changes.items()):
        is_wanted = not wanted or any(parent in wanted for parent in (path, *path.parents))
        if not is_wanted or path.suffix not in (*_PYTHON, ".ipynb") and path not in wanted:
            continue
        # (not a link either: for Git it is only the name of another file)
        if change.is_gone if is_staged else (top / path).is_symlink() or not (top / path).is_file():
            continue
        if path.suffix == ".ipynb":
            notebooks += 1
            continue
        name = _from_here(top / path)
        try:
            code = decode(_blob(change.new, top) if is_staged else (top / path).read_bytes())
        except OSError as error:
            errors.append({"file": name, "message": f"can't be read: {error.strerror or error}"})
            continue
        was = decode(_blob(change.old, top)) if change.old else ""
        if code != was:
            yield _Source(name, code, was)
    if notebooks:
        which = "1 notebook has" if notebooks == 1 else f"{notebooks} notebooks have"
        notes.append(f"{which} changed. Redlyne reads those only in VS Code")


def _top(folder: Optional[Path]) -> Path:
    return Path(os.fsdecode(_git("rev-parse", "--show-toplevel", cwd=folder).rstrip(b"\r\n")))


class _Change(NamedTuple):
    path: Path
    old: Optional[str]  # the number that Git gives to the text before, if there was a file
    new: Optional[str]  # .. and to the one in the next commit
    is_gone: bool  # deleted, or no longer a file: a link, another repository


def _changes(top: Path, *command: str) -> Iterator[_Change]:
    """What one of the commands of Git that compare files answers."""
    fields = iter(_names(_git(command[0], "-z", "--no-abbrev", "--no-ext-diff", *command[1:], cwd=top)))
    for field in fields:  # ":100644 100644 NUMBER NUMBER M", then the name or, for R, the old and the new one
        mode_before, mode, old, new, status = field[1:].split(" ")
        path = next(fields)
        if status[0] in "RC":
            path = next(fields)
        is_file = mode.startswith("100") or status == "U"  # (two versions of it, in a merge)
        yield _Change(Path(path), old if mode_before.startswith("100") else None, new, not is_file)


def _blob(number: str, top: Path) -> bytes:
    return _git("cat-file", "blob", number, cwd=top)


def _is_followed(path: Path, top: Path) -> bool:
    try:
        return bool(_git("--literal-pathspecs", "ls-files", "--error-unmatch", "-z", "--", path.as_posix(), cwd=top))
    except _Problem:
        return False


def _from_here(path: Path) -> str:
    try:
        return os.path.relpath(path)
    except (ValueError, OSError):  # on another drive of Windows, or the current folder is gone
        return str(path)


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
        raise _Problem(f'Git knows no commit or branch called "{since}"')
    try:  # what others have added to `main` in the meantime isn't new here
        return os.fsdecode(_git("merge-base", commit, "HEAD", cwd=top).strip())
    except _Problem:
        if _git("rev-parse", "--is-shallow-repository", cwd=top).strip() == b"true":
            raise _Problem(
                f"this copy of the repository is too short to tell when {since} was left. Try: git fetch --unshallow"
            ) from None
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
    # fsmonitor is a program that the settings of a repository can name, and a folder that
    # looks like a bare repository can come with any other one.
    safely = ["-c", "core.fsmonitor=false", "-c", "safe.bareRepository=explicit"]
    # In a hook it can be there without the folder of the files, which would then be the current one.
    environment = {
        name: value for name, value in os.environ.items() if name != "GIT_DIR" or "GIT_WORK_TREE" in os.environ
    }
    answer = subprocess.run(
        [program, *safely, *args], cwd=cwd, env=environment, stdin=subprocess.DEVNULL, capture_output=True,
    )
    if answer.returncode:
        message = " ".join(answer.stderr.decode(errors="replace").split())
        raise _Problem(message or f"git {args[0]} has failed")
    return answer.stdout


def _problems_in(source: _Source, rules: list, errors: list[dict]) -> Optional[list[dict]]:
    """What is wrong in it, once for each defect. None if it can't be checked."""
    try:
        found = _new_in(source, rules) if source.old is not None else check(source.code, rules)
    except Exception as error:  # the other files can still be checked
        errors.append({"file": source.name, "message": f"can't be checked: {error!r}"})
        return None
    said = {(finding["line"], finding["rule_id"]) for finding in found}
    return [
        _for_users(source.name, finding) for finding in found
        if (finding["line"], finding["same_as"]) not in said
    ]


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


def _files(number: int, is_only_new: bool) -> str:
    files = "1 file" if number == 1 else f"{number} files"
    return f"the new lines of {files}" if is_only_new else files


def _report(problems: list[dict], where: str, most: Optional[int] = None) -> str:
    """What is wrong, in words: only the first lines, if there are more than `most`."""
    if not problems:
        return f"Nothing found in {where}."
    places: dict[tuple, list[dict]] = {}
    for problem in problems:
        places.setdefault((problem["file"], problem["line"]), []).append(problem)
    said = []
    for (name, line), its in [*places.items()][:most]:
        code = its[0]["code"].strip()
        if len(code) > _LONGEST_LINE:
            code = code[:_LONGEST_LINE] + " .."
        said.append(f"{name}:{line}: {code}" if name else f"line {line}: {code}")
        for problem in its:
            said.append(f"  {', '.join(problem['cwe'])}: {problem['description']}")
            if problem["advice"]:
                said.append(f"    {problem['advice']}")
    if len(places) > (most or len(places)):
        said.append(f".. and {len(places) - most} more lines")
    lines = "1 line" if len(places) == 1 else f"{len(places)} lines"
    return "\n".join([*map(_printable, said), "", f"There is something wrong on {lines}, in {where}."])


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
    except Exception as error:  # (Python would end with 1, as if something had been found)
        print(_printable(f"redlyne: {error!r}"), file=sys.stderr)
        status = 2
    sys.exit(status)
