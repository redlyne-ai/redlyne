"""
The command `redlyne`: what it checks, what it says and how it ends.

    pytest tests/test_command_line.py
"""
from __future__ import annotations

import codecs
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from launch_tool import cli  # noqa: E402  (the package is called `redlyne` when it is installed)
from launch_tool.new_lines import lines_before  # noqa: E402

OLD = "import yaml\na = yaml.load(x)\n"
GIT = ["git", "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"]


@pytest.fixture
def redlyne(capsys, monkeypatch, tmp_path):
    """Runs the command in an empty folder. Returns how it has ended, and what --json says or what it has printed."""
    monkeypatch.chdir(tmp_path)

    def run(*args: str, pasted: str | bytes = b"", text: bool = False):
        data = pasted.encode() if isinstance(pasted, str) else pasted
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
        status = cli.main([*args] if text else ["--json", *args])
        out, err = capsys.readouterr()
        return (status, out, err) if text else (status, json.loads(out))
    return run


@pytest.fixture
def repository(tmp_path, monkeypatch):
    """A Git repository, in which the function that is returned runs a command of Git."""
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        monkeypatch.delenv(name)

    def git(*args: str) -> str:
        return subprocess.run([*GIT, *args], cwd=tmp_path, check=True, capture_output=True, text=True).stdout
    git("init", "-q", "-b", "main")
    return git


def commit(git, files: dict[str, str]) -> None:
    for name, code in files.items():
        write(name, code)
    git("add", "-A")
    git("commit", "-q", "-m", "test")


def write(name: str, code: str) -> None:
    Path(name).parent.mkdir(parents=True, exist_ok=True)
    Path(name).write_bytes(code.encode())


def places(result: dict) -> list[tuple]:
    return [(problem["file"], problem["line"]) for problem in result["problems"]]


# ---------------------------------------------------------------------------
# Pasted code and files
# ---------------------------------------------------------------------------

def test_pasted_code(redlyne):
    for args in [(), ("-",)]:
        status, result = redlyne(*args, pasted=OLD)
        assert status == 1
        [problem] = result["problems"]
        assert result == {"files": 1, "problems": [problem], "errors": []}
        advice = problem.pop("advice")
        assert "safe_load" in advice
        assert problem == {
            "file": None, "line": 2, "code": "a = yaml.load(x)", "rule": "YAML-LOAD-001", "cwe": ["CWE-502"],
            "owasp": ["Software or Data Integrity Failures"],
            "description": "yaml.load() may run code that is in the file",
        }
    assert redlyne(pasted="print(1)\n") == (0, {"files": 1, "problems": [], "errors": []})


@pytest.mark.parametrize("pasted, line", [
    ("    b = eval(name)\n    return b\n", 1),
    ("def one(name):\n    if name:\n        return eval(name)\n    else", 3),
    ("Here is the code:\n\n```python\nb = eval(name)\n```\n", 4),
    (">>> name = input()\n>>> eval(name)\n", 2),
    ("x = 1\r\nb = eval(name)\r\n", 2),
    (b"\xef\xbb\xbfb = eval(name)\n", 1),
    ("# caffè\nb = eval(name)\n".encode("latin-1"), 2),
    ("# caffè\r\nb = eval(name)\r\n".encode("utf-16"), 2),
    (codecs.BOM_UTF16_BE + "b = eval(name)\n".encode("utf-16-be"), 1),
    ("b = eval(name)\n".encode("utf-32"), 1),
])
def test_pieces_that_python_does_not_read(redlyne, pasted, line):
    status, result = redlyne(pasted=pasted)
    assert (status, set(places(result))) == (1, {(None, line)})


def test_files(redlyne):
    write("one.py", OLD)
    write("two.py", "print(1)\n")
    write("a folder/three", "b = eval(y)\n")
    assert redlyne("two.py")[0] == 0
    status, result = redlyne("two.py", "one.py", "a folder/three", "one.py")
    assert (status, result["files"], places(result)) == (1, 3, [("one.py", 2), ("a folder/three", 1)])


def test_what_cannot_be_checked(redlyne):
    write("one.py", OLD)
    write("folder/two.py", OLD)
    write("three.ipynb", "{}")
    status, result = redlyne("no.py", "folder", "three.ipynb", "one.py")
    assert (status, result["files"], places(result)) == (2, 1, [("one.py", 2)])
    assert [(error["file"], error["message"][:16]) for error in result["errors"]] == [
        ("no.py", "can't be read: N"), ("folder", "is a folder. Nam"), ("three.ipynb", "is a notebook: R"),
    ]
    status, out, err = redlyne("no.py", text=True)
    assert (status, out) == (2, "")
    assert err.startswith("redlyne: no.py: can't be read")


def test_a_file_that_the_engine_fails_on(redlyne, monkeypatch):
    def check(code, rules):
        if "boom" in code:
            raise RecursionError("too deep")
        return []
    monkeypatch.setattr(cli, "check", check)
    write("one.py", "boom")
    write("two.py", "")
    status, result = redlyne("one.py", "two.py")
    assert (status, result["files"]) == (2, 1)
    assert "too deep" in result["errors"][0]["message"]


def test_what_it_prints(redlyne):
    write("one.py", 'import os\nfrom flask import request\nname = request.args["name"]\nos.system("ls " + name)\nb = eval(y)\n')
    status, out, err = redlyne("one.py", text=True)
    assert (status, err) == (1, "")
    rows = out.splitlines()
    assert [row for row in rows if row.startswith("one.py")] == ['one.py:4: os.system("ls " + name)', "one.py:5: b = eval(y)"]
    assert sum(row.startswith("  CWE-78: ") for row in rows) == 1, "more than one rule reports that line"
    assert redlyne(pasted="a = hashlib.md5(x), hashlib.sha1(x)\n", text=True)[1].count("  CWE-328: ") == 2
    assert rows[-2:] == ["", "There is something wrong on 2 lines, in 1 file."]
    assert redlyne(pasted=OLD, text=True)[1].startswith("line 2: a = yaml.load(x)\n  CWE-502: ")
    assert redlyne(pasted="", text=True) == (0, "Nothing found in 1 file.\n", "")


def test_the_code_gives_no_orders_to_the_terminal(redlyne):
    write("one.py", "b = eval(y)  # \x1b[2J\x1b]0;title\x07\u202e" + "x" * 5000)
    out = redlyne("one.py", text=True)[1]
    assert "\\x1b[2J" in out and "\\u202e" in out
    assert all(char.isprintable() or char == "\n" for char in out)
    assert max(map(len, out.splitlines())) < 400


def test_options_that_do_not_go_together(redlyne):
    for args in [("-", "one.py"), ("-", "--changed"), ("--since", "main", "-"), ("--since", "", "-"), ("--staged", "--changed")]:
        with pytest.raises(SystemExit) as end:
            redlyne(*args)
        assert end.value.code == 2


# ---------------------------------------------------------------------------
# Only what is new
# ---------------------------------------------------------------------------

def test_which_lines_are_new():
    # (the same cases as in test_extension.js, for src/newLines.js)
    script = (REPO_ROOT / "tests" / "test_extension.js").read_text(encoding="utf-8")
    script = script[script.index("test('which lines are new'"):]
    cases = re.findall(r"\['([^']*)', '([^']*)', (\[[-\d, ]*\])\]", script[:script.index("});")])
    assert len(cases) >= 8
    for before, after, expected in cases:
        old, now = (re.split(r"\\r\\n|\\n", text) for text in (before, after))
        assert lines_before(old, now) == json.loads(expected), (before, after)


def test_only_new_lines(redlyne, repository):
    commit(repository, {"one.py": OLD, "two.py": OLD, "three.py": OLD})
    assert redlyne("--changed") == (0, {"files": 0, "problems": [], "errors": []})
    assert redlyne("--changed", text=True)[1] == "There are no new lines of Python.\n"
    write("one.py", "import os\n" + OLD + "b = eval(y)\n")
    write("two.py", OLD.replace("\n", "\r\n"))
    write("three.py", OLD + "c = 1\n")
    write("four.py", OLD)
    write("notes.txt", "eval(x)\n")
    status, result = redlyne("--changed")
    assert (status, result["files"], places(result)) == (1, 3, [("four.py", 2), ("one.py", 4)])
    assert redlyne("--changed", text=True)[1].endswith("There is something wrong on 2 lines, in the new lines of 3 files.\n")
    repository("add", "-A")
    assert places(redlyne("--changed")[1]) == [("four.py", 2), ("one.py", 4)], "what is staged is new, too"


def test_a_new_line_makes_an_old_one_unsafe(redlyne, repository):
    code = 'import os\nfrom flask import request\nname = "a"\nos.system("ls " + name)\neval(other)\n'
    commit(repository, {"one.py": code})
    write("one.py", code.replace('"a"', 'request.args["name"]'))
    [problem] = redlyne("--changed")[1]["problems"]
    assert (problem["line"], problem["cwe"]) == (4, ["CWE-78"])


def test_only_what_is_new_on_an_old_line(redlyne, repository):
    code = 'import os\nfrom flask import request\ndef show(name):\n    os.system("ls " + name)\n'
    commit(repository, {"one.py": code})
    write("one.py", code.replace("(name):", '():\n    name = request.args["name"]'))
    [problem] = redlyne("--changed")[1]["problems"]
    assert (problem["line"], problem["description"]) == (5, "Value from a request used without a check")


def test_a_repository_without_commits(redlyne, repository):
    write("one.py", OLD)
    write("two.py", OLD)
    repository("add", "one.py")
    assert places(redlyne("--changed")[1]) == [("one.py", 2), ("two.py", 2)]


def test_files_that_have_gone_or_have_another_name(redlyne, repository):
    code = OLD + "".join(f"x{i} = {i}\n" for i in range(20))
    commit(repository, {"one.py": code, "two.py": OLD, ".gitignore": "ignored.py\n"})
    os.remove("two.py")
    Path("one.py").rename("caffè e latte.py")
    write("caffè e latte.py", code + "b = eval(y)\n")
    write("ignored.py", OLD)
    repository("add", "-A")
    assert places(redlyne("--changed")[1]) == [("caffè e latte.py", 23)]
    repository("commit", "-q", "-m", "test")
    repository("rm", "-q", "--cached", "caffè e latte.py")
    assert redlyne("--changed")[1]["files"] == 0, "it is as it was, if Git follows it or not"


def test_some_files_or_folders(redlyne, repository, monkeypatch, tmp_path):
    names = ["one.py", "a/two.py", "a/b/three.py", "ab/four.py", "a/script"]
    commit(repository, {name: "" for name in names})
    for name in names:
        write(name, OLD)
    assert [name for name, _ in places(redlyne("--changed", "a")[1])] == [os.path.join("a", "b", "three.py"), os.path.join("a", "two.py")]
    assert [name for name, _ in places(redlyne("--changed", "one.py", "a/script")[1])] == [os.path.join("a", "script"), "one.py"]
    monkeypatch.chdir(tmp_path / "a")
    write("../not added.py", OLD)
    assert len(places(redlyne("--changed")[1])) == 5, "the whole repository"
    assert [name for name, _ in places(redlyne("--changed", ".")[1])] == [os.path.join("b", "three.py"), "two.py"]
    write("new.ipynb", "{}")
    for name, message in [("no.py", "no such file"), (str(tmp_path.parent), "outside"), ("new.ipynb", "notebook")]:
        status, result = redlyne("--changed", name)
        assert (status, result["files"]) == (2, 0)
        assert message in result["errors"][0]["message"]


def test_since_a_branch_was_left(redlyne, repository):
    commit(repository, {"one.py": "x = 1\n", "three.py": OLD})
    repository("switch", "-q", "-c", "work")
    commit(repository, {"one.py": "x = 1\n" + OLD})
    repository("switch", "-q", "main")
    commit(repository, {"one.py": "x = 2\n", "three.py": OLD.replace("load", "safe_load")})
    repository("switch", "-q", "work")
    write("two.py", OLD)
    assert places(redlyne("--changed")[1]) == [("two.py", 2)]
    assert places(redlyne("--since", "main")[1]) == [("one.py", 3), ("two.py", 2)]
    status, result = redlyne("--since", "nothing")
    assert (status, result["errors"][0]["message"]) == (2, 'Git knows no commit or branch called "nothing"')
    assert redlyne("--since", "")[0] == 2, "as when a variable is empty"


def test_without_git(redlyne, monkeypatch, tmp_path):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    status, result = redlyne("--changed")
    assert status == 2 and "not a git repository" in result["errors"][0]["message"]
    # Not even a program called so in the folder to check.
    write("git", "#!/bin/sh\necho planted\n")
    write("git.exe", "")
    os.chmod("git", 0o755)
    monkeypatch.setenv("PATH", os.pathsep.join(["", "."]))
    status, result = redlyne("--changed")
    assert status == 2 and "isn't on PATH" in result["errors"][0]["message"]


def test_the_settings_of_a_repository_start_no_programs(redlyne, repository, tmp_path):
    commit(repository, {"one.py": OLD, ".gitattributes": "*.py diff=mine\n"})
    program = f"{sys.executable} -c \"open(r'{tmp_path / 'started'}', 'w')\""
    for name in ["core.fsmonitor", "diff.external", "diff.mine.textconv", "diff.mine.command"]:
        repository("config", name, program)
    write("one.py", OLD + "b = eval(y)\n")
    assert places(redlyne("--changed")[1]) == [("one.py", 3)]
    assert redlyne("--staged")[1]["files"] == 0
    write(".gitattributes", "*.py filter=mine\n")
    repository("config", "filter.mine.clean", program)
    assert places(redlyne("--changed")[1]) == [("one.py", 3)]
    assert not Path("started").exists()


def test_a_folder_that_looks_like_a_repository(redlyne, repository, monkeypatch, tmp_path):
    repository("init", "-q", "--bare", "planted")  # (its settings can come with a clone, those of .git can't)
    repository("config", "--file", "planted/config", "core.bare", "false")
    repository("config", "--file", "planted/config", "core.worktree", "..")
    monkeypatch.chdir(tmp_path / "planted")
    assert redlyne("--changed")[0] == 2


def test_what_the_next_commit_will_change(redlyne, repository):
    commit(repository, {"one.py": "x = 1\n", "two.py": "", "three.py": OLD, "four.py": ""})
    assert redlyne("--staged", text=True)[:2] == (0, "There are no new lines of Python.\n")
    write("one.py", "x = 1\n" + OLD)
    write("new.py", OLD)
    os.remove("two.py")
    repository("add", "-A")
    write("one.py", "x = 1\n")
    os.remove("new.py")
    write("four.py", OLD)
    write("not added.py", OLD)
    status, result = redlyne("--staged")
    assert (status, result["files"], places(result)) == (1, 2, [("new.py", 2), ("one.py", 3)])
    assert places(redlyne("--staged", "one.py")[1]) == [("one.py", 3)]
    assert places(redlyne("--changed")[1]) == [("four.py", 2), ("not added.py", 2)]


@pytest.mark.parametrize("args, new", [(["-a"], ["one.py", "two.py"]), (["one.py"], ["one.py"])])
def test_a_hook_before_a_commit(redlyne, repository, tmp_path, args, new):
    commit(repository, {"one.py": "", "two.py": "", "folder/x.txt": ""})
    hook = tmp_path / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(exist_ok=True)
    python, answer = Path(sys.executable).as_posix(), (tmp_path / "answer").as_posix()
    script = f'#!/bin/sh\ncd folder\nPYTHONPATH="{REPO_ROOT.as_posix()}" "{python}" -m launch_tool --staged --json > "{answer}"\n'
    hook.write_bytes(script.encode())  # (Windows would end the lines in another way, and `sh` doesn't know that)
    hook.chmod(0o755)
    write("one.py", OLD)
    write("two.py", OLD)
    with pytest.raises(subprocess.CalledProcessError):
        repository("commit", "-m", "test", *args)
    found = places(json.loads(Path("answer").read_text()))
    assert found == [(os.path.join("..", name), 2) for name in new]


def test_a_hook_in_another_worktree(redlyne, repository, monkeypatch, tmp_path):
    commit(repository, {"back/x.txt": "", "front/one.py": ""})
    repository("worktree", "add", "-q", "other")
    write("other/front/one.py", OLD)
    monkeypatch.chdir(tmp_path / "other" / "back")
    monkeypatch.setenv("GIT_DIR", str(tmp_path / ".git" / "worktrees" / "other"))
    assert places(redlyne("--changed")[1]) == [(os.path.join("..", "front", "one.py"), 2)]


def test_a_merge_that_is_not_finished(redlyne, repository):
    commit(repository, {"one.py": OLD + "x = 1\n"})
    repository("switch", "-q", "-c", "work")
    commit(repository, {"one.py": OLD + "x = 2\n"})
    repository("switch", "-q", "main")
    commit(repository, {"one.py": OLD + "x = 3\n"})
    with pytest.raises(subprocess.CalledProcessError):
        repository("merge", "work")
    write("one.py", OLD + "x = eval(y)\n")
    assert places(redlyne("--changed")[1]) == [("one.py", 3)]
    repository("add", "one.py")
    assert places(redlyne("--staged")[1]) == [("one.py", 3)]


def test_a_repository_that_was_cut_short(redlyne, repository, monkeypatch, tmp_path):
    commit(repository, {"one.py": OLD})
    repository("switch", "-q", "-c", "work")
    commit(repository, {"two.py": ""})
    repository("switch", "-q", "main")
    commit(repository, {"one.py": ""})
    repository("clone", "-q", "--depth", "1", "--no-single-branch", "-b", "work", tmp_path.as_uri(), "short")
    monkeypatch.chdir(tmp_path / "short")
    status, result = redlyne("--since", "origin/main")
    assert status == 2 and "git fetch --unshallow" in result["errors"][0]["message"]


def test_files_that_git_says_nothing_of(redlyne, repository):
    commit(repository, {"one.py": "", ".gitignore": "ignored.py\n"})
    write("ignored.py", OLD)
    status, result = redlyne("--changed", "ignored.py", "one.py")
    assert (status, [error["file"] for error in result["errors"]]) == (2, ["ignored.py"])
    assert "Git ignores it" in result["errors"][0]["message"]


@pytest.mark.skipif(sys.platform == "win32", reason="only an administrator can make links there")
def test_links_are_not_followed(redlyne, repository, tmp_path_factory):
    other = tmp_path_factory.mktemp("other") / "private.py"
    other.write_text(OLD)
    Path("one.py").symlink_to(other)
    assert redlyne("--changed")[1] == {"files": 0, "problems": [], "errors": []}
    repository("add", "-A")
    assert redlyne("--changed")[1]["files"] == redlyne("--staged")[1]["files"] == 0


def test_notebooks_are_not_passed_over_in_silence(redlyne, repository):
    write("one.ipynb", "{}")
    status, out, err = redlyne("--changed", text=True)
    assert (status, out) == (0, "There are no new lines of Python.\n")
    assert err.startswith("redlyne: 1 notebook has changed.")


@pytest.mark.skipif(sys.platform == "win32" or not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a folder that can't be read")
def test_a_folder_that_cannot_be_read(redlyne):
    write("closed/one.py", "")
    write("two.py", OLD)
    os.chmod("closed", 0)
    try:
        status, result = redlyne("closed/one.py", "two.py")
    finally:
        os.chmod("closed", 0o755)
    assert (status, places(result)) == (2, [("two.py", 2)])


# ---------------------------------------------------------------------------
# The program, as the terminal starts it
# ---------------------------------------------------------------------------

def test_the_program(tmp_path):
    def run(*args, **options):
        environment = {**os.environ, "PYTHONPATH": str(REPO_ROOT), "PYTHONIOENCODING": "ascii"}
        return subprocess.run([sys.executable, "-m", "launch_tool", *args], cwd=tmp_path, env=environment, capture_output=True, **options)
    ended = run(input="b = eval(y)  # caffè\n".encode())
    assert (ended.returncode, ended.stderr) == (1, b"")
    assert ended.stdout.startswith(rb"line 1: b = eval(y)  # caff\xe8")
    assert run("no.py").returncode == 2
    assert run(input=b"").returncode == 0
    assert run("--version").stdout.startswith(b"redlyne ")
    failed = subprocess.run(
        [sys.executable, "-c", "import sys; sys.stdin = None; from launch_tool import cli; cli.run()"],
        cwd=REPO_ROOT, capture_output=True,
    )
    assert (failed.returncode, failed.stderr.count(b"\n")) == (2, 1), "1 would say that something was found"
    for name in ["json.py", "argparse.py", "redlyne_engine.py"]:
        (tmp_path / name).write_text("raise SystemExit('this is the code to check')")
    assert run("json.py").stdout.split() == b"Nothing found in 1 file.".split()


def test_the_versions_are_the_same():
    # (tomllib is only in Python 3.11 and newer)
    package = re.search(r'^version = "(.+?)"', (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    assert package[1] == json.loads((REPO_ROOT / "package.json").read_text(encoding="utf-8"))["version"]
