"""
The server for AI assistants, `redlyne --mcp`: how it speaks, and what its tools check and say.

    pytest tests/test_mcp_server.py
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from launch_tool import mcp_server  # noqa: E402  (the package is called `redlyne` when it is installed)

OLD = "import yaml\na = yaml.load(x)\n"
GIT = ["git", "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"]
PROTOCOL = "io.modelcontextprotocol/"
META = {PROTOCOL + "protocolVersion": "2026-07-28", PROTOCOL + "clientCapabilities": {}}


def talk(*messages) -> list:
    """What the server writes after some messages. A text or bytes are sent as they are."""
    lines = [m if isinstance(m, bytes) else m.encode() if isinstance(m, str) else json.dumps(m).encode() for m in messages]
    outgoing = io.BytesIO()
    mcp_server.serve(io.BytesIO(b"\n".join(lines)), outgoing)
    written = outgoing.getvalue()
    assert not written or written.endswith(b"\n")
    return [json.loads(line) for line in written.splitlines()]


def request(method: str, number=1, meta=None, **params) -> dict:
    params = {**params, **({"_meta": meta} if meta else {})}
    return {"jsonrpc": "2.0", "id": number, "method": method, **({"params": params} if params else {})}


def ask(name: str, **arguments) -> tuple[str, bool]:
    """What a tool says, and whether it is an error."""
    [answer] = talk(request("tools/call", name=name, arguments=arguments))
    [content] = answer["result"]["content"]
    assert content["type"] == "text"
    return content["text"], answer["result"]["isError"]


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """A folder that isn't the current one, as is usual for a server."""
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        monkeypatch.delenv(name)
    (tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(tmp_path / "elsewhere")
    folder = tmp_path / "project"
    folder.mkdir()
    return folder.resolve()


def git(folder: Path, *args: str) -> None:
    subprocess.run([*GIT, *args], cwd=folder, check=True, capture_output=True)


@pytest.fixture
def repository(folder):
    """A Git repository with an old problem that is committed in app.py."""
    git(folder, "init", "-q", "-b", "main")
    (folder / "app.py").write_text(OLD)
    git(folder, "add", "-A")
    git(folder, "commit", "-q", "-m", "test")
    return folder


# ---------------------------------------------------------------------------
# The protocol
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("wanted, given", [
    ("2025-11-25", "2025-11-25"), ("2025-06-18", "2025-06-18"), ("2025-03-26", "2025-03-26"), ("2024-11-05", "2024-11-05"),
    ("2030-01-01", "2025-11-25"), (None, "2025-11-25"), (["x"], "2025-11-25"),
])
def test_an_assistant_that_starts_with_initialize(wanted, given):
    start = request("initialize", 0, protocolVersion=wanted, capabilities={}, clientInfo={"name": "test", "version": "1"})
    first, tools, ping = talk(start, {"jsonrpc": "2.0", "method": "notifications/initialized"}, request("tools/list"), request("ping", "p"))
    assert (first["id"], first["result"]["protocolVersion"]) == (0, given)
    assert first["result"]["capabilities"] == {"tools": {}}
    assert first["result"]["serverInfo"]["name"] == "redlyne"
    assert "check_files" in first["result"]["instructions"]
    assert list(tools["result"]) == ["tools"], "what came later isn't for these versions"
    assert ping == {"jsonrpc": "2.0", "id": "p", "result": {}}


def test_an_assistant_that_says_its_version_every_time():
    found, tools, called = talk(
        request("server/discover", "a", META), request("tools/list", "b", META),
        request("tools/call", "c", META, name="check_code", arguments={"code": OLD}),
    )
    assert found["result"]["supportedVersions"] == ["2026-07-28"]
    assert "check_files" in found["result"]["instructions"]
    for answer in (found, tools, called):
        assert answer["result"]["resultType"] == "complete"
        assert answer["result"]["_meta"][PROTOCOL + "serverInfo"]["name"] == "redlyne"
    for answer in (found, tools):
        assert (answer["result"]["ttlMs"] > 0, answer["result"]["cacheScope"]) == (True, "public")
    assert "ttlMs" not in called["result"]
    assert [answer["id"] for answer in (found, tools, called)] == ["a", "b", "c"]


def test_a_version_that_it_does_not_know():
    [answer] = talk(request("tools/list", 1, {**META, PROTOCOL + "protocolVersion": "2030-01-01"}))
    assert answer["error"]["code"] == -32022
    assert answer["error"]["data"] == {"supported": ["2026-07-28"], "requested": "2030-01-01"}


@pytest.mark.parametrize("message, code", [
    ("this is no JSON", -32700),
    ("[" * 100_000, -32700),
    (b"\xff\xfe", -32700),
    ("[]", -32600),
    ("3", -32600),
    ({"jsonrpc": "2.0", "id": None, "method": "ping"}, -32600),
    ({"jsonrpc": "2.0", "id": True, "method": "ping"}, -32600),
    ({"jsonrpc": "2.0", "id": 1, "method": 5}, -32600),
    ({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": [1]}, -32602),
    (request("ping", 1, {"_meta": 1}) | {"params": {"_meta": "x"}}, -32602),
    (request("no/such"), -32601),
    (request("resources/list"), -32601),
    (request("initialize", 1, META), -32601),
    (request("server/discover"), -32602),
    (request("tools/list", 1, {PROTOCOL + "protocolVersion": "2026-07-28"}), -32602),
    (request("tools/call", name="no_such"), -32602),
    (request("tools/call", name=["check_code"]), -32602),
    (request("tools/call"), -32602),
])
def test_what_is_wrong_is_refused_and_the_next_request_is_answered(message, code):
    refused, answered = talk(message, request("ping", 7))
    assert refused["error"]["code"] == code
    assert refused.get("id", 1) == 1
    assert answered == {"jsonrpc": "2.0", "id": 7, "result": {}}


def test_what_wants_no_answer_gets_none():
    assert talk(
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}},
        {"jsonrpc": "2.0", "method": "no/such"}, {"jsonrpc": "2.0", "id": 3, "result": {}}, "", "  ",
    ) == []


def test_more_than_one_request_on_a_line():
    [answers] = talk([request("ping", 1), {"jsonrpc": "2.0", "method": "notifications/x"}, request("ping", 2)])
    assert [answer["id"] for answer in answers] == [1, 2]
    assert talk([{"jsonrpc": "2.0", "method": "notifications/x"}]) == []


def test_who_waits_for_news_is_told_that_there_will_be_none():
    [told] = talk(request("subscriptions/listen", 4, META, notifications={"toolsListChanged": True}))
    assert told["method"] == "notifications/subscriptions/acknowledged" and "id" not in told
    assert told["params"] == {"_meta": {PROTOCOL + "subscriptionId": 4}, "notifications": {}}


def test_a_failure_does_not_end_it(monkeypatch, capsys):
    monkeypatch.setattr(mcp_server, "_check_code", lambda given: 1 / 0)
    failed, answered = talk(request("tools/call", name="check_code", arguments={"code": "x"}), request("ping", 2))
    assert (failed["error"]["code"], answered["id"]) == (-32603, 2)
    assert "ZeroDivisionError" in capsys.readouterr().err


def test_nothing_else_goes_where_the_messages_go(monkeypatch, capsys):
    monkeypatch.setattr(mcp_server, "_check_code", lambda given: (print("something"), ("told", False))[1])
    assert ask("check_code", code="x") == ("told", False)
    assert tuple(capsys.readouterr()) == ("", "something\n")


def test_what_the_tools_say_about_themselves():
    tools = talk(request("tools/list"))[0]["result"]["tools"]
    assert [tool["name"] for tool in tools] == ["check_files", "check_code"]
    for tool in tools:
        schema = tool["inputSchema"]
        assert (schema["type"], schema["additionalProperties"]) == ("object", False)
        assert set(schema["required"]) <= set(schema["properties"])
        assert all(about["description"] for about in schema["properties"].values())
        assert tool["annotations"] == {"readOnlyHint": True, "openWorldHint": False}


# ---------------------------------------------------------------------------
# check_code
# ---------------------------------------------------------------------------

def test_a_piece_of_code():
    text, is_error = ask("check_code", code="import yaml\r\na = yaml.load(x)\r\n")
    assert not is_error
    assert text.startswith("line 2: a = yaml.load(x)\n  CWE-502: ")
    assert text.endswith("\n\nThere is something wrong on 1 line, in this code.")
    assert ask("check_code", code="    return os.system('ls ' + request.args['d'])\n  )")[0].startswith("line 1: ")
    for code in ("print(1)", "a = '\ud800'"):
        text, is_error = ask("check_code", code=code)
        assert not is_error and text.startswith("Nothing found in this code. ") and "doesn't mean that the code is secure" in text


def test_a_secret_is_not_repeated():
    text, _ = ask("check_code", code="a = 1\npassword = 'Tr0ub4dor&3'\nb = eval(y)\n")
    assert "Tr0ub4dor" not in text
    assert "line 2: (there is a secret on this line)\n  CWE-798" in text
    assert "line 3: b = eval(y)" in text


def test_without_advice_the_assistant_is_asked_to_rewrite_the_code():
    sends = "from flask import request, send_file\ndef get():\n    return send_file('reports/' + request.args['name'])\n"
    text, is_error = ask("check_code", code=sends + "def tell(log, password):\n    log.info('%s', password)\n")
    found, asked = text.split("Redlyne can't tell how to correct these.")
    assert "There is something wrong on 2 lines" in found and not is_error
    assert "  CWE-22: whatever the name is" in asked and "  CWE-532: passwords, tokens and cookies" in asked
    assert "If the weakness is there, rewrite the code" in asked and "If it isn't there" in asked


def test_what_has_advice_is_not_asked_twice():
    text, _ = ask("check_code", code="import yaml\na = yaml.load(x)\n")
    assert "safe_load" in text and "must be true" not in text
    text, _ = ask("check_code", code="import yaml\na = yaml.load(x)\ndef tell(log, password):\n    log.info('%s', password)\n")
    assert text.count("  CWE-") == 3 and "CWE-502: " not in text.split("must be true")[1]


def test_every_weakness_without_advice_says_what_must_be_true():
    wanted = set()
    for file in (REPO_ROOT / "launch_tool" / "rules").glob("*.json"):
        for rule in json.loads(file.read_text(encoding="utf-8")):
            if rule.get("id") and not any(each.get("comment") for each in rule.get("remediation", [])):
                wanted.update(f"CWE-{int(cwe.partition('-')[2])}" for cwe in rule["cwe"])
    assert set(mcp_server._GOALS) == wanted


def test_an_answer_is_never_too_long():
    text, _ = ask("check_code", code="a = eval(y)\n" * 120)
    assert text.count("a = eval(y)") == mcp_server._MOST_LINES
    assert ".. and 70 more lines\n\nThere is something wrong on 120 lines, in this code." in text


@pytest.mark.parametrize("name, arguments, said", [
    ("check_code", {}, "`code` must be"),
    ("check_code", {"code": " \n"}, "`code` must be"),
    ("check_code", {"code": 5}, "`code` must be"),
    ("check_code", {"code": "x", "language": "python"}, "no argument `language`"),
    ("check_files", {}, "`paths` must be"),
    ("check_files", {"paths": []}, "`paths` must be"),
    ("check_files", {"paths": [1]}, "`paths` must be"),
    ("check_files", {"paths": ["a.py"], "since": ""}, "`since` must be"),
    ("check_files", {"paths": ["a.py"], "all_lines": "yes"}, "`all_lines` must be"),
    ("check_files", {"paths": ["a.py"], "all_lines": True, "since": "main"}, "only one"),
])
def test_wrong_arguments_are_explained_to_the_assistant(name, arguments, said):
    text, is_error = ask(name, **arguments)
    assert is_error and text.startswith("Nothing was checked: ") and said in text


# ---------------------------------------------------------------------------
# check_files
# ---------------------------------------------------------------------------

def test_only_what_is_new(repository):
    path = repository / "app.py"
    text, is_error = ask("check_files", paths=[str(path)])
    assert not is_error and text.startswith("There are no new lines of Python since the last commit.")
    path.write_text(OLD + "b = eval(y)\n")
    (repository / "new.py").write_text("c = eval(z)\n")
    text, is_error = ask("check_files", paths=[str(path)])
    assert not is_error
    assert text.startswith(f"{path}:3: b = eval(y)\n") and "yaml" not in text
    assert text.endswith("There is something wrong on 1 line, in the new lines of 1 file.")
    for paths in ([str(repository)], [str(path), str(repository)], str(repository)):
        text, _ = ask("check_files", paths=paths)
        assert f"{path}:3: " in text and f"{repository / 'new.py'}:1: " in text
        assert text.endswith("There is something wrong on 2 lines, in the new lines of 2 files.")


def test_what_is_already_committed(repository):
    git(repository, "checkout", "-q", "-b", "mine")
    (repository / "app.py").write_text(OLD + "b = eval(y)\n")
    git(repository, "commit", "-q", "-a", "-m", "mine")
    assert "needs `since`" in ask("check_files", paths=[str(repository)])[0]
    for since in ("main", "HEAD~1"):
        text, _ = ask("check_files", paths=[str(repository)], since=since)
        assert "app.py:3: " in text and "app.py:2: " not in text
    assert ask("check_files", paths=[str(repository)], since="HEAD") == ("There are no new lines of Python since HEAD.", False)
    text, is_error = ask("check_files", paths=[str(repository / "app.py")], since="--output=x")
    assert is_error and "knows no commit or branch" in text


def test_all_the_lines(repository):
    path = repository / "app.py"
    text, is_error = ask("check_files", paths=[str(path)], all_lines=True)
    assert not is_error and text.startswith(f"{path}:2: a = yaml.load(x)")
    assert text.endswith("in 1 file.")
    text, is_error = ask("check_files", paths=[str(repository)], all_lines=True)
    assert is_error and "is a folder" in text


def test_where_git_cannot_tell_all_of_a_file_is_checked_and_that_is_said(folder):
    path = folder / "app.py"
    path.write_text(OLD)
    text, is_error = ask("check_files", paths=[str(path)])
    assert not is_error and f"{path}:2: " in text
    assert text.splitlines()[-1].startswith(f"{path}: all of it was checked, because Git can't tell what is new")
    assert ask("check_files", paths=[str(folder)])[1], "a folder isn't read as a whole"
    assert ask("check_files", paths=[str(path)], since="main")[1]
    git(folder, "init", "-q")
    (folder / ".gitignore").write_text("app.py\n")
    text, is_error = ask("check_files", paths=[str(path)])
    assert not is_error and f"{path}:2: " in text and "Git ignores it" in text


def test_what_cannot_be_checked(repository):
    (repository / "key.txt").write_text("password = 'Tr0ub4dor&3'\n")
    (repository / "one.ipynb").write_text("{}")
    for name, said in [("no.py", "no such file"), ("key.txt", "isn't a Python file"), ("one.ipynb", "notebook"), ("a\0.py", "no such file")]:
        for more in ({}, {"all_lines": True}):
            text, is_error = ask("check_files", paths=[str(repository / name)], **more)
            assert is_error and said in text and "Tr0ub4dor" not in text
    (repository / "app.py").write_text(OLD + "b = eval(y)\n")
    text, is_error = ask("check_files", paths=[str(repository / "no.py"), str(repository / "app.py")])
    assert not is_error and "app.py:3: " in text and "no.py: there is no such file" in text
    git(repository, "checkout", "-q", "app.py")
    text, is_error = ask("check_files", paths=[str(repository / "no.py"), str(repository / "app.py")])
    assert not is_error and "no new lines" in text and "no.py: there is no such file" in text


def test_it_stops_before_the_assistant_does(repository, monkeypatch):
    monkeypatch.setattr(mcp_server, "_MOST_SECONDS", -1)
    (repository / "app.py").write_text(OLD + "b = eval(y)\n")
    text, _ = ask("check_files", paths=[str(repository)])
    assert "wasn't checked" in text and "no new lines" not in text and "Nothing found" not in text


def test_what_is_too_long_is_not_checked(repository, monkeypatch):
    monkeypatch.setattr(mcp_server, "_MOST_TEXT", 100)
    (repository / "app.py").write_text("b = eval(y)\n" * 20)
    (repository / "new.py").write_text("c = eval(z)\n")
    text, is_error = ask("check_files", paths=[str(repository)])
    assert not is_error and "new.py:1: " in text and "app.py: is too long" in text and "1 file.\n" in text
    assert ask("check_code", code="b = eval(y)\n" * 20) == ("The code is too long to be checked while you wait", True)


def test_it_changes_no_file(repository):
    (repository / "app.py").write_text(OLD + "b = eval(y)\n")

    def state():
        return {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in repository.rglob("*") if path.is_file()}
    before = state()
    ask("check_files", paths=[str(repository)])
    ask("check_files", paths=[str(repository / "app.py")], all_lines=True)
    assert state() == before


# ---------------------------------------------------------------------------
# The program, as an assistant starts it
# ---------------------------------------------------------------------------

def test_the_program(tmp_path):
    (tmp_path / "json.py").write_text("raise SystemExit('this is the code to check')")

    def start(*args):
        return subprocess.Popen(
            [sys.executable, "-m", "launch_tool", "--mcp", *args], cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    with start() as server:  # it answers at once, without waiting for the end
        for number in (1, 2):
            code = f"b{number} = eval(y)  # caffè"
            server.stdin.write(json.dumps(request("tools/call", number, name="check_code", arguments={"code": code})).encode() + b"\n")
            server.stdin.flush()
            line = server.stdout.readline()
            assert line.endswith(b"}\n") and not line.endswith(b"\r\n")
            assert code in json.loads(line)["result"]["content"][0]["text"]
        out, err = server.communicate(timeout=20)
    assert (server.returncode, out, err) == (0, b"", b"")
    with start("app.py") as server:
        assert b"--mcp goes alone" in server.communicate(timeout=20)[1]
    assert server.returncode == 2
