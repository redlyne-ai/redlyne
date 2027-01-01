"""
Redlyne for AI assistants: `redlyne --mcp` is a server for the Model Context
Protocol (MCP), to which an assistant gives the code that it has just written.

The assistant starts it and talks to it over stdin and stdout, a JSON message on
each line. It opens no connection, changes no file and runs none of the code.

Since the version 2026-07-28 of the protocol every request says which one it
speaks. Before, a request called `initialize` did it once for all of them. Many
assistants still do that, so both ways work.
https://modelcontextprotocol.io/specification/2026-07-28
"""
from __future__ import annotations

import contextlib
import json
import os
import sys
import time
from functools import lru_cache
from pathlib import Path
from typing import Any, BinaryIO, NamedTuple, Optional

from .cli import _NOTEBOOK, _PYTHON, _Problem, _Source, _changed, _files, _problems_in, _report, _top, _version
from .redlyne_engine import _Regex, decode, load_rules

_VERSION = "2026-07-28"
_VERSIONS_BEFORE = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
_META = "io.modelcontextprotocol/"
_MOST_LINES = 50  # that one answer tells: an assistant can read only so much
_MOST_TEXT = 1_000_000  # characters in a file or a piece: they take about 25 seconds
_MOST_SECONDS = 30  # after which no other file is checked: many assistants wait for a minute
# A secret that is written in the code is not for an assistant, which may send what it reads elsewhere.
_SECRETS = {"CWE-259", "CWE-321", "CWE-798"}

# What must be true after the correction, for the weaknesses of the rules that have no advice of their own.
# The assistant finds the way: it knows what the program is for.
_GOALS = {
    "CWE-20": "the value has the form that the code needs, and anything else is refused",
    "CWE-22": "whatever the name is (../, an absolute path, a link), the file stays in the folder that it is meant for",
    "CWE-78": "a value from outside is one argument of a program, in a list and without a shell, and never an option "
               "or the program itself",
    "CWE-79": "what comes from outside is escaped, or cleaned by a library made for that, before it gets into a page",
    "CWE-88": "a value from outside can't be read as an option (--upload-pack), and the address is one of those allowed",
    "CWE-89": "values go to the query as parameters, and the names of tables and columns are taken from a fixed list",
    "CWE-90": "values are escaped for the filter or the name that they get into, by the functions of the LDAP library",
    "CWE-94": "no text from outside is run as code: it is read as data, or chooses among fixed operations",
    "CWE-113": "a value from outside can't add a line to the headers of an answer",
    "CWE-116": "HTML from outside is escaped, or cleaned by a library made for that, and not by a regular expression",
    "CWE-117": "a value from outside can't add a line to the log",
    "CWE-193": "the loop ends at the last item",
    "CWE-208": "secrets are compared in a time that doesn't depend on where they differ",
    "CWE-209": "the answer has a general message, and the details of the error go only to the log",
    "CWE-258": "the login needs a password, which isn't written in the code",
    "CWE-285": "who logs in also has an account that is still good",
    "CWE-287": "a login with an empty password is refused",
    "CWE-295": "the certificate, or the key of the host, is checked, and the connection fails if it isn't right",
    "CWE-297": "the name in the certificate is checked too",
    "CWE-319": "passwords and data travel only over an encrypted connection",
    "CWE-321": "the key comes from outside of the code, without a default in it. The one written here is no longer "
               "secret: tell the user to change it",
    "CWE-326": "the key is long enough: 2048 bits at least for RSA and DSA",
    "CWE-327": "only protocols and ciphers that aren't broken are accepted",
    "CWE-328": "the digest is one without known weaknesses, such as SHA-256",
    "CWE-329": "every message has its own random IV, or the cipher is an authenticated one, such as AES-GCM",
    "CWE-346": "the whole origin is compared with a fixed list of those allowed",
    "CWE-352": "a request that changes something is accepted only with a token that other sites don't have",
    "CWE-377": "the program makes the temporary file by itself, with a name that nobody can take before",
    "CWE-385": "secrets are compared in a time that doesn't depend on where they differ",
    "CWE-406": "the answer isn't larger than the question, or goes only to addresses that have been checked",
    "CWE-409": "the size and the number of the files taken out of an archive have a limit",
    "CWE-414": "all the threads that use the same data take the same lock",
    "CWE-427": "programs, libraries and modules are loaded only from folders that nobody else can write or choose",
    "CWE-434": "the program chooses the name, the folder and the accepted types of an uploaded file",
    "CWE-470": "a value from outside only chooses among fixed classes, functions or modules",
    "CWE-477": "the function is one that Python still has, such as time.perf_counter()",
    "CWE-489": "the debugger and the console are off in the program that others reach",
    "CWE-502": "data from outside is read in a format that can't run code, such as JSON",
    "CWE-506": "the package is no longer used or installed",
    "CWE-521": "the login needs a good password, which isn't written in the code",
    "CWE-532": "passwords, tokens and cookies don't get into the log",
    "CWE-601": "a redirect leads only to this site, or to one of a fixed list",
    "CWE-611": "the parser resolves no external entities and doesn't use the network",
    "CWE-614": "the cookie travels only over HTTPS",
    "CWE-643": "values go to the XPath query as variables, not as a part of its text",
    "CWE-703": "the check is an `if` that raises an error, so that it works with python -O too",
    "CWE-732": "only who needs the file can read it, and only its owner can change it",
    "CWE-776": "entities that grow (billion laughs) are refused, as defusedxml does",
    "CWE-780": "RSA encryption uses OAEP",
    "CWE-798": "the secret comes from outside of the code, without a default in it. The one written here is no longer "
               "secret: tell the user to change it",
    "CWE-829": "the program runs only code that it came with, or that it has checked",
    "CWE-835": "the loop always reaches its end",
    "CWE-862": "the page asks who the user is, and if they may do this, before it changes something",
    "CWE-915": "only the fields named in the code can be set from outside",
    "CWE-918": "the program asks only the hosts of a fixed list, also after a redirect",
    "CWE-941": "the answer goes only to an address that has been checked",
    "CWE-942": "only the sites named in the code may read answers with the cookies of the user",
    "CWE-943": "a value from outside is only a value in the query, and can't bring operators into it",
    "CWE-1004": "the scripts of the page can't read the cookie",
    "CWE-1327": "the server listens only on the networks that need it: 127.0.0.1, if it is for this computer",
    "CWE-1333": "no text, however it is made, keeps the regular expression busy for long",
    "CWE-1385": "a WebSocket is accepted only from the origins of a fixed list",
}

_INSTRUCTIONS = (
    "Redlyne finds security weaknesses in Python code, with fixed rules and on this computer. "
    "After you write or change Python code, check it: with check_files if it is saved in files, "
    "with check_code if it isn't. Correct what is wrong and check again. If a report doesn't apply to this code, "
    "say why to the user, and don't change the code only to silence it. If something is still reported after two "
    "corrections, stop and tell the user."
)

_TOOLS = [
    {
        "name": "check_files",
        "title": "Check Python files",
        "description": (
            "Finds security weaknesses (injection, secrets in the code, unsafe deserialization, weak cryptography, "
            "paths and addresses from outside ..) in Python files that you have just written or changed. "
            "It reports only what is new since the last Git commit, so not the old problems of a file. "
            "For each problem it gives the line, the CWE, what is wrong and how to correct it. "
            "It only reads the files."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array", "items": {"type": "string"}, "minItems": 1,
                    "description": "Absolute paths of .py files, or of folders in a Git repository: "
                                   "in these it checks the files that have changed",
                },
                "since": {
                    "type": "string",
                    "description": "What is new since this commit, or since this branch was left, instead of the last "
                                   "commit. For changes that are already committed: main, or HEAD~1",
                },
                "all_lines": {
                    "type": "boolean", "default": False,
                    "description": "Check all the lines of the files, also the old ones. Not for folders",
                },
            },
            "required": ["paths"],
            "additionalProperties": False,
        },
    },
    {
        "name": "check_code",
        "title": "Check a piece of Python code",
        "description": (
            "Finds the same security weaknesses in a piece of Python code that isn't saved in a file, for instance "
            "before you show it to the user. The piece can be incomplete: without its imports, only a function, "
            "cut in the middle. For code in a file use check_files, so that you don't have to repeat it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"code": {"type": "string", "description": "The Python code, without line numbers"}},
            "required": ["code"],
            "additionalProperties": False,
        },
    },
]
for _tool in _TOOLS:
    _tool["annotations"] = {"readOnlyHint": True, "openWorldHint": False}


class _Refused(Exception):
    """A request that isn't right, with the code that the protocol gives to the reason."""

    def __init__(self, code: int, message: str, **data: Any) -> None:
        super().__init__(message)
        self.error = {"code": code, "message": message, **({"data": data} if data else {})}


# ---------------------------------------------------------------------------
# The protocol
# ---------------------------------------------------------------------------

def serve(incoming: Optional[BinaryIO] = None, outgoing: Optional[BinaryIO] = None) -> None:
    """Answers the requests until there are no more."""
    incoming, outgoing = incoming or sys.stdin.buffer, outgoing or sys.stdout.buffer
    if incoming.isatty():
        print("An AI assistant starts this by itself, and then asks it what to check. Ctrl+C ends it.", file=sys.stderr)
    with contextlib.redirect_stdout(sys.stderr):  # (only messages can go to the other one)
        for line in incoming:
            if line.strip():
                answer = _answer_to(line)
                if answer is not None:
                    outgoing.write(json.dumps(answer).encode() + b"\n")
                    outgoing.flush()


def _answer_to(line: bytes) -> dict | list | None:
    try:
        message = json.loads(line)
    except (ValueError, RecursionError):
        return _response(None, error={"code": -32700, "message": "This isn't JSON"})
    if isinstance(message, list) and message:  # (the version 2025-03-26 lets send more than one)
        return [answer for answer in map(_answer, message) if answer is not None] or None
    return _answer(message)


def _answer(message: Any) -> Optional[dict]:
    """The response to a request. None for a notification, which has no `id` and wants none."""
    number = message.get("id") if isinstance(message, dict) else None
    if isinstance(number, bool) or not isinstance(number, (str, int)):
        number = None
    try:
        if not isinstance(message, dict) or not isinstance(message.get("method", ""), str) or "id" in message and number is None:
            raise _Refused(-32600, "This isn't a request")
        if "id" not in message or "method" not in message:
            return None
        params = message.get("params", {})
        meta = params.get("_meta", {}) if isinstance(params, dict) else None
        if not isinstance(meta, dict):
            raise _Refused(-32602, "`params` and its `_meta` must be objects")
        return _result(message["method"], params, meta, number)
    except _Refused as refused:
        return _response(number, error=refused.error)
    except Exception as error:  # the next requests can still be answered
        print(f"redlyne: {error!r}", file=sys.stderr)
        return _response(number, error={"code": -32603, "message": f"Redlyne has failed: {error!r}"})


def _response(number: str | int | None, **what: Any) -> dict:
    return {"jsonrpc": "2.0", **({} if number is None else {"id": number}), **what}


def _result(method: str, params: dict, meta: dict, number: str | int) -> dict:
    version = meta.get(f"{_META}protocolVersion")
    is_new = version is not None or method == "server/discover"
    if is_new:
        for name, kind in (("protocolVersion", str), ("clientCapabilities", dict)):
            if not isinstance(meta.get(_META + name), kind):
                raise _Refused(-32602, f"`_meta` needs `{_META}{name}`")
        if version != _VERSION:
            raise _Refused(-32022, "Unsupported protocol version", supported=[_VERSION], requested=version)

    about = {"name": "redlyne", "title": "Redlyne", "version": _version()}
    can = {"capabilities": {"tools": {}}, "instructions": _INSTRUCTIONS}
    lasting = {"ttlMs": 3_600_000, "cacheScope": "public"} if is_new else {}
    if method == "tools/call":
        result = _call(params)
    elif method == "tools/list":
        result = {"tools": _TOOLS, **lasting}
    elif method == "server/discover":
        result = {"supportedVersions": [_VERSION], **can, **lasting}
    elif method == "initialize" and not is_new:
        wanted = params.get("protocolVersion")
        known = wanted if wanted in _VERSIONS_BEFORE else _VERSIONS_BEFORE[0]
        result = {"protocolVersion": known, "serverInfo": about, **can}
    elif method == "ping" and not is_new:
        result = {}
    elif method == "subscriptions/listen" and is_new:  # it will hear nothing: the tools are always the same
        its = {"_meta": {f"{_META}subscriptionId": number}, "notifications": {}}
        return {"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged", "params": its}
    else:
        raise _Refused(-32601, f"Method not found: {method}")
    if is_new:
        result = {"resultType": "complete", **result, "_meta": {f"{_META}serverInfo": about}}
    return _response(number, result=result)


# ---------------------------------------------------------------------------
# The tools
# ---------------------------------------------------------------------------

def _call(params: dict) -> dict:
    """What a tool says. An assistant also reads what is wrong with its arguments, and can try again."""
    name, given = params.get("name"), params.get("arguments")
    tool = next((tool for tool in _TOOLS if tool["name"] == name), None)
    if tool is None:
        raise _Refused(-32602, f"Unknown tool: {name}")
    given = {} if given is None else given
    try:
        if not isinstance(given, dict):
            raise _Problem("the arguments must be an object")
        for argument in given:
            if argument not in tool["inputSchema"]["properties"]:
                raise _Problem(f"{name} has no argument `{argument}`")
        text, is_error = (_check_files if name == "check_files" else _check_code)(given)
    except _Problem as problem:
        text, is_error = f"Nothing was checked: {problem}", True
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _check_code(given: dict) -> tuple[str, bool]:
    code = given.get("code")
    if not isinstance(code, str) or not code.strip():
        raise _Problem("`code` must be the text of the code")
    errors: list[dict] = []
    # (through bytes, like a file: it can have the ends of lines of Windows)
    problems = _look_into(_Source(None, decode(code.encode(errors="replace"))), errors)
    if problems is None:
        return f"The code {errors[0]['message']}", True
    return _told(problems, "this code"), False


class _Checked(NamedTuple):
    new: list[_Source]
    whole: list[_Source]
    notes: list[str]
    errors: list[dict]


def _check_files(given: dict) -> tuple[str, bool]:
    paths, since, is_whole = given.get("paths"), given.get("since"), given.get("all_lines", False)
    paths = [paths] if isinstance(paths, str) else paths
    if not isinstance(paths, list) or not paths or not all(isinstance(path, str) and path for path in paths):
        raise _Problem("`paths` must be a list of absolute paths")
    if since is not None and (not isinstance(since, str) or not since):
        raise _Problem("`since` must be the name of a commit or of a branch")
    if not isinstance(is_whole, bool):
        raise _Problem("`all_lines` must be true or false")
    if since and is_whole:
        raise _Problem("`since` is for the new lines, `all_lines` for all of them: give only one")

    to_check, understood = _Checked([], [], [], []), 0
    for path in dict.fromkeys(os.path.abspath(os.path.expanduser(path)) for path in paths):
        try:
            _look_at(Path(path), since, is_whole, to_check)
            understood += 1
        except _Problem as problem:
            message = str(problem)
            to_check.errors.append({"file": path, "message": message.removeprefix(f"{path}: ")})
        except OSError as error:
            to_check.errors.append({"file": path, "message": f"can't be read: {error.strerror or error}"})

    end, problems, counts = time.monotonic() + _MOST_SECONDS, [], []
    for sources in (to_check.new, to_check.whole):
        counts.append(0)
        for source in {source.name: source for source in sources}.values():
            if time.monotonic() > end:
                to_check.errors.append({"file": source.name, "message": "wasn't checked, because the others took too long"})
                continue
            found = _look_into(source, to_check.errors)
            if found is not None:
                counts[-1] += 1
                problems += found

    where = [_files(number, is_new) for number, is_new in zip(counts, (True, False)) if number]
    said = [f"{error['file']}: {error['message']}" for error in to_check.errors] + to_check.notes
    if where:
        said.insert(0, _told(problems, " and in ".join(where)))
    elif understood and not to_check.new + to_check.whole:
        base = f"since {since}" if since else "since the last commit. What is already committed needs `since`"
        said.insert(0, f"There are no new lines of Python {base}.")
    return "\n".join(said), not where and not understood


def _look_at(path: Path, since: Optional[str], is_whole: bool, to_check: _Checked) -> None:
    """Adds what there is to check in a file, or in the files of a folder that have changed."""
    is_folder = path.is_dir()
    if not path.exists():
        raise _Problem("there is no such file or folder. Give the absolute path")
    if path.suffix == ".ipynb":
        raise _Problem(_NOTEBOOK)
    if not is_folder and path.suffix not in _PYTHON:
        raise _Problem("isn't a Python file")
    if is_folder and is_whole:
        raise _Problem("is a folder. Name its files, or leave out `all_lines` to check what is new in it")
    if not is_whole:
        errors: list[dict] = []
        try:
            folder = path if is_folder else path.parent
            _top(folder)
        except _Problem as problem:
            if is_folder or since:
                raise
            errors.append({"message": str(problem)})
        else:
            for source in _changed([str(path)], since, False, errors, to_check.notes, folder):
                to_check.new.append(source._replace(name=os.path.abspath(source.name)))
        if not errors:
            return
        if is_folder:
            to_check.errors.extend(errors)
            return
        to_check.notes.append(f"{path}: all of it was checked, because Git can't tell what is new ({errors[0]['message']})")
    to_check.whole.append(_Source(str(path), decode(path.read_bytes())))


def _look_into(source: _Source, errors: list[dict]) -> Optional[list[dict]]:
    if len(source.code) > _MOST_TEXT:
        errors.append({"file": source.name, "message": "is too long to be checked while you wait"})
        return None
    return _problems_in(source, _rules(), errors)


@lru_cache(maxsize=1)
def _rules() -> list:
    return load_rules(compiled=_Regex)[0]


def _told(problems: list[dict], where: str) -> str:
    if not problems:  # (not every assistant reads the instructions)
        return f"Nothing found in {where}. Redlyne doesn't know every weakness, so this doesn't mean that the code is secure."
    lines = {(problem["file"], problem["line"]) for problem in problems if _SECRETS.intersection(problem["cwe"])}
    return _report([
        {**problem, "code": "(there is a secret on this line)"} if (problem["file"], problem["line"]) in lines else problem
        for problem in problems
    ], where, _MOST_LINES) + _to_rewrite(problems)


def _to_rewrite(problems: list[dict]) -> str:
    """What to ask for the problems without advice: the assistant has to find out how to correct them."""
    goals: dict[str, dict] = {}  # (some weaknesses have the same one)
    for problem in problems:
        for cwe in [] if problem["advice"] else problem["cwe"]:
            if cwe in _GOALS:
                goals.setdefault(_GOALS[cwe], {})[cwe] = None
    if not goals:
        return ""
    return "\n".join([
        "", "", "Redlyne can't tell how to correct these. What must be true afterwards:",
        *(f"  {', '.join(weaknesses)}: {goal}" for goal, weaknesses in goals.items()),
        "Look at the code first. If the weakness is there, rewrite the code so that this is true and the program still "
        "does what it is for, check again, and tell the user what you have changed: a report that is gone isn't enough. "
        "If it isn't there, or the user has asked for exactly this, leave the code as it is and tell the user why.",
    ])
