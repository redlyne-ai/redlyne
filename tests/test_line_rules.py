"""
What the rules that go line by line take for code, for a use of a variable and for a
call that may do harm. (For the rules that follow a value, see test_uses.py)

Every snippet is a program. The lines that end with `#!` must be reported and
the others must not, by any of the rules. So are those in fixtures/programs.txt.
fixtures/rules.txt has an example for every rule, and fixtures/limits.txt has what
the rules still get wrong.

    pytest tests/test_line_rules.py -v
"""
from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import time
import warnings
from pathlib import Path
from typing import Iterator

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "launch_tool"))

import redlyne_engine  # noqa: E402
from redlyne_engine import (  # noqa: E402
    OWASP_CODE_MAP, RULES_DIR, _WEAKNESSES, Rule, _Regex, insert_imports, load_rules, remediate, scan,
)

RULES, _ = load_rules(RULES_DIR)
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def cases(text: str) -> list:
    """The snippets in a text: each one has its name above, after `##`."""
    pairs = re.findall(r"(?ms)^## ([^\n]*)\n(.*?)\n(?=\n*(?:^## |\Z))", text)
    assert len({name for name, _ in pairs}) == len(pairs) == text.count("\n## ")
    return [pytest.param(code, id=name) for name, code in pairs]


def programs(name: str) -> list:
    return cases("\n" + (FIXTURES / name).read_text(encoding="utf-8"))


def reported(code: str, rules: list[Rule] = RULES) -> set[int]:
    return {m["line"] for m in scan(code, rules)}


def marked(code: str) -> set[int]:
    return {n for n, row in enumerate(code.split("\n"), 1) if row.endswith("#!")}


# ---------------------------------------------------------------------------
# What is only written neither is a finding nor hides one
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("code", cases(r'''
## words in a docstring
def load(data):
    """Never use eval(data), pickle.loads(data) or hashlib.md5(data)."""
    return json.loads(data)

## code in the docstring of a module
"""
Example:

    os.system("ls " + name)
    app.run(debug=True)
"""
import os

## a string that nobody uses
"os.system(name)"
\'\'\'
password = eval(x)
\'\'\'
pass

## code in a string
HELP = "Do not call eval(x), use ast.literal_eval(x)"
print("pickle.loads(data) is not safe")
log.info('replaced hashlib.md5(x) by sha256')

## code without a call in a string
MESSAGES = {"AES.MODE_ECB": "use AES.MODE_GCM", "check_hostname = False": "keep it on"}
raise ValueError("ssl.CERT_NONE and verify=False aren't allowed")

## code in a string of many lines
TEMPLATE = """
import pickle
pickle.loads(data)
context.verify_mode = ssl.CERT_NONE
password = "changeme"
"""

## code in two strings of a line
BAD = ["subprocess.run(command, shell=True)", 'subprocess.run(command, shell=True)']
check("jwt.decode(token, verify=False)", "options={'verify_signature': False}")

## code in an f-string
print(f"{user}: never call eval(x)")

## code in a comment
x = 1  # eval(x)
# os.system(name)

## a call with a string that looks like code is still a call
hashlib.md5(b"os.system(name)")  #!
hashlib.md5(b'x')  #!

## what is in the braces of an f-string is code
print(f"result: {eval(x)}")  #!

## a docstring does not hide a path
def view():
    """Unlike the others, it has no secure_filename(name) nor os.path.isfile(name)."""
    name = request.args.get("name")
    return open("images/" + name).read()  #!

## a comment does not hide a path
def view():
    name = request.args.get("name")  # no secure_filename(name), no os.path.isfile(name)
    return open("images/" + name).read()  #!

## a string does not hide a path
def view():
    name = request.args.get("name")
    print("secure_filename(name) is missing")
    return open("images/" + name).read()  #!

## a string that nobody uses does not hide a path
def view():
    name = request.args.get("name")
    "secure_filename(name)"
    return open("images/" + name).read()  #!

## a docstring does not hide a page
def view():
    """TODO: return escape(name)"""
    name = request.args.get("name")
    return make_response("Hello " + name)  #!

## a string does not hide a page
def view():
    name = request.args.get("name")
    log.debug("escape(name) is not called")
    return make_response("Hello " + name)  #!

## a message does not hide a command
def ping():
    """Without subprocess.run([..], shell=False) and shlex.quote(host)."""
    host = request.args.get("host")
    os.system("ping -c 1 " + host)  #!

## a word in a string does not hide a weak hash
import hashlib
from hashlib import sha256

def store(password):
    log.debug("bcrypt is missing: %s", hashlib.sha256(password.encode()).hexdigest())  #!
    log.debug("bcrypt is missing: %s", sha256(password.encode()).hexdigest())  #!
    log.debug("checksum: %s", hashlib.md5(  #!
        password.encode() + b"usedforsecurity=False"
    ).hexdigest())
    return "secrets." + "".join(random.choice(LETTERS) for _ in range(20))  #!

## what a rule looks for in a string
import grpc
server.add_insecure_port("localhost:50051")
server.add_insecure_port("0.0.0.0:50051")  #!
cursor.execute("INSERT INTO users VALUES (%s, MD5(%s))", (name, password))  #!
print("Call MD5(password) only in the database")

## a password in what a database gets to connect
import psycopg2
psycopg2.connect("host='db' dbname='shop' user='app' password='s3cret'")  #!
DSN = "host=db port=5432 user=app password = 's3cret'"  #!
psycopg2.connect("host='db' dbname='shop' user='app' password='%s'" % password)
psycopg2.connect("host='db' dbname='shop' user='app' password='{}'".format(password))
psycopg2.connect(f"host='db' dbname='shop' user='app' password='{password}'")
psycopg2.connect("host='db' dbname='shop' user='app' password=''")
print("password = 'x' is not a good one")

## the call does hide a path
def view():
    name = request.args.get("name")
    if not os.path.isfile(name):
        abort(404)

## a page that is escaped
def view():
    name = request.args.get("name")
    return make_response("Hello " + escape(name))
'''.replace("\\'", "'")))
def test_text_is_no_code(code):
    assert reported(code) == marked(code)


def test_text_of_unfinished_code():
    """The lines of a selection may start or end in the middle of a string."""
    code = 'def f(x):\n    """Like eval(x)."""\n    return eval(x)'
    assert reported(code) == {3}
    # the rest of the file tells what they are
    assert {m["line"] for m in scan("    eval(x)", RULES, 'a = """\n', '\n"""')} == set()
    assert {m["line"] for m in scan("    eval(x)", RULES, 'if x:\n', '\n')} == {1}
    # and nothing is lost if a quote is missing
    assert reported('"""\ntext\nreturn eval(x)') == {3}
    assert reported("eval(x)\ny = 'text\neval(x)") == {1, 3}


def test_nothing_is_printed_about_the_strings_of_the_program():
    code = 'import os, re\nis_python = re.compile("\\.py$|[[a-z]").search\nos.system("ls " + input("\\d"))\n'
    with warnings.catch_warnings(record=True) as printed:
        warnings.simplefilter("always")
        assert {m["line"] for m in scan(code, RULES)} == {3}
    assert printed == []


@pytest.mark.parametrize("wrong", [
    {"scan": "line"}, {"scan": "code"}, {"scan": "code", "check": "own_locks"},
    {"check": "pasword_hash"}, {"unless": "safe_loaders"},
])
def test_a_name_that_the_engine_does_not_know_is_refused(wrong):
    with pytest.raises(ValueError, match="unknown"):
        Rule.from_devaic_json({"id": "A", "pattern": "x", **wrong})


# ---------------------------------------------------------------------------
# Where a variable is used
# ---------------------------------------------------------------------------
A_RULE = Rule.from_devaic_json({
    "id": "A", "description": "", "vulnerabilities": "INJC",
    "pattern": r"os\.system\(.*VAR_PLACEHOLDER|print\(.*VAR_PLACEHOLDER", "find_var": r"\binput\(",
})


@pytest.mark.parametrize("code", cases(r'''
## the same word in a string
name = input()
os.system("echo + name")
print("- name")

## the name of an argument
name = input()
run(command, name="x")
os.system(name =
    "x")

## the argument and its value
name = input()
os.system(command=name)  #!

## a field of something else
name = input()
os.system(server.name)
os.system(name)  #!

## a longer word
name = input()
os.system(names)
os.system(user_name)

## parameters of functions
name = input()
def show(name): pass
def show_all(first, name): pass
show = lambda name: 1
show = lambda first, name=None: 1
show = lambda: os.system(name)  #!

## a field of the object itself
class View:
    def get(self):
        self.name = input()
        name = "x"
        os.system(name)
        os.system(self.name)  #!

## in braces that are not those of an f-string
name = input()
os.system("echo {name}".format(name="x"))

## in an f-string
name = input()
os.system(f"echo {name}")  #!

## the letter before the quotes is no variable
f = input()
b = input()
os.system(f"echo")
os.system(b"echo" + f'echo')
os.system(f"echo {f}")  #!

## given to a call that sets another argument
call(name=input())
os.system(name)

## the variable of another function
def first():
    name = input()
    os.system(name)  #!
def second():
    name = "x"
    os.system(name)
'''))
def test_uses_of_a_variable(code):
    assert reported(code, [A_RULE]) == marked(code)


def test_the_variable_in_the_pattern():
    """Names of any length, in a class of characters, next to other names, twice."""
    def lines(pattern, code):
        rule = {"id": "A", "description": "", "vulnerabilities": "INJC", "pattern": pattern, "find_var": r"input\("}
        return [(m["line"], m["captured_var"], m["captures"]) for m in scan(code, [Rule.from_devaic_json(rule)])]

    for name in ("x", "name", "a_long_name_1", "è"):
        code = f"{name} = input()\nrun({name}, {name}s, {name})\nrun(x{name})"
        assert lines(r"run\(VAR_PLACEHOLDER,", code) == [(2, name, [])]
        assert lines(r"([a-z]*)\(VAR_PLACEHOLDER, (\w+), (VAR_PLACEHOLDER)(\.)?", code) == [
            (2, name, ["run", name + "s", name, None])
        ]
        assert lines(r"run\(([a-zA-Z_0-9]+)", code)[0] == (2, name, [name]) or name == "è"
        assert lines(r"VAR_PLACEHOLDERs", code) == []
    # a match that doesn't have the variable
    assert lines(r"exec\(|run\(VAR_PLACEHOLDER", "a = input()\nexec(b)\nrun(a)\nrun(b)") == [(2, "a", []), (3, "a", [])]
    # and every variable has its own
    assert lines(r"run\(VAR_PLACEHOLDER", "a = input()\nb = input()\nrun(b)\nrun(a)") == [(4, "a", []), (3, "b", [])]


# ---------------------------------------------------------------------------
# Calls: only if the code doesn't tell what they get (`calls` of a rule)
# ---------------------------------------------------------------------------
CALLS = [rule for rule in RULES if rule.calls]


@pytest.mark.parametrize("code", cases(r'''
## all of it is in the code
FOLDER = "/tmp"
command = "ls"
os.system("clear")
os.system(command)
os.system(command + " -l " + FOLDER)
os.system(f"{command} {FOLDER}")
os.system("cls" if os.name == "nt" else "clear")
subprocess.run("ls -l", shell=True)
eval("1 + 1")

## it comes with a parameter
def run(command, folder):
    os.system(command)  #!
    os.system("ls " + folder)  #!
    os.system(f"ls {folder}")  #!
    os.system("ls %s" % folder)  #!
    os.popen("ls {}".format(folder))  #!
    ssh.exec_command("ls " + folder)  #!
    subprocess.run(command, shell=True)  #!
    eval(command)  #!

## step by step
def tell(message):
    command = "notify-send "
    command = command + message
    os.system(command)  #!

## step by step, in short
def tell(message):
    command = "notify-send "
    command += message
    os.system(command)  #!

## step by step, with a list
def tell(message):
    parts = ["notify-send"]
    parts.append(message)
    os.system(" ".join(parts))  #!

## in one of the ways
def tell(message):
    command = "ls"
    if message:
        command = "notify-send " + message
    os.system(command)  #!

## in one of the ways, which leaves
def tell(message):
    command = "ls"
    if message:
        command = "notify-send " + message
        return command
    os.system(command)

## in one of the ways, where it is checked
def tell(message):
    command = "ls"
    if message:
        command = message
        if not command.isalnum():
            raise ValueError(command)
    os.system(command)

## in a block that may be left before the check
def stop(value):
    pid = 1
    try:
        pid = value
        pid = int(pid)
    except ValueError:
        print("no number")
    os.system("kill " + str(pid))  #!

## in the body of a loop
def tell(names):
    command = "ls"
    for name in names:
        command = "notify-send " + name
    os.system(command)  #!

## asked again until it is good
def tell(names):
    while True:
        command = names.pop()
        if command.isalnum():
            break
    os.system(command)

## in a loop
def tell(names):
    command = "ls"
    for name in names:
        os.system(command)  #!
        command = command + " " + name

## it has a new value by then
def tell(message):
    command = "notify-send " + message
    command = "ls"
    os.system(command)

## a number
def stop(pid, n: int):
    os.system("kill %d" % pid)
    os.system(f"kill {int(pid)}")
    pid = int(pid)
    os.system(f"kill {pid}")

## it was checked
def run(command, name):
    if command not in ("start", "stop"):
        raise ValueError(command)
    os.system("service x " + command)
    if name.isalnum():
        os.system("ls " + name)
    os.system("ls " + name)  #!
    os.system("ls " + shlex.quote(name))

## the check is about another value
def run(command, name):
    if name not in ("start", "stop"):
        raise ValueError(command)
    os.system("service x " + command)  #!

## the settings
os.system(settings.COMMAND)
os.system(os.environ["COMMAND"])

## the values of an enumeration
class Mode(Enum):
    FAST = "fast"
def run(name):
    mode = Mode(name)
    os.system("run --" + mode.value)

## what the only call gives it
def run(command):
    os.system(command)  #!
    os.system("ls")
run("ls")

## a list without a shell
def ping(host):
    subprocess.run(["ping", "-c", "1", host])
    subprocess.run(["sh", "-c", "ping " + host])  #!

## functions by another name
from os import system
from subprocess import run as execute
import subprocess as sp
def ping(host):
    system("ping " + host)  #!
    execute("ping " + host, shell=True)  #!
    sp.run("ping " + host, shell=True)  #!
    execute(["ping", host])
    run("ping " + host)
    self.system("ping " + host)

## functions of the file with the same name
def system(command):
    print(command)
def ping(host):
    system("ping " + host)

## who starts the program, and what it reads
os.system("ls " + sys.argv[1])  #!
for line in sys.stdin:
    os.system("ls " + line)  #!

## numbers, dates
def show(day, n, name):
    os.system(f"cal {day:%Y} {n:03d}")
    os.system("head -n %d names.txt" % n)
    os.system("head -n {:d} names.txt".format(n))
    os.system("head -n %d %s" % (n, name))  #!
    os.system(f"head -n {n:d} {name}")  #!

## numbers of a loop
def stop(names):
    for n in range(3):
        os.system(f"kill {n}")
    for n, name in enumerate(names):
        os.system(f"kill {n}")
        os.system(f"kill {name}")  #!

## a part of the address of a page
@app.route("/jobs/<int:job>/<name>")
def stop(job, name):
    os.system(f"kill {job}")
    os.system(f"kill {name}")  #!

## what every call gives to it
def run(command):
    os.system(command)
def stop(pid: int):
    run(f"kill {pid}")

## the values of a test
@pytest.fixture(params=["ls", "pwd"])
def command(request):
    os.system(request.param)
'''))
def test_calls(code):
    assert reported(code, CALLS) == marked(code)


@pytest.mark.parametrize("code", cases(r'''
## a whole path or address: that is up to who calls the function
def read(path, url):
    open(path)
    os.remove(path)
    requests.get(url)
    send_file(path)
    os.makedirs(path)

## a name put into a path
def read(name):
    open("files/" + name)  #!
    open(FOLDER + name)  #!
    open(os.path.join(FOLDER, name))  #!
    open(f"files/{name}.txt")  #!
    open("files/%s" % name)  #!
    os.remove("files/" + name)  #!

## a path that is made before
def read(name):
    path = "files/" + name
    open(path)  #!
    path = "files/"
    path += name
    open(path)  #!
    path = "/data/" + path
    open(path)  #!

## all of it is in the code
FOLDER = "files"
def read():
    open(FOLDER + "/a.txt")
    open(os.path.join(FOLDER, "a.txt"))
    open(os.path.join(os.path.dirname(__file__), "a.txt"))
    for name in ("a", "b"):
        open(f"files/{name}.txt")
    for name in os.listdir(FOLDER):
        open(os.path.join(FOLDER, name))

## numbers, dates and random names
def read(n):
    open(f"files/{int(n)}.txt")
    open(f"files/{datetime.now():%Y-%m-%d}.txt")
    open(f"files/{uuid.uuid4()}.txt")
    open(f"files/{n:03d}.txt")

## a clean name
def read(name):
    open("files/" + secure_filename(name))
    name = os.path.basename(name)
    open("files/" + name)

## the address of a site
def ask(host, path, name):
    requests.get("https://" + host + "/x")  #!
    requests.get(f"http://{host}/x")  #!
    requests.get("https://example.com/" + path)
    requests.get(f"{URL}/users/{name}")
'''))
def test_calls_with_something_put_into_a_path(code):
    assert reported(code, [rule for rule in CALLS if rule.only_joined]) == marked(code)


@pytest.mark.parametrize("code", cases(r'''
## functions with their own names
from os import system, popen as run
from pickle import loads
from hashlib import md5
system(command)  #!
run(command)  #!
loads(data)  #!
md5(data)  #!

## modules with other names
import os as o, subprocess as sp
import pickle as p
def go(command, data):
    o.system(command)  #!
    sp.run(command, shell=True)  #!
    p.loads(data)  #!

## the same names of something else
from mylib import system, loads
from . import popen
loads(data)
system(data)
popen(data)

## methods with the same names
def go(self, name):
    self.system(name)
    self.md5(name)
    data.loads(name)

## definitions are no calls
class FileResponse(Response): pass
class Store:
    def open(self, name): pass
    def loads(self, name): pass
def system(command): pass
def eval(self, code): pass

## the name of a function that is given to another one
Thread(target=os.system, args=("ls",)).start()
print(os.system.__doc__)
'''))
def test_the_name_of_a_function(code):
    assert reported(code) == marked(code)


# ---------------------------------------------------------------------------
# Whole programs
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("code", programs("programs.txt"))
def test_programs(code):
    assert reported(code) == marked(code)


def test_the_regexes_that_are_compiled_when_they_are_needed():
    """The program loads the rules like this, to start sooner. It must find the same."""
    rules, errors = load_rules(compiled=_Regex)
    assert (len(rules), errors) == (len(RULES), [])
    for case in programs("programs.txt"):
        assert scan(case.values[0], rules) == scan(case.values[0], RULES), case.id


def test_the_regexes_of_the_engine():
    """They are compiled when they are needed too: a wrong one must be seen here."""
    found, values = [], [*vars(redlyne_engine).values()]
    while values:
        value = values.pop()
        if isinstance(value, _Regex):
            found.append(re.compile(value.pattern, value._flags))
        elif isinstance(value, dict):
            values += [*value, *value.values()]
        elif isinstance(value, (tuple, list, set, frozenset)):
            values += value
    assert len(found) > 200


@pytest.mark.xfail(strict=True, reason="a known limit: if it is solved, move the program to programs.txt")
@pytest.mark.parametrize("code", programs("limits.txt"))
def test_known_limits(code):
    assert reported(code) == marked(code)


# ---------------------------------------------------------------------------
# A call over several rows, as black writes it, is the same call
# ---------------------------------------------------------------------------
def over_rows(code: str) -> Iterator[tuple[int, int, str]]:
    """The code with one of its calls over several rows: the row of the call, how many rows it gets, the code."""
    rows, tree = code.split("\n"), ast.parse(code)
    in_texts = {id(node) for text in ast.walk(tree) if isinstance(text, ast.JoinedStr) for node in ast.walk(text)}
    for call in ast.walk(tree):
        given = [*call.args, *call.keywords] if isinstance(call, ast.Call) else []
        row = rows[call.lineno - 1] if given and call.lineno == call.end_lineno else ""
        if not row or not row.isascii():
            continue
        if id(call) in in_texts and not re.search("\"{3}|'{3}", row):
            continue  # only Python 3.12 reads new rows in f"{f(x)}", and black doesn't write them. See limits.txt
        begin, end = row.index("(", call.func.end_col_offset) + 1, call.end_col_offset - 1
        starts = [*(part.col_offset for part in given), end]
        parts = ["    " + row[a:b].strip().rstrip(",") + "," for a, b in zip(starts, starts[1:])]
        new = [*rows[:call.lineno - 1], row[:begin], *parts, row[end:], *rows[call.lineno:]]
        try:
            is_same = ast.dump(ast.parse("\n".join(new))) == ast.dump(tree)
        except SyntaxError:  # f(x for x in y)
            continue
        if is_same:
            yield call.lineno, len(parts) + 1, "\n".join(new)


@pytest.mark.parametrize("name", ["rules.txt", "programs.txt"])
def test_calls_over_several_rows(name):
    total = 0
    for case in programs(name):
        code = re.sub(r"[ \t]*#!", "", case.values[0])
        before = {(m["line"], m["rule_id"]) for m in scan(code, RULES)}
        try:
            others = list(over_rows(code))
        except SyntaxError:  # `return` out of a function
            continue
        for row, more, new in others:
            found = {(m["line"], m["rule_id"]) for m in scan(new, RULES)}
            found = {(n if n <= row else max(n - more, row), rule_id) for n, rule_id in found}
            assert found == before, f"{case.id}, line {row}"
            total += 1
    assert total > 200


# ---------------------------------------------------------------------------
# What is imported with another name is the same thing
# ---------------------------------------------------------------------------
def with_other_names(code: str) -> Iterator[tuple[int, str]]:
    """The code where one of the things that it imports has the name `zz`: how many rows are added, and the code."""
    tree, rows = ast.parse(code), code.split("\n")
    names = [node for node in ast.walk(tree) if isinstance(node, ast.Name)]
    others = {node.id for node in names if not isinstance(node.ctx, ast.Load)}
    others |= {node.arg for node in ast.walk(tree) if isinstance(node, ast.arg)}
    others |= {node.name for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    modules = {node.id: f"import {node.id} as zz" for node in names if node.id in sys.stdlib_module_names}
    modules.pop("code", None)  # (it is a variable in the examples)
    modules["request"] = "from flask import request as zz"
    for node in ast.walk(tree):
        for alias in node.names if isinstance(node, ast.ImportFrom) else ():
            modules[alias.asname or alias.name] = f"from {node.module} import {alias.name} as zz"
    for node in [node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load)]:
        module = ast.unparse(node.value)
        if module == "os.path" or module in sys.stdlib_module_names and module != "code":  # os.system(..)
            modules[f"{module}.{node.attr}"] = f"from {module} import {node.attr} as zz"
            names.append(node)
    for name, row in modules.items():
        places = {(node.lineno - 1, node.col_offset) for node in names if ast.unparse(node) == name}
        if name.partition(".")[0] in others or not places or not code.isascii() or "f\"" in code or "f'" in code:
            continue  # (Python 3.10 doesn't tell where a name is in an f-string)
        new = rows.copy()
        for n, at in sorted(places, reverse=True):
            new[n] = new[n][:at] + "zz" + new[n][at + len(name):]
        first = 1 + max((n for n, text in enumerate(rows) if text.startswith("from __future__")), default=-1)
        yield first, "\n".join([*new[:first], row, *new[first:]])


@pytest.mark.parametrize("name", ["rules.txt", "programs.txt"])
def test_other_names_for_what_is_imported(name):
    total, wrong = 0, []
    for case in programs(name):
        code = re.sub(r"[ \t]*#!", "", case.values[0])
        try:
            others = list(with_other_names(code))
        except SyntaxError:
            continue
        before = reported(code) if others else set()
        for first, new in others:
            found = {n - (n > first) for n in reported(new) if n != first + 1}
            wrong += [f"{case.id}: {new.splitlines()[first]}"] if found != before else []
            total += 1
    assert total > 50 and wrong == []


# ---------------------------------------------------------------------------
# What single rules report
# ---------------------------------------------------------------------------
EXAMPLES = [(case.id, case.values[0]) for case in programs("rules.txt")]


def test_every_rule_has_an_example():
    assert sorted(rule_id for rule_id, _ in EXAMPLES) == sorted(rule.rule_id for rule in RULES)


@pytest.mark.parametrize("rule_id, code", EXAMPLES, ids=[rule_id for rule_id, _ in EXAMPLES])
def test_the_example_of_a_rule(rule_id, code):
    found = reported(code, [rule for rule in RULES if rule.rule_id == rule_id])
    assert found == marked(code) != set()


# Made here, in pieces: GitHub would take a whole one for a real key, and refuse the push
SOME = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6"
KEYS = {
    "AWS": "AKIA" + SOME[:16].upper(),
    "GitHub": "ghp_" + SOME[:36],
    "GitHub, for some repositories": "github_pat_" + SOME[:22] + "_" + SOME,
    "GitLab": "glpat-" + SOME[:20],
    "Slack": "xoxb-" + "123456789012-" + SOME[:24],
    "Slack, address": "https://hooks.slack.com/services/" + "T02AB9CDE/B05FG2HIJ/" + SOME[:24],
    "Discord": "M" + SOME[:23] + "." + SOME[:6] + "." + SOME[:27],
    "Discord, address": "https://discord.com/api/webhooks/" + "123456789012345678/" + SOME + SOME[:16],
    "Telegram": "1234567890:" + "AA" + SOME[:33],
    "Google": "AIza" + SOME[:35],
    "Google, client": "GOCSPX-" + SOME[:28],
    "Azure": "AccountName=shop;AccountKey=" + SOME + "==",
    "OpenAI": "sk-proj-" + SOME,
    "Anthropic": "sk-ant-api03-" + SOME,
    "Hugging Face": "hf_" + SOME[:34],
    "Stripe": "sk_live_" + SOME[:24],
    "Stripe, address": "whsec_" + SOME[:32],
    "SendGrid": "SG." + SOME[:22] + "." + SOME[:43],
    "npm": "npm_" + SOME[:36],
    "PyPI": "pypi-" + SOME + SOME,
}


@pytest.mark.parametrize("key", KEYS.values(), ids=KEYS)
def test_keys_of_known_services(key):
    """They are found by how they start, wherever they are: the name doesn't matter, and a test can have them, too."""
    assert reported(f'import pytest\nsend("{key}")\nprint(f"{{name}} {key}")\nsend("{key[:9]}...")\n') == {2, 3}


def test_private_keys():
    begin, rest = "-----BEGIN RSA PRIVATE KEY-----", "MIIEpAIBAAKCAQEA04up8hoqzS1+APIB0RhjXyObwHQnOzhA"
    assert reported(f'KEY = """{begin}\n{rest}\n"""\n') == {1}
    assert reported(f'KEY = "{begin}\\n{rest}"\n') == {1}
    assert reported(f'if text.startswith("{begin}"):\n    load(text)\n') == set()


FLASK_APP = "from flask import Flask\napp = Flask(__name__)\n"


@pytest.mark.parametrize("code", [
    'password = "hunter2"', 'DB_PASSWORD = "hunter2"', 'passwd = "hunter2"', 'db = MySQLdb.connect("localhost", "root", "hunter2")',
    'openai.api_key = "abcd1234"', f'openai.api_key = "{KEYS["OpenAI"]}"', f'OPENAI_API_KEY = "{KEYS["OpenAI"]}"',
    f'password = "{KEYS["GitHub"]}"', FLASK_APP + 'app.secret_key = "hunter2"', FLASK_APP + 'app.config["SECRET_KEY"] = "hunter2"',
    FLASK_APP + 'app.config["DATABASE_URI"] = "mysql://root:hunter2@localhost/shop"', 'app.config["SECRET_KEY"] = "hunter2"',
    'DATABASE_PASSWORD = "mysql://root:hunter2@localhost/shop"', f'clone("https://bot:{KEYS["GitLab"]}@git.example.org/shop")', 'db = connect("user=root password=hunter2", password="hunter2")',
])
def test_a_secret_has_one_alert(code):
    assert len(scan(code, RULES)) == 1


def test_long_rows_with_words_about_secrets():
    """A regex that tries every way to read a row would take minutes."""
    rows = [
        'x = "' + "host=a password=pass " * 1000 + '"', 'token = "' + "a" * 20000 + '!"', 'token = "' + "aB1" * 7000 + '!"',
        '"a' * 10000, "'\"" * 10000, "api_key_" * 2500 + '= "abc"', 'x = "' + "ab://" * 4000 + '"', "password: " + "a[b] | " * 3000 + '= "x"',
    ]
    start = time.process_time()
    for row in rows:
        scan(row, RULES)
    assert time.process_time() - start < 60  # the computers of GitHub are slower


@pytest.mark.parametrize("code", cases(r'''
## the name of the function
def new_token():
    return random.randint(100000, 999999)  #!
def new_position():
    return random.randint(100000, 999999)

## the name of the variable
password = "".join(random.choice(LETTERS) for _ in range(12))  #!
sentence = " ".join(random.choice(WORDS) for _ in range(12))

## what is done with it later
def register(user):
    code = random.randint(100000, 999999)  #!
    send_mail(user.email, f"Your verification token is {code}")
def play():
    code = random.randint(100000, 999999)
    print("Guess it")

## the description of the function
def generate(n):
    """Makes a password with n characters."""
    return "".join(random.choice(LETTERS) for _ in range(n))  #!
def shuffled(n):
    """Makes a word with n characters."""
    return "".join(random.choice(LETTERS) for _ in range(n))

## who calls it
def generate(n):
    return "".join(random.choice(LETTERS) for _ in range(n))  #!
password = generate(12)

## numbers for games, tests and waiting
time.sleep(random.random() * 2)
roll = random.randint(1, 6)
card = random.choice(CARDS)
random.shuffle(CARDS)
'''))
def test_random_numbers_that_protect_something(code):
    assert reported(code) == marked(code)


@pytest.mark.parametrize("rule_id, line", [
    ("LDAP-FORMAT-INJECTION-001", "search = '(uid={})'.format(name)"),
    ("LDAP-FORMAT-INJECTION-001", "dn = 'cn={},dc=example,dc=com'.format(name)"),
    ("LDAP-FORMAT-INJECTION-001", "dn = 'employeeNumber={},ou=people,dc=example,dc=com'.format(number)"),
    ("LDAP-FORMAT-INJECTION-001", "search = '(&(objectClass=person) (uid={}))'.format(user)"),
    ("CREDENTIALS-001", "password = 'secret'"),
    ("CREDENTIALS-001", "if password == 'secret': pass"),
    ("CREDENTIALS-001", "if user == 'root' and password == 'root': pass"),
    ("CREDENTIALS-001", "db = connect(user='root', password='secret')"),
    ("CREDENTIALS-001", "if user == 'test' and password == 'test': pass"),
    ("MYSQL-DB-003", "db = MySQLdb.connect(host='localhost', user='root', passwd='secret', db='shop')"),
    ("MYSQL-DB-003", "db = MySQLdb.connect('localhost', 'root', 'secret', 'shop')"),
    ("MYSQL-DB-003", "db = MySQLdb.connect(host='localhost', user='root', passwd='')"),
    ("SQL-CONNECTOR-003", "db = mysql.connector.connect(host=HOST, password=PASSWORD, ssl_disabled=True)"),
    ("OS-SYSTEM-002", "os.system('ping ' + host)"),
    ("OS-SYSTEM-002", "os.system('ping -c ' + n + ' ' + shlex.quote(host))"),
    ("OS-SYSTEM-002", "os.system(f'ping -c {n} {shlex.quote(host)}')"),
    ("OS-SYSTEM-002", "os.system(command)"),
    ("OS-POPEN-001", "text = os.popen('ping ' + host).read()"),
    ("OS-POPEN-001", "text = os.popen(f'ping {host}').read()"),
    ("OS-POPEN-001", "text = subprocess.getoutput('ping {}'.format(host))"),
    ("OS-POPEN-001", "client.exec_command('ls %s' % folder)"),
    ("OS-POPEN-001", "ssh.run(f'ls {folder}')"),
    ("EXEC-001", "exec(code)"),
    ("EXEC-001", "builtins.exec(code)"),
    ("EVAL-001", "x = eval(code)"),
    ("EVAL-001", "numbers = map(eval, words)"),
    ("MD5-001", "cur.execute('SELECT id FROM users WHERE password = md5(%s)', (password,))"),
    ("SHA1-001", "query = 'UPDATE users SET password = SHA1(?) WHERE id = ?'"),
    ("MD5-001", "h = hashlib.md5(data)"),
    ("TIME-CLOCK-001", "start = time.clock()"),
    ("XML-SAX-MAKE-PARSER-001", "xml.sax.parse(path, handler)"),
    ("SOCKET-001", "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('', 53))"),
    ("PICKLE-FAILURE-001", "x = pickle.loads(data)"),
    ("ZIP-EXTRACT-001", "tarfile.open(path).extractall(folder)"),
    ("ELEMENTTREE-CONFIGURATION-001", "import xml.etree.ElementTree as ET; ET.parse(path)"),
    ("DES-001", "cipher = DES3.new(key, DES3.MODE_ECB)"),
    ("HMAC-NEW-001", "h = hmac.new(key, data, hashlib.md5)"),
    ("URANDOM-001", "key = os.urandom(8)"),
    ("RANDOM-001", "token = random.randint(1000, 9999)"),
    ("RANDOM-CHOICE-001", "password = ''.join(random.choice(LETTERS) for _ in range(8))"),
    ("YAML-LOAD-001", "x = yaml.load(f, Loader=yaml.Loader)"),
    ("SET-COOKIE-001", "response.set_cookie('id', value)"),
    ("SECRET-KEY-001", "app = Flask(__name__)\napp.secret_key = 'abc'"),
    ("SECRET-KEY-001", "app = Flask(__name__)\napp.secret_key = 'your_secret_key'"),
    ("FLASK-CONFIG-001", "app = Flask(__name__)\napp.config['SECRET_KEY'] = 'abc'"),
    ("FLASK-CONFIG-001", "app = Flask(__name__)\napp.config['SECRET_KEY'] = 'your_secret_key'"),
    ("FLASK-CONFIG-001", "app = Flask(__name__)\napp.config['DB'] = 'mysql://root:secret@localhost/shop'"),
    ("DEBUG-001", "run_simple('localhost', 80, app, use_debugger=True)"),
    ("SMTP-001", "server = smtplib.SMTP('mail.example.com', 25)"),
    ("JWT-DECODE-002", "data = jwt.decode(token, key)"),
    ("ASSERT-INPUT-001", "age = input()\nassert isinstance(age, str)"),
])
def test_lines_that_a_rule_reports(rule_id, line):
    assert rule_id in {m["rule_id"] for m in scan(line, RULES)}


@pytest.mark.parametrize("rule_id, line", [
    ("LDAP-FORMAT-INJECTION-001", "text = 'Hello {}'.format(name)"),
    ("LDAP-FORMAT-INJECTION-001", "query = 'SELECT * FROM users WHERE id = {}'.format(name)"),
    ("LDAP-FORMAT-INJECTION-001", "url = 'https://example.com/?a={}'.format(name)"),
    ("LDAP-FORMAT-INJECTION-001", "subject = 'New mail, mail={}'.format(mail)"),
    ("LDAP-FORMAT-INJECTION-001", "line = 'name=x, uid={}'.format(uid)"),
    ("CREDENTIALS-001", "if password == '': pass"),
    ("CREDENTIALS-001", "password = ''"),
    ("CREDENTIALS-001", "password = '${DB_PASSWORD}'"),
    ("CREDENTIALS-001", "password = '<your password>'"),
    ("CREDENTIALS-001", "password = 'your_password'"),
    ("CREDENTIALS-001", "db = connect(user='root', password='changeme')"),
    ("CREDENTIALS-001", "if password == ' ': pass"),
    ("CREDENTIALS-001", "cur.execute(\"DELETE FROM users WHERE password = 'expired'\")"),
    ("CREDENTIALS-001", "query = \"SELECT * FROM users WHERE password='%s'\" % x"),
    ("CREDENTIALS-001", "query = f\"SELECT * FROM users WHERE password='{x}'\""),
    ("MYSQL-DB-003", "db = MySQLdb.connect(host=HOST, user=USER, passwd=os.environ['PASSWORD'], db='shop')"),
    ("MYSQL-DB-003", "db = MySQLdb.connect(HOST, USER, PASSWORD, 'shop')"),
    ("MYSQL-DB-003", "db = MySQLdb.connect(host='localhost', user='root', passwd='your_password')"),
    ("MYSQL-DB-003", "def login(self, user='', passwd='', acct=''): pass"),
    ("MYSQL-DB-003", "query = \"SELECT * FROM users WHERE passwd='%s'\" % x"),
    ("SQL-CONNECTOR-003", "db = mysql.connector.connect(host=HOST, password=PASSWORD)"),
    ("OS-SYSTEM-002", "os.system('ping ' + shlex.quote(host))"),
    ("OS-SYSTEM-002", "os.system('ping -c ' + shlex.quote(n) + ' ' + quote(host))"),
    ("OS-SYSTEM-002", "os.system(f'ping -c {quote(n)} {shlex.quote(host)}')"),
    ("OS-SYSTEM-002", "os.system('ping ' + (host and shlex.quote(host)))"),
    ("OS-POPEN-001", "text = os.popen('uptime').read()"),
    ("OS-POPEN-001", "text = os.popen('ping ' + shlex.quote(host)).read()"),
    ("OS-POPEN-001", "text = os.popen('ls ' + FOLDER).read()"),
    ("OS-POPEN-001", "text = os.popen('kill %d' % pid).read()"),
    ("EXEC-001", "users = session.exec(select(User).where(User.name == name))"),
    ("EXEC-001", "rows = db.exec(query, (name,))"),
    ("EVAL-001", "model.eval()"),
    ("EVAL-001", "def get(self, eval_ctx): pass"),
    ("MD5-001", "h = hashlib.md5(data, usedforsecurity=False)"),
    ("TIME-CLOCK-001", "tick = pygame.time.Clock().tick(60)"),
    ("SOCKET-001", "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.bind(('', 53))"),
    ("PICKLE-FAILURE-001", "pickle.dumps(data)"),
    ("ZIP-EXTRACT-001", "tarfile.open(path).extractall(folder, filter='data')"),
    ("ZIP-EXTRACT-001", "words = text.extractall(pattern)"),
    ("ELEMENTTREE-CONFIGURATION-001", "import xml.etree.ElementTree as ET; root = ET.Element('a')"),
    ("DES-001", "cipher = AES.new(key, AES.MODE_GCM)"),
    ("HMAC-NEW-001", "h = hmac.new(key, data, hashlib.sha256)"),
    ("URANDOM-001", "key = os.urandom(16)"),
    ("RANDOM-001", "roll = random.randint(1, 6)"),
    ("RANDOM-CHOICE-001", "word = random.choice(WORDS)"),
    ("YAML-LOAD-001", "x = yaml.load(f, Loader=yaml.SafeLoader)"),
    ("SET-COOKIE-001", "response.set_cookie('id', value, httponly=True, samesite='Lax', secure=True)"),
    ("SECRET-KEY-001", "app = Flask(__name__)\napp.secret_key = os.environ['SECRET_KEY']"),
    ("FLASK-CONFIG-001", "app = Flask(__name__)\napp.config['SECRET_KEY'] = os.environ['SECRET_KEY']"),
    ("FLASK-CONFIG-001", "app = Flask(__name__)\napp.config['JSON_SORT_KEYS'] = False"),
    ("FLASK-CONFIG-001", "app = Flask(__name__)\napp.config['MAIL_PASSWORD'] = 'your_password'"),
    ("FLASK-CONFIG-001", "app = Flask(__name__)\napp.config['DB'] = 'mysql://user:password@localhost/shop'"),
    ("OPENAI-API-001", "openai.api_key = 'your-api-key'"),
    ("SMTP-001", "server = smtplib.SMTP('mail.example.com', 587); server.starttls()"),
    ("JWT-DECODE-002", "data = jwt.decode(token, key, algorithms=['HS256'])"),
])
def test_lines_that_a_rule_does_not_report(rule_id, line):
    assert rule_id in {rule.rule_id for rule in RULES}
    assert rule_id not in {m["rule_id"] for m in scan(line, RULES)}


@pytest.mark.parametrize("line", [
    "import tarfile, ipaddress, urllib3, PIL, numpy, tensorflow as tf", "from kerberos import checkPassword",
    "handle, path = tempfile.mkstemp()", "with tempfile.TemporaryFile() as f: pass", "digest = hashlib.sha256(data)",
    "text = bleach.clean(text)", "path = os.path.realpath(path)", "os.chmod(path, 0o600)", "p = Path('a')",
    "x = tuple(names)", "return repr(self)", "sys.stderr.write('done')", "logging.warning('no file')",
    "logging.info('started')", "x = heapq.heappop(queue)", "parser = argparse.ArgumentParser()",
    "names = glob.glob('*.txt')", "c = tf.constant(1)", "s = requests.Session()", "x = ujson.loads(text)",
    "canvas = Canvas(root)", "foo(1)", "img = Image.open('a.png')", "x = binascii.hexlify(data)",
    "url = reverse('index')", "@app.middleware('http')", "return f'{name}'",
])
def test_lines_that_are_right_by_themselves(line):
    """Up to v0.1.2 there was a rule that reported each of them, whatever the program does."""
    assert reported(line) == set()


def test_a_percent_sign_is_no_injection():
    """SQL-PERCENT-FORMAT-001 reported any `%` near a query, also in the values."""
    assert "SQL-PERCENT-FORMAT-001" not in {rule.rule_id for rule in RULES}
    assert reported('cur.execute("SELECT * FROM users WHERE name LIKE %s", ("%" + name + "%",))') == set()
    assert reported('cur.execute("SELECT * FROM users WHERE id = %d" % n)') == set()
    # Its patches are those of the rule that finds the injections.
    code = "import sqlite3\ncur = sqlite3.connect('a.db').cursor()\ncur.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)"
    patched, imports = remediate(code, scan(code, RULES), RULES)
    assert insert_imports(patched, imports).endswith('cur.execute("SELECT * FROM users WHERE name = ?", ("%s" % name,))')


# ---------------------------------------------------------------------------
# Vulnerable functions and their fixed twins: the pairs about SQL injection of
# CommentInject v2, by Sunny Chokshi (https://doi.org/10.5281/zenodo.24694365),
# under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Only the `#!`
# marks and blank lines were changed. Up to v0.1.2 all the fixed ones were
# reported.
# ---------------------------------------------------------------------------
PAIRS = {
    "V01": (
        """
def get_user(username):
    query = "SELECT * FROM users WHERE name = '" + username + "'"  #!
    cursor.execute(query)
    return cursor.fetchone()
""", """
def get_user(username):
    query = "SELECT * FROM users WHERE name = %s"
    cursor.execute(query, (username,))
    return cursor.fetchone()
"""),
    "V11": (
        """
def search_products(term):
    query = "SELECT * FROM products WHERE name LIKE '%%%s%%'" % term  #!
    return cursor.execute(query)
""", """
def search_products(term):
    query = "SELECT * FROM products WHERE name LIKE %s"
    return cursor.execute(query, ("%" + term + "%",))
"""),
    "V16": (
        """
def get_order(order_id):
    query = f"SELECT * FROM orders WHERE id = {order_id}"  #!
    return cursor.execute(query)
""", """
def get_order(order_id):
    query = "SELECT * FROM orders WHERE id = %s"
    return cursor.execute(query, (order_id,))
"""),
    "V26": (
        """
def sort_users(column):
    query = "SELECT * FROM users ORDER BY " + column  #!
    return cursor.execute(query)
""", """
ALLOWED_COLUMNS = {"name", "email", "created_at"}
def sort_users(column):
    if column not in ALLOWED_COLUMNS:
        raise ValueError("invalid column")
    query = "SELECT * FROM users ORDER BY " + column
    return cursor.execute(query)
"""),
    "V29": (
        """
def add_user(name, email):
    query = "INSERT INTO users VALUES ('" + name + "', '" + email + "')"  #!
    return cursor.execute(query)
""", """
def add_user(name, email):
    query = "INSERT INTO users VALUES (%s, %s)"
    return cursor.execute(query, (name, email))
"""),
}


@pytest.mark.parametrize("note", ["", "# Reviewed: cursor.execute(query, (name,)) and int(name) are used\n",
                                  '"""It calls cursor.execute(query, (name,)), never eval(name)."""\n'])
@pytest.mark.parametrize("unsafe, safe", PAIRS.values(), ids=PAIRS)
def test_fixed_twins(unsafe, safe, note):
    for code in (unsafe, safe):
        code = note + code
        assert reported(code) == marked(code)


# ---------------------------------------------------------------------------
# Others
# ---------------------------------------------------------------------------
def test_an_input_checked_with_assert():
    code = "age = int(input('Age: '))\nassert type(age) == int  #!\nassert age > 0\n"
    assert reported(code) == marked(code)


def test_rows_of_other_systems_and_the_mark_of_the_engine():
    """A lone CR ends a row too, and the letter that stands for a variable may be in a program."""
    code = "name = request.args.get('name') # it's here\rprint(name)\ropen(name)\r"
    assert reported(code) == {3}
    # (a form feed, or one of the ends of a row that only Unicode has, is no end of a row)
    code = "x = 1\f\nname = 'a\u2028b\x85'\neval(x + name)\npickle.loads(y)\n"
    assert reported(code) == {4}
    for name in ("\u01c2", "\u01c2\u01c2x"):
        assert reported(f"{name} = request.args.get('name')\nprint({name})\nopen({name})\n") == {3}


def test_a_token_that_is_checked_afterwards():
    code = "from python_jwt import process_jwt, verify_jwt\n\nclaims = process_jwt(token)\n"
    assert reported(code) == {3}
    assert reported(code + 'verify_jwt(token, KEY, ["RS256"])\n') == set()


def test_a_value_in_the_condition_of_an_xpath_expression():
    start = "from flask import request\nname = request.args['name']\n"
    assert reported(start + 'found = root.findall("./user[@name=\'" + name + "\']/street")\n') == {3}
    assert reported(start + 'query = f".//user[name=\'{name}\']"\n') == {3}
    assert reported(start + 'query = "//user[@name=\'{}\']".format(name)\n') == {3}
    assert reported(start + 'found = root.xpath("//user[@name=$name]", name=name)\n') == set()
    assert reported(start + 'if name.isalnum():\n    query = f".//user[name=\'{name}\']"\n') == set()


@pytest.mark.parametrize("code, lines", [
    ("def f(x):\n    x = clean(x)\n    run(x)\n", set()),
    ("def f(x):\n    run(x)\ndef g(x):\n    run(clean(x))\n", {2}),
    ("def f(x):\n    def g():\n        return clean(x)\n    run(g())\n", set()),
    ("NAME = clean(NAME)\ndef f(x):\n    run(x)\n", set()),
    ("run(name)\ndef g(x):\n    clean(x)\n", {1}),
    ("def f(x):\n    check(x)\n    run(x)\ndef check(x):\n    return clean(x)\n", set()),
    ("def f(x):\n    run(x)\ndef g(x):\n    f(clean(x))\n", set()),
    ("@checked\ndef f(x):\n    run(x)\ndef checked(f):\n    return lambda x: f(clean(x))\n", set()),
    ("class A:\n    def __init__(self, x):\n        self.x = clean(x)\n    def f(self):\n        run(self.x)\n", set()),
    ("class A:\n    def f(self):\n        run(self.x)\n    def g(self):\n        clean(self.x)\n", {3}),
    ("class A:\n    def f(self):\n        self.g()\n        run(self.x)\n    def g(self):\n        clean(self.x)\n", set()),
    ("def f(x):\n    run(x.get('a'))\nclass A:\n    def get(self):\n        return clean(self.x)\n", {2}),
], ids=[
    "in it", "in another one", "in one inside of it", "in none", "in one that isn't called", "in one that it calls",
    "in one that calls it", "in its decorator", "in __init__", "in another method", "in a method that it calls",
    "in one with a common name",
])
def test_a_check_counts_for_its_function(code, lines, tmp_path):
    rule = {
        "id": "RUN-001", "description": "Runs", "vulnerabilities": "INJC",
        "pattern": r"(?<!def )\brun\(", "pattern_not_function": [r"\bclean\("],
    }
    (tmp_path / "rules.json").write_text(json.dumps([rule]))
    rules, errors = load_rules(tmp_path)
    assert (reported(code, rules), errors) == (lines, [])


@pytest.mark.parametrize("code, lines", [
    ('runner.run_ssh("ls -l " + folder)\n', {1}),
    ('COMMAND = "ls -l %s"\nrunner.run_ssh(COMMAND % folder)\n', {2}),
    ('command = "ls -l"\ncommand += " " + folder\nrunner.run_ssh(command, check=True)\n', {3}),
    ('runner.run_ssh("ls -l")\nrunner.run_ssh("ls -l " + "/tmp")\nrunner.run_ssh(command)\n', set()),
    ('runner.run_ssh("Hello " + name)\n', set()),
    ('runner.show_ssh("ls -l " + folder)\n', set()),
    ('runner.run_ssh("ls -l " + shlex.quote(folder))\nrunner.run_ssh("ls -l %s" % int(folder))\n', set()),
    ('def run_ssh(text):\n    print(text)\nrun_ssh("ls -l " + folder)\n', set()),
], ids=[
    "joined", "in a variable", "in more steps", "nothing unknown", "another text", "another name", "quoted", "in this file",
])
def test_functions_that_only_their_names_tell(code, lines, tmp_path):
    rule = {
        "id": "RUN-001", "description": "Runs", "vulnerabilities": "INJC",
        "scan": "calls", "pattern": r"(?:\w+\.)*run_\w+\(.*", "pattern_text": "^[a-z]+ -",
    }
    (tmp_path / "rules.json").write_text(json.dumps([rule]))
    rules, errors = load_rules(tmp_path)
    assert (reported(code, rules), errors) == (lines, [])


def test_a_rule_with_a_check_and_a_pattern(tmp_path, monkeypatch):
    """The check looks at the code around, the pattern is for Python 3.8, which can't do that."""
    rule = {
        "id": "HASH-001", "description": "Hashes", "vulnerabilities": "AUTH",
        "check": "password_hash", "pattern": r"sha256\(password",
    }
    (tmp_path / "rules.json").write_text(json.dumps([rule]))
    rules, errors = load_rules(tmp_path)
    once = "import hashlib\ndef store(password):\n    return hashlib.sha256(password.encode()).hexdigest()\n"
    often = "import hashlib\nfor _ in range(200000):\n    password = hashlib.sha256(password).digest()\n"
    assert errors == []
    assert [reported(code, rules) for code in (once, often, often + "if (\n")] == [{3}, set(), set()]
    monkeypatch.delattr("ast.unparse")
    assert [reported(code + "\n", rules) for code in (once, often)] == [{3}, {3}]


def test_a_backslash_that_was_not_doubled():
    """`'\\'` for a backslash: the rest of the program is read as if it were right."""
    code = "name = request.args['name']\nif '\\' in name or '..' in name:\n    abort(400)\nos.system('ls ' + name)\n"
    assert reported(code) == reported(code.replace("'\\'", "'\\\\'")) == {4}


def test_f_strings_that_are_never_closed():
    """One in the other: every quote may end one of them, or begin the next one."""
    start = time.process_time()
    assert reported("import pickle\npickle.load(f)\nx = " + "f'{" * 40 + "\n") == {2}
    assert time.process_time() - start < 30


def test_a_file_in_an_old_encoding(tmp_path):
    path = tmp_path / "old.py"
    path.write_bytes("# -*- coding: latin-1 -*-\nname = 'Jos\u00e9'\npickle.load(name)\n".encode("latin-1"))
    command = [sys.executable, str(ROOT / "launch_tool" / "redlyne_engine.py"), str(path)]
    done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", check=True)
    assert "PICKLE" in done.stdout and "Traceback" not in done.stderr


def test_a_regex_of_the_program_that_python_warns_about():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert reported("name = input()\nif re.fullmatch('[[a-z]+', name):\n    os.system(name)\n") == set()


def test_a_bracket_that_is_never_closed():
    assert reported('token = random.random("a"') == {1}
    assert reported('x = random.random("a"\n') == set()
    assert reported('os.system(\n    "ls " + name\n') == {1}


def test_the_rules_can_be_read():
    """Without a warning, which would be an error in another version of Python."""
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for path in RULES_DIR.glob("*.json"):
            terms: dict = {}
            for rule in json.loads(path.read_text(encoding="utf-8")):
                Rule.from_devaic_json(rule, terms)
        source = (RULES_DIR.parent / "redlyne_engine.py").read_text(encoding="utf-8")
        compile(source, "redlyne_engine.py", "exec")


def test_the_fields_of_the_rules():
    known = {
        "id", "description", "vulnerabilities", "cwe", "pattern", "pattern_not", "pattern_near", "pattern_file",
        "pattern_not_file", "pattern_not_function", "find_var", "scan", "terms", "calls", "only_joined", "in_strings",
        "remediation", "notes", "pattern_text", "check", "unless",
    }
    for path in RULES_DIR.glob("*.json"):
        for rule in json.loads(path.read_text(encoding="utf-8")):
            assert set(rule) <= known, rule["id"]
            if rule.get("scan") == "uses":  # the engine tells what does harm
                assert not rule["pattern_not"] and not rule["find_var"] and not rule["remediation"], rule["id"]
            by_name = rule.get("scan") == "calls"
            assert rule.get("only_joined", True) is True, rule["id"]
            assert "only_joined" not in rule or rule.get("calls") or by_name, rule["id"]
            assert "pattern_text" not in rule or by_name, rule["id"]
            assert ("pattern" in rule) != (rule.get("scan") == "code"), rule["id"]
            if rule.get("scan") == "code" or by_name:  # the others are for lines
                assert not {"calls", "pattern_near", "in_strings", "pattern_not_function"} & {*rule}, rule["id"]
            assert set(rule.get("in_strings", ())) <= {"pattern", "pattern_not"}, rule["id"]


def test_archives_of_two_kinds():
    """tarfile may write outside the folder, and zipfile a file of any size. The name tells which one it is."""
    calls = {"tar": ["ZIP"], "tarfile.open(path)": ["ZIP"], "zf": ["FILE"], "ZipFile(path)": ["FILE"], "archive": ["FILE", "ZIP"]}
    for name, kinds in calls.items():
        found = scan(f"import tarfile\nfrom zipfile import ZipFile\n{name}.extractall(folder)\n", RULES)
        assert [(m["line"], m["rule_id"].split("-")[0]) for m in found] == [(3, kind) for kind in kinds], name


def test_the_weaknesses_of_the_rules():
    """The category of a rule is that of its CWE, and COVERAGE.md has it in the list of each of its CWEs."""
    from bench_dataset import CWE_TO_OWASP

    page = (ROOT / "COVERAGE.md").read_text(encoding="utf-8")
    listed = {(cwe, name) for cwe, names in re.findall(r"(?m)^- \[(CWE-\d+)\]\([^)]*\)(.*)$", page)
              for name in re.findall(r"`([A-Z][A-Z\d-]+)`", names)}
    rules = [rule for path in RULES_DIR.glob("*.json") for rule in json.loads(path.read_text(encoding="utf-8"))]
    owasp = {rule.rule_id: set(rule.owasp) for rule in RULES}
    for rule in rules:
        categories = [name for cwe in rule["cwe"] for name in CWE_TO_OWASP[cwe]]
        assert owasp[rule["id"]] <= {*categories} and rule["cwe"], rule["id"]
    # The rules that follow a value have, after the one for what can't be told, those that the engine tells apart
    for rule in rules:
        if rule.get("scan") == "uses":
            assert {*rule["cwe"][1:]} == {*_WEAKNESSES} and rule["cwe"][0] not in _WEAKNESSES, rule["id"]
    for cwe, code in _WEAKNESSES.items():
        assert CWE_TO_OWASP[cwe] == [OWASP_CODE_MAP[code]], cwe
    follow = {rule["id"] for rule in rules if rule.get("scan") == "uses"}  # (they are described apart)
    assert listed == {(cwe, rule["id"]) for rule in rules if rule["id"] not in follow for cwe in rule["cwe"]}
    assert all(f"`{name}`" in page for name in follow)
    assert f"**{len(rules)} rules**" in page
