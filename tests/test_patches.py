"""
Patches must not break code that works.

The golden files compare text, which can't tell a good patch from one that
breaks the program. Here ordinary snippets are patched and then run, and must
behave as before; where there is no safe rewrite, the code must stay as it is.

Third-party libraries are replaced by small stand-ins: pytest is the only
dependency.

    pytest tests/test_patches.py -v
"""
from __future__ import annotations

import ast
import html
import json
import re
import subprocess
import sys
import time
import types
from dataclasses import replace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ENGINE = ROOT / "launch_tool" / "redlyne_engine.py"
sys.path.insert(0, str(ENGINE.parent))

from redlyne_engine import RULES_DIR, insert_imports, load_rules, remediate, scan, to_engine_result  # noqa: E402
from test_line_rules import over_rows, programs  # noqa: E402

# The rules about `random` only report a program with something to protect, such as a token.
# Their patches are good examples of those that need an import: here any program will do.
RULES = [
    replace(rule, pattern_near=None) if rule.rule_id in ("RANDOM-001", "RANDOM-CHOICE-001") else rule
    for rule in load_rules(RULES_DIR)[0]
]


def patch(code: str, first: int = 1, last: int | None = None, rules: list = RULES) -> str:
    """The file after the user has selected some lines and accepted the patch."""
    rows = code.split("\n")
    last = last or len(rows)
    before = "".join(row + "\n" for row in rows[:first - 1])
    after = "".join("\n" + row for row in rows[last:])
    selected = "\n".join(rows[first - 1:last])
    matches = scan(selected, rules, before, after)
    edit = to_engine_result(matches, selected, rules, before, after)["edit"]
    if edit is None:
        return code
    # VS Code makes both changes at once: the lines are those of the file as it was.
    rows[first - 1:last] = [edit["code"]]
    if edit["imports"]:
        assert edit["imports_line"] < first - 1
        rows.insert(edit["imports_line"], edit["imports"].rstrip("\n"))
    return "\n".join(rows)


# ---------------------------------------------------------------------------
# Stand-ins for the libraries the snippets use
# ---------------------------------------------------------------------------
class Refused(Exception):
    """What flask.abort() raises."""


class Html(str):
    """markupsafe.Markup: whatever is added to it gets escaped."""

    def __add__(self, other):
        return Html(str(self) + escape(other))

    def __radd__(self, other):
        return Html(escape(other) + str(self))


def escape(value):
    return value if isinstance(value, Html) else Html(html.escape(str(value)))


def make_response(body, status=200):
    if not isinstance(body, (str, bytes, dict)):
        raise TypeError("not a valid response")
    return str(body) if isinstance(body, str) else body, status


def yaml_load(stream, Loader):
    return "loaded " + (stream if isinstance(stream, str) else stream.read())


def yaml_safe_load(stream):
    return yaml_load(stream, None)


class Response:
    text = '{"a": 1}'
    status_code = 200

    def __init__(self, verify=True):
        self.verify = verify

    def json(self):
        return json.loads(self.text)


@pytest.fixture(autouse=True)
def request_args(monkeypatch, tmp_path):
    """Install the stand-ins and move to a scratch folder. Returns request.args."""
    args = {"name": "a.txt", "page": "/home", "word": "b", "empty": ""}
    escape_ldap = lambda text: "".join("\\%02x" % ord(c) if c in "*()\\\0" else c for c in text)
    libraries = {
        "flask": dict(
            request=types.SimpleNamespace(args=args, form=args, host="example.com"),
            make_response=make_response,
            redirect=lambda url: "to " + url,
            abort=lambda status: (_ for _ in ()).throw(Refused(status)),
            Flask=lambda name: types.SimpleNamespace(run=lambda **options: sorted(options)),
        ),
        "markupsafe": dict(escape=escape),
        "yaml": dict(
            load=yaml_load, safe_load=yaml_safe_load, dump=lambda data, *a, **k: repr(data),
            Loader="Loader", UnsafeLoader="Unsafe", BaseLoader="Base",
        ),
        "requests": dict(get=lambda url, verify=True, timeout=None: Response(verify)),
        "jsonpickle": dict(decode=json.loads, encode=json.dumps),
        "ldap3": {}, "ldap3.utils": {},
        "ldap3.utils.conv": dict(escape_filter_chars=escape_ldap),
        "ldap3.utils.dn": dict(escape_rdn=lambda text: text[0] + text[1:].replace(",", "\\,")),  # '' is an error
        "ldap": {}, "ldap.filter": dict(escape_filter_chars=escape_ldap),
        "ldap.dn": dict(escape_dn_chars=lambda text: text.replace(",", "\\,")),
        "Crypto": {}, "Crypto.PublicKey": dict(DSA=types.SimpleNamespace(generate=lambda bits: "DSA key")),
        "numpy": dict(random=types.SimpleNamespace(randint=lambda a, b: a)),
    }
    import xml.sax
    libraries["defusedxml"] = {}
    libraries["defusedxml.sax"] = dict(make_parser=xml.sax.make_parser)
    for name, content in libraries.items():
        module = types.ModuleType(name)
        module.__dict__.update(content)
        monkeypatch.setitem(sys.modules, name, module)
        parent, _, child = name.rpartition(".")
        if parent:
            setattr(sys.modules[parent], child, module)

    # The program runs in `app`; the files around it are not for its users.
    for name in ("a.txt", "app_private/a.txt", "app/a.txt", "app/images_private/a.txt", "app/images/a.txt"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("picture" if "images/" in name else "text")
    monkeypatch.chdir(tmp_path / "app")
    return args


def run(code: str, expression: str):
    namespace = {"__name__": "snippet"}
    exec(compile(code, "<snippet>", "exec"), namespace)
    return eval(expression, namespace)


# ---------------------------------------------------------------------------
# Rewrites: patched, and still working
# ---------------------------------------------------------------------------
FLASK = "from flask import Flask, make_response, redirect, request\n"
DATABASE = (
    "import sqlite3\n"
    "cursor = sqlite3.connect(':memory:').cursor()\n"
    "cursor.execute('create table users (id integer, name text)')\n"
    "cursor.execute(\"insert into users values (1, 'ann'), (2, 'bob')\")\n"
)
# Without a name, adding it to a string is an error that this view handles.
MISSING_VALUE = (
    FLASK + "def view():\n    try:\n        name = request.args.get('missing')\n        return make_response({})\n"
    "    except Exception:\n        return 'no name', 400"
)

# What open() raises for a folder: Windows has no error of its own for it.
FOLDER_ERROR = "OSError" if sys.platform == "win32" else "IsADirectoryError"

# rule → [(code, expression that must give the same value before and after)]
REWRITES = {
    "MD5-001": [
        ("import hashlib\ndef digest(data): return hashlib.md5(data).hexdigest()", "type(digest(b'x'))"),
        ("import hashlib\nname = hashlib.md5(b'x').hexdigest()[:16]", "len(name)"),
        ("import hashlib\ndef checksum(data): return hashlib.md5(data).digest()\nx = checksum(b'x') == checksum(b'x')", "x"),
        ('import hashlib\nmd5 = hashlib.md5()\ndef name(data):\n    """The MD5 digest of the data."""\n'
         "    md5.update(data)\n    return md5.hexdigest()", "type(name(b'x'))"),
        ("import hashlib, inspect\ndef name(f):\n    text = str(inspect.signature(f))\n"
         "    return hashlib.md5(text.encode()).hexdigest()", "type(name(name))"),
        # what the program compares it has stored itself
        (DATABASE + "import hashlib\ndef digest(word): return hashlib.md5(word.encode()).hexdigest()\n"
         "def add(name, word): cursor.execute('insert into words values (?, ?)', (name, digest(word)))\n"
         "def check(name, word):\n    row = cursor.execute('select word from words where name = ?', (name,)).fetchone()\n"
         "    return row[0] == digest(word)\ncursor.execute('create table words (name text, word varchar(200))')\n"
         "add('bob', 'x')", "check('bob', 'x'), check('bob', 'y')"),
    ],
    "SHA1-001": [
        ("import hashlib\nh = hashlib.sha1()\nh.update(b'x')", "type(h.hexdigest())"),
    ],
    "RANDOM-001": [
        ("import random\ndef roll(): return random.randint(3, 3)", "roll()"),
        ("import random\nitems = [1, 2, 3]\nrandom.shuffle(items)", "sorted(items)"),
        ("import random, time\nrandom.seed(time.time())\nx = random.randint(3, 3)", "x"),
        ("import random\nrandom.seed()\nx = random.randint(3, 3)", "x"),
        ("import random\nx = random.randint(4, 4)  # no need for random.seed(42)", "x"),
        ("import random\nclass Dice:\n    random = True\n    def roll(self): return random.randint(5, 5)", "Dice().roll()"),
    ],
    "RANDOM-CHOICE-001": [
        ("import random\ntoken = ''.join(random.choice('a') for _ in range(9))", "token"),
        ("import random\ntoken = ''.join(random.choices('a', k=9))", "token"),
    ],
    "DSA-001": [
        ("from Crypto.PublicKey import DSA\nkey = DSA.generate(1024)", "key"),
    ],
    "SSL-METHOD-001": [
        ("import ssl\ncontext = ssl.SSLContext(ssl.PROTOCOL_TLSv1)", "context.verify_mode.name"),
        ("import ssl\ncontext = ssl.SSLContext(protocol=ssl.PROTOCOL_TLSv1)", "context.verify_mode.name"),
    ],
    "EVAL-001": [
        ("def parse(text): return eval(text)", "parse('[1, 2]')"),
        ("def parse(row): return eval(row['value'].strip())", "parse({'value': ' {1: 2} '})"),
        ("import base64\ndef parse(text): return eval(base64.b64decode(text).decode())", "parse('WzFd')"),
        ("import subprocess\ndef parse(command): return eval(subprocess.check_output(command, text=True))",
         "parse([__import__('sys').executable, '-c', 'print([1])'])"),
    ],
    "XML-SAX-MAKE-PARSER-001": [
        ("import xml.sax\nparser = xml.sax.make_parser()", "type(parser).__name__"),
        ("import xml.sax\nfrom xml.sax.handler import feature_external_ges\nparser = xml.sax.make_parser()\n"
         "parser.setFeature(feature_external_ges, True)", "parser.getFeature(feature_external_ges)"),
    ],
    "YAML-LOAD-001": [
        ("import yaml\ndef read(path):\n    with open(path, encoding='utf-8') as f:\n        return yaml.load(f)",
         None),  # PyYAML 6 has no load() without a Loader
        ("import yaml\ndata = yaml.load('a: 1', Loader=yaml.Loader)", "data"),
        ("import yaml\ndata = yaml.load(\n    'a: 1',\n    Loader=yaml.UnsafeLoader,\n)", "data"),
        ("try:\n    import yaml\nexcept ImportError:\n    yaml = None\nx = yaml.load('[1]', Loader=yaml.Loader)", "x"),
        ("import yaml\ntry:\n    from yaml import CLoader as Loader\nexcept ImportError:\n    from yaml import Loader\n"
         "x = yaml.load(\n    '[1]',\n    Loader=Loader,\n)", "x"),
    ],
    "OPEN-PATH-CONCAT-001": [
        ("def read(name):\n    return open('images/' + name).read()", "read('a.txt')"),
        ("def read(name):\n    f = open('images/' + name + '.txt', 'r')\n    return f.read()", "read('a')"),
        ("def read(name):\n    try:\n        return open('images/' + name).read()\n"
         "    except IOError:\n        return 'none'", "read('missing.txt')"),
        ("def read(name):\n    try:\n        return open('images/' + name).read()\n"
         f"    except {FOLDER_ERROR}:\n        return open('images/' + name + 'a.txt').read()", "read('')"),
    ],
    "OPEN-REQUEST-DIRECT-001": [
        (FLASK + "def view():\n    return open('images/' + request.args.get('name'), 'rb').read()", "view()"),
    ],
    "OPEN-USER-VAR-001": [
        (FLASK + "def view():\n    path = request.args.get('name')\n"
         "    with open(path, 'r') as f:\n        return f.read()", "view()"),
        (FLASK + "def view():\n    path = request.args.get('empty')\n    try:\n        return open(path, 'r').read()\n"
         "    except FileNotFoundError:\n        return 'none'", "view()"),
    ],
    "OS-REMOVE-USER-INPUT-001": [
        (FLASK + "import os\ndef view():\n    path = request.args.get('name')\n    os.remove(path)\n"
         "    open(path, 'w').close()\n    return os.listdir('.')", "sorted(view())"),
    ],
    "SUBPROCESS-CONCAT-001": [
        (FLASK + "import os\ndef view():\n    word = request.args.get('word')\n"
         "    return os.system('echo ' + word)", "view()"),
    ],
    "DEBUG-TRUE-001": [
        (FLASK + "app = Flask(__name__)\nran = app.run(host='::', debug = True)", "ran"),
        (FLASK + "app = Flask(__name__)\napp.debug = True", "type(app).__name__"),
        (FLASK + "app = Flask(__name__)\nif __name__ != 'module':\n    ran = app.run(port=80, debug=True)", "ran"),
    ],
    "MAKE-RESPONSE-IDENT-001": [
        (FLASK + "def view():\n    name = request.args.get('name')\n    return make_response(name)", "view()"),
        (MISSING_VALUE.format("name"), "view()"),
    ],
    "MAKE-RESPONSE-CONCAT-001": [
        (FLASK + "def view():\n    name = request.args.get('name')\n"
         "    return make_response('<b>Hi</b> ' + name, 201)", "view()"),
        # the function has the name of its variable
        (FLASK + "def name():\n    name = request.args.get('name')\n    return make_response('Hi ' + name)", "name()"),
        (MISSING_VALUE.format("'Hi ' + name"), "view()"),
    ],
    "MAKE-RESPONSE-HTML-CONCAT-001": [
        (FLASK + "def view():\n    name = request.args.get('name')\n"
         "    return make_response('<h1>' + name + '</h1>')", "view()"),
        (MISSING_VALUE.format("'<h1>' + name + '</h1>'"), "view()"),
    ],
    "MAKE-RESPONSE-FSTRING-001": [
        (FLASK + "def view():\n    name = request.args.get('name')\n    log = f'{name}'\n"
         "    return make_response(f\"<h1>{name}</h1>\"), log", "view()"),
        (MISSING_VALUE.format('f"Hi {name}"'), "view()"),
        (FLASK + "def view():\n    x = request.args.get('name')\n    return make_response(f\"{{x}} {x}\")", "view()"),
    ],
    "REDIRECT-VAR-CONCAT-001": [
        (FLASK + "def view():\n    page = request.args.get('page')\n    return redirect(page)", "view()"),
        (FLASK + "def view():\n    page = request.args.get('next') or '/'\n    return redirect(page)", "view()"),
    ],
    "SQL-VALUE-IN-QUERY-001": [
        (DATABASE + "def find(name): return cursor.execute(\"select * from users where name = '%s'\" % name).fetchall()",
         "find('bob')"),
        (DATABASE + "def find(*a):\n    cursor.execute(\"select * from users where name = '%s' and id > '%s'\" % (a[0], a[1]))\n"
         "    return cursor.fetchall()", "find('bob', 1)"),
        (DATABASE + "def add(i, name):\n    cursor.execute(\"insert into users values ('%s', '%s')\" % (i, name))\n"
         "    return cursor.execute('select * from users').fetchall()", "add(3, 'eve')"),
        (DATABASE + "def find(name):\n    x = cursor.execute(\"select id from users where name = '%s'\" % name)"
         ".fetchone() or 'no user %s' % name\n    return x", "find('bob'), find(None), find(7)"),
        # a row is a tuple with one value for the only %s
        (DATABASE + "cursor.execute('select name from users where id = 2')\nrow = cursor.fetchone()\n"
         "cursor.execute(\"select id from users where name = '%s'\" % row)\nx = cursor.fetchall()", "row, x"),
        (DATABASE + "def find(*names):\n    cursor.execute(\"select id from users where name = '%s'\" % names)\n"
         "    return cursor.fetchall()", "find('bob')"),
        (DATABASE + "def find(str):\n    cursor.execute(\"select id from users where name = '%s'\" % str.strip())\n"
         "    return cursor.fetchall()", "find(' bob ')"),
    ],
    "LDAP-FORMAT-INJECTION-001": [
        (f"import {library}\nfrom flask import request\ndef view(key):\n    user = request.args.get(key)\n"
         f"    return '{text}'.format(user)", "view('word'), view('missing'), view('empty')")
        for library in ("ldap", "ldap3") for text in ("(&(class=x)(uid={}))", "uid={},dc=example", "dc={}")
    ],
    "REQUESTS-VERIFY-001": [
        ("import requests\npage = requests.get('https://x.org', verify=False)", "page.json()"),
        ("import requests\ndef fetch(url):\n    if url.startswith('https://'):\n"
         "        return requests.get(url, verify=False).json()", "fetch('https://x.org')"),
        ("import requests\npage = requests.get('https://x.org', timeout=3, verify = False)", "page.json()"),
        (FLASK + "import requests\napp = Flask(__name__)\npage = requests.get('https://x.org', verify=False)\n"
         "app.run(host='127.0.0.1')", "page.json()"),
    ],
    "CREATE-UNVERIFIED-CONTEXT-001": [
        ("import ssl\ncontext = ssl._create_unverified_context()", "type(context).__name__"),
        ("import ssl\nif __name__ != 'module':\n    context = ssl._create_unverified_context()", "type(context).__name__"),
        ("import ssl\ncontext = ssl._create_unverified_context()\nif context: x = 1", "x"),
    ],
    "CHECK-HOSTNAME-001": [
        ("import ssl\ncontext = ssl.create_default_context()\ncontext.check_hostname = False\n"
         "context.verify_mode = ssl.CERT_NONE", "type(context).__name__"),
    ],
    "PICKLE-FAILURE-001": [  # for whoever sends JSON
        ("import pickle\ndef read(data): return pickle.loads(data)", None),
    ],
    "JSONPICKLE-DECODE-001": [
        ("import jsonpickle\ndef read(text): return jsonpickle.decode(text)", "read('[1]')"),
    ],
}
# These give back what they match: only the comment matters.
ADVICE_ONLY = {"EXEC-001", "PASSWORD-FAST-HASH-001"}


@pytest.mark.parametrize(
    "rule_id, code, expression",
    [(rule_id, *case) for rule_id, cases in REWRITES.items() for case in cases],
)
def test_patched_code_still_works(rule_id, code, expression):
    assert rule_id in {m["rule_id"] for m in scan(code, RULES)}
    patched = patch(code)
    assert patched != code
    result = run(patched, expression or "None")
    if expression:
        assert result == run(code, expression)


def test_calls_over_several_rows():
    """They get the same rewrite as on one row, or none."""
    def rewrite(code, but=None):
        matches = [m for m in scan(code, RULES) if m["line"] != but]
        return ast.dump(ast.parse(insert_imports(*remediate(code, matches, RULES))))

    same = 0
    for code in (case[0] for cases in REWRITES.values() for case in cases):
        for row, _, new in over_rows(code):
            patched, whole = rewrite(new), rewrite(code)
            same += patched == whole
            assert patched in (whole, rewrite(code, but=row), ast.dump(ast.parse(code))), new
    assert same > 50


def test_every_rule_that_rewrites_code_has_a_case():
    rewriting = {
        rule.rule_id for rule in RULES for rem in rule.remediations
        if re.sub(r"\\(.)", r"\1", rem.source.pattern) != rem.replacement
    }
    assert rewriting - ADVICE_ONLY == set(REWRITES), "add a snippet that runs the patch to REWRITES"


# ---------------------------------------------------------------------------
# No safe rewrite: the comment is shown, the code stays
# ---------------------------------------------------------------------------
def respond(body: str, argument: str = "'x'") -> str:
    return FLASK + f"def view():\n    x = request.args.get({argument})\n    {body}"


CONTEXT = "import ssl\nc = ssl.create_default_context()\nc.check_hostname = False\nc.verify_mode = ssl.CERT_NONE\n"

UNTOUCHED = {
    # another object with the same name
    "own eval": "def eval(x):\n    return x\neval(data)",
    "numpy.random": "from numpy import random\nx = random.randint(1, 6)",
    "random of numpy, imported with all the rest": "from numpy import *\nx = random.randint(0, 10, 5)",
    "random of numpy, imported on a line of its own": "from numpy import (\n    array,\n    random,\n)\nx = random.randint(1, 6)",
    "own module called secrets": "import random\nfrom secrets import API_KEY\nx = random.choice('ab')",
    "ECDSA is not DSA": "x = ECDSA.generate(256)",
    "ruamel.yaml": "from ruamel.yaml import YAML\nyaml = YAML(typ='unsafe')\nx = yaml.load(text)",
    "name of the new import is a parameter": "import random\ndef pick(items, secrets):\n    return random.choice(items)",
    "new import that the function hides until later": (
        "def read(name):\n    text = open('images/' + name).read()\n    import os\n    return os.path.basename(name), text"
    ),
    "new import that the function hides, and may not run": (
        "import random\ndef pick(items, safe):\n    if safe:\n        import secrets\n        return secrets.choice(items)\n"
        "    return random.choice(items)"
    ),
    "module deleted by the program": (
        "import os\nHOME = os.getcwd()\ndel os\ndef read(name):\n    return open('images/' + name).read()"
    ),
    # the new function can't do the same
    "eval of an expression": "x = eval(a + '1')",
    "eval with names": "x = eval(text, {'a': 1})",
    "eval of a function name": "x = eval(name)(1)",
    "eval of compiled code": "code = compile(text, 'text', 'eval')\nx = eval(code)",
    "eval that expects a NameError": "try:\n    x = eval(text)\nexcept (NameError, SyntaxError):\n    x = text",
    "eval that ignores a NameError": "import contextlib\nwith contextlib.suppress(NameError):\n    x = eval(text)",
    "eval that expects a division by zero": "try:\n    x = eval(text)\nexcept ZeroDivisionError:\n    x = None",
    "eval of bytes": "import subprocess\nx = eval(subprocess.check_output(command))",
    "eval of a file read as bytes": "x = eval(path.read_bytes())",
    "eval of a request body": "def do_POST(self):\n    x = eval(self.rfile.read(9))",
    "eval of a file opened as bytes": "with open(name, 'rb') as f:\n    x = eval(f.read())",
    "eval of repr()": "x = eval(repr(y))",
    "eval of a class name": "kind = eval(name)\nif kind:\n    x = kind(1)",
    "eval of what repr() wrote": "file.write(repr(data))\nx = eval(text)",
    "yaml with its own loader": "import yaml\nx = yaml.load(text, Loader=MyLoader)",
    "loader of another module": "import yaml\nfrom app import Loader\nx = yaml.load(text, Loader=Loader)",
    "loader chosen by the caller": (
        "import yaml\ndef read(\n    text,\n    Loader=yaml.Loader,\n):\n    return yaml.load(text, Loader=Loader)"
    ),
    "all the arguments in a list": (
        "import jsonpickle, pickle, yaml\nx = yaml.load(*args)\ny = pickle.loads(*args)\nz = jsonpickle.decode(*args)"
    ),
    "yaml round trip": "import yaml\ntext = yaml.dump(data)\nx = yaml.load(text, Loader=yaml.Loader)",
    "yaml with its own tags": "import yaml\nyaml.add_constructor('!env', env)\nx = yaml.load(text, Loader=yaml.Loader)",
    "seed for reproducible numbers": "import random\nrandom.seed(42)\nx = random.random()",
    "seed chosen by the caller": "import random\ndef roll(seed):\n    random.seed(seed)\n    return random.randint(1, 6)",
    "seed that changes every day": "import random, time\nrandom.seed(int(time.time() // 86400))\nx = random.choice(words)",
    "seed of the day": (
        "import datetime, random\nrandom.seed(datetime.date.today().toordinal())\nx = random.choice(words)"
    ),
    "seed that may be given": "import random, time\nrandom.seed(seed or time.time())\nx = random.random()",
    "seed set by a library": "import random\nfrom transformers import set_seed\nset_seed(1)\nx = random.random()",
    "state of the generator": "import random\nrandom.setstate(state)\nx = random.random()",
    "random compiled by numba": "import random\nfrom numba import njit\n@njit\ndef roll():\n    return random.random()",
    "random replaced in a test": (
        "import random\nfrom unittest.mock import patch\nwith patch('random.randint', return_value=6):\n"
        "    assert random.randint(1, 6) == 6"
    ),
    "digest of a fixed length": "import hashlib, uuid\nx = uuid.UUID(hashlib.md5(b'x').hexdigest())",
    "digest for a cipher": "import hashlib\nx = AES.new(hashlib.md5(password).digest(), mode)",
    "digest read from a file": "import hashlib\nx = file.read(16) == hashlib.md5(data).digest()",
    "digest with a known value": "import hashlib\nx = hashlib.md5(data).hexdigest() == '900150983cd24fb0d6963f7d28e17f72'",
    "digest that comes with a file": (
        "import hashlib\ndef verify(path, expected_md5):\n"
        "    return hashlib.md5(open(path, 'rb').read()).hexdigest() == expected_md5"
    ),
    "digest checked against the one of a download": (
        "import hashlib\nif hashlib.sha1(data).hexdigest() != release.checksum:\n    raise ValueError('corrupted file')"
    ),
    "digest whose length is checked": "import hashlib\nassert len(hashlib.sha1(data).digest()) == 20",
    "digest as a number": "import hashlib\nx = int(hashlib.md5(data).hexdigest(), 16) / (1 << 128)",
    "digest in a column of its length": "import hashlib\ncolumn = String(40)\nx = hashlib.sha1(b'x').hexdigest()",
    "digest followed by something else": "import hashlib\nsalt = secret[20:]\nx = hashlib.sha1(password + salt).digest()",
    "digest that is only compared": "import hashlib\ndef check(data, known):\n    return hashlib.md5(data).digest() == known",
    "digest that is only compared, further down": (
        "import hashlib\ndef check(data, known):\n    digest = hashlib.sha1(data).hexdigest()\n    return known != digest"
    ),
    "digest that is only compared, when it is complete": (
        "import hashlib\ndef check(blocks, known):\n    h = hashlib.md5()\n    for block in blocks:\n        h.update(block)\n"
        "    return h.hexdigest() == known"
    ),
    "digest that is only compared, in constant time": (
        "import hashlib, hmac\ndef check(data, known):\n    h = hashlib.md5(data)\n    return hmac.compare_digest(known, h.digest())"
    ),
    "digest that is only looked for": (
        "import hashlib\nword = hashlib.md5(word.encode()).hexdigest()\n"
        "cursor.execute('select * from users where name = ? and word = ?', (name, word))"
    ),
    "digest that is only looked for, with an ORM": (
        "import hashlib\nuser = User.query.filter_by(name=name, word=hashlib.md5(word).hexdigest()).first()"
    ),
    "digest prescribed by others": "import hashlib\nx = 'https://gravatar.com/avatar/' + hashlib.md5(mail).hexdigest()",
    "two digests in a file name": (
        "import hashlib\nx = hashlib.md5(a)\ny = hashlib.md5(b)\nname = f'{x.hexdigest()}_{y.hexdigest()}.json'"
    ),
    "digests that must match": "import hashlib, hmac\nx = hashlib.md5(a).digest() == hmac.new(k, a, hashlib.md5).digest()",
    "hashes made with fewer iterations": "import hashlib\nx = hashlib.pbkdf2_hmac('sha256', password, salt, 1000)",
    "check for old TLS versions": "import ssl\nx = version in (ssl.PROTOCOL_SSLv3, ssl.PROTOCOL_TLSv1)",
    "old TLS version as an option": "import ssl\nif old:\n    c = ssl.SSLContext(ssl.PROTOCOL_TLSv1)",
    "old TLS version in a match": (
        "import ssl\nmatch version:\n    case 1:\n        c = ssl.SSLContext(ssl.PROTOCOL_TLSv1)"
    ),
    "old TLS version that must be refused": (
        "import pytest, ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\nwith pytest.raises(ssl.SSLError):\n    connect(c)"
    ),
    "search for servers with an old TLS version": (
        "import ssl\ndef accepts_tls10(host):\n    c = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n    return connect(host, c)"
    ),
    "old TLS version as the last resort": (
        "import ssl\ntry:\n    s = connect()\nexcept ssl.SSLError as error:\n    print(error)\n"
        "s = s or connect(ssl_version=ssl.PROTOCOL_TLSv1)"
    ),
    "old TLS version with its ciphers": (
        "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\nc.set_ciphers('DEFAULT:@SECLEVEL=0')"
    ),
    "pyOpenSSL": "from OpenSSL import SSL\nc = SSL.Context(SSL.TLSv1_METHOD)",
    "os.system with a pipe": "import os\nos.system(command)",
    "arguments that may be a glob": "import os\ndef ls(path):\n    os.system('ls ' + path)",
    "glob as the default": respond("import os\n    os.system('ls ' + x)", "'x', '*.txt'"),
    "variable that other functions change": (
        "import os, sys\npath = sys.argv[1]\ndef reset():\n    global path\n    path = '*.txt'\nos.system('ls ' + path)"
    ),
    # the data would not be readable any more
    "pickle round trip": "import pickle\ntext = pickle.dumps(data)\nx = pickle.loads(text)",
    "pickle file": "import pickle\nwith open('model', 'rb') as f:\n    x = pickle.load(f)",
    "pickle file, read first": "import pickle\nwith open('model', 'rb') as f:\n    data = f.read()\nx = pickle.loads(data)",
    "pickle file, read at once": "import pickle\nx = pickle.loads(path.read_bytes())",
    "pickle key with a #": "import pickle\ndb['#' + key] = pickle.dumps(data)\nx = pickle.loads(db['#' + key])",
    "pickle read from somewhere else": "import pickle\nx = pickle.loads(connection.read())",
    "pickled log records": "import logging, pickle\nx = logging.makeLogRecord(pickle.loads(data))",
    "pickle errors": "import pickle\ntry:\n    x = pickle.loads(data)\nexcept pickle.UnpicklingError:\n    x = None",
    "jsonpickle round trip": "import jsonpickle\nx = jsonpickle.decode(jsonpickle.encode(data))",
    "jsonpickle round trip, with a function that is passed on": (
        "import jsonpickle\nx = jsonpickle.decode(text)\nsave(map(jsonpickle.encode, items))"
    ),
    # it might always fail
    "jwt that has expired": (
        "import jwt\nx = jwt.decode(token, key, algorithms=['HS256'], options={'verify_signature': False})"
    ),
    "context without CA certificates": (
        "import ssl\nc = ssl._create_unverified_context()\nc.check_hostname = False\nc.verify_mode = ssl.CERT_NONE"
    ),
    "TLS without a host name": CONTEXT + "s = c.wrap_socket(sock)",
    "TLS with a host name that may be missing": (
        CONTEXT + "def connect(sock, server_hostname=None):\n    return c.wrap_socket(sock, server_hostname=server_hostname)"
    ),
    "wrap_socket() called by others": CONTEXT + "connect(wrap=c.wrap_socket)",
    "checks turned off in other ways too": CONTEXT + "http = urllib3.PoolManager(ssl_context=c, cert_reqs='CERT_NONE')",
    "checks turned off by the caller": CONTEXT + "page = client.get(url, verify=False)",
    "checks set by the library": (
        CONTEXT + "class Adapter(HTTPAdapter):\n    def init_poolmanager(self, *args):\n"
        "        super().init_poolmanager(*args, ssl_context=c)"
    ),
    "certificate checked by the program": (
        CONTEXT + "s = c.wrap_socket(sock, server_hostname=host)\nassert s.getpeercert(True) == KNOWN"
    ),
    "context of a server too": CONTEXT + "c.load_cert_chain('server.pem')",
    "TLS server": (
        "import ssl\nc = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)\nc.check_hostname = False"
    ),
    "TLS server or client": (
        "import ssl\ndef context(purpose):\n    c = ssl.create_default_context(purpose)\n    c.check_hostname = False\n    return c"
    ),
    "checks chosen by the caller": (
        "import ssl\ndef context(mode):\n    c = ssl.create_default_context()\n    c.check_hostname = False\n"
        "    c.verify_mode = mode\n    return c"
    ),
    "TLS checks as an option": (
        "import ssl\nc = ssl.create_default_context()\nif args.k:\n    c.check_hostname = False\n"
        "    c.verify_mode = ssl.CERT_NONE"
    ),
    "TLS checks as an option, the other way round": (
        "import ssl\ndef context(verify):\n    c = ssl.create_default_context()\n    if verify:\n        return c\n"
        "    c.check_hostname = False\n    c.verify_mode = ssl.CERT_NONE\n    return c"
    ),
    "TLS checks as an option, below a text": (
        CONTEXT.replace("c.check", "if k:\n    print('''\nWARNING\n''')\n    c.check").replace("c.verify", "    c.verify")
    ),
    "certificate made for another name": (
        "import ssl\nc = ssl.create_default_context(cafile='ca.pem')\nc.check_hostname = False"
    ),
    "certificate made for another name, with the CA further down": (
        "import ssl\nc = ssl.create_default_context()\nc.check_hostname = False\nc.load_verify_locations('ca.pem')"
    ),
    "certificate made for another name, but checked": (
        "import ssl\nc = ssl.create_default_context()\nc.check_hostname = False\nc.verify_mode = ssl.CERT_REQUIRED"
    ),
    "TLS checks only with a CA of one's own": CONTEXT + "if own:\n    c.load_verify_locations(own)\n    c.verify_mode = ssl.CERT_REQUIRED",
    "unverified TLS as an option, after a comment": "import ssl\nif k:\n# only for tests\n    c = ssl._create_unverified_context()",
    "unverified TLS as an option, on one line": "import ssl\nc = ssl._create_unverified_context() if k else None",
    "unverified TLS as an option, on three lines": "import ssl\nc = (ssl._create_unverified_context()\n     if k\n     else None)",
    "TLS checks as an option, on one line": (
        "import ssl\nc = ssl.create_default_context()\nc.check_hostname = False if k else True\n"
        "c.verify_mode = ssl.CERT_NONE if k else ssl.CERT_REQUIRED"
    ),
    "unverified TLS as an option": "import ssl\nif checks:\n    c = None\nelse:\n    c = ssl._create_unverified_context()",
    "unverified TLS if there is no other context": "import ssl\nc = c or ssl._create_unverified_context()",
    "unverified TLS if there is another context": "import ssl\nc = c and ssl._create_unverified_context()",
    "unverified TLS before anything else": "import ssl\nc = ssl._create_unverified_context() or default",
    "unverified TLS as an option, after the other": "import ssl\nc = default if checks else ssl._create_unverified_context()",
    "TLS checks that depend on something": CONTEXT.replace("CERT_NONE", "CERT_NONE if k else mode").replace("False", "False if k else checks"),
    "unverified TLS as an option, on two lines": (
        "import ssl\nc = (ssl.create_default_context() if checks\n     else ssl._create_unverified_context())"
    ),
    "unverified TLS after the case with checks": (
        "import ssl\ndef context(live):\n    if live:\n        return ssl.create_default_context()\n"
        "    return ssl._create_unverified_context()"
    ),
    "unverified TLS as the last resort": (
        "import ssl\ntry:\n    s = connect()\nexcept OSError:\n    s = connect(ssl._create_unverified_context())"
    ),
    "create_default_context() replaced by the program": (
        "import ssl\nssl.create_default_context = lambda: ssl._create_unverified_context()"
    ),
    "request without checks as an option": "import requests\nif args.k:\n    r = requests.get(url, verify=False)",
    "request without checks as an option, on one line": "import requests\nr = requests.get(url, verify=False if k else CA)",
    "request without checks as the last resort": (
        "import requests\ntry:\n    r = requests.get(url)\nexcept requests.exceptions.SSLError:\n    r = None\n"
        "r = r or requests.get(url, verify=False)"
    ),
    "request without checks after the case with checks": (
        "import requests\ndef read(url):\n    if live:\n        return requests.get(url, timeout=9)\n"
        "    return requests.get(url, timeout=9, verify=False)"
    ),
    "request without checks before the case with checks": (
        "import requests\ndef read(url):\n    if not live:\n        pass\n    r = requests.get(url, verify=False)\n"
        "    return r if r.ok else requests.get(url)"
    ),
    "request with the checks asked for, and then without": (
        "import requests\ndef read(url):\n    if live:\n        return requests.get(url, verify=True)\n"
        "    return requests.get(url, verify=False)"
    ),
    "request without checks, or with the checks asked for": (
        "import requests\ndef read(url):\n    if not live:\n        pass\n    r = requests.get(url, verify=False)\n"
        "    print(r.ok)\n    return requests.get(url, verify=True)"
    ),
    "server on this machine": "import requests\nr = requests.get('https://localhost:8443/', verify=False)",
    "server in a private network": "import requests\nr = requests.get('https://192.168.1.1/', verify=False)",
    "verify=False sent to the server": "import requests\nr = requests.post(url, json=dict(verify=False))",
    # not what it looks like
    "no LDAP at all": "import os\nx = '(id={})'.format(name)",
    "ldap3 is not in use": "from django_auth_ldap import config\nx = '(uid={})'.format(name)",
    "debug flag of an app that is no web application": (
        "class App:\n    def run(self, debug=False):\n        return debug\napp = App()\napp.run(debug=True)"
    ),
    "debug flag set together with another": FLASK + "app = Flask(__name__)\napp.testing = app.debug = True",
    "debug mode as an option": FLASK + "app = Flask(__name__)\nif args.k:\n    app.run(debug=True)",
    "debug mode as an option, the other way round": (
        FLASK + "app = Flask(__name__)\nif live:\n    serve(app)\nelse:\n    app.run(debug=True)"
    ),
    "debug mode as an option, on one line": FLASK + "app = Flask(__name__)\napp.run(debug=True) if DEV else serve(app)",
    "debug flag as an option": FLASK + "app = Flask(__name__)\nif DEV:\n    app.debug = True",
    "table names are no parameters": DATABASE + "cursor.execute(\"select * from %s where name = '%s'\" % (table, name))",
    "column names are no parameters": DATABASE + "cursor.execute(\"select '%s' from users where name = '%s'\" % (column, name))",
    "numbers are no text": DATABASE + "cursor.execute(\"select * from users where id = %d and name = '%s'\" % (i, name))",
    "quotes doubled already": (
        DATABASE + "x = name.replace(\"'\", \"''\")\ncursor.execute(\"select * from users where name = '%s'\" % x)\n"
        "cursor.execute(\"select * from users where name = '%s'\" % name)"
    ),
    "part of a string is no parameter": DATABASE + "cursor.execute(\"select * from users where name like '%s%%'\" % x)",
    "quotes in a string": DATABASE + "cursor.execute(\"select * from t where a = '%s''s'\" % a)",
    "a quote at the end of a string": DATABASE + "cursor.execute(\"select * from t where a = '%s'''\" % a)",
    "unknown database": "from app import cursor\ncursor.execute(\"select * from t where a = '%s'\" % a)",
    "database named in a comment": (
        "from app import cursor  # made by sqlite3.connect()\ncursor.execute(\"select * from t where a = '%s'\" % a)"
    ),
    "database named in a message": (
        "from app import cursor\nprint('sqlite3 or pymysql')\ncursor.execute(\"select * from t where a = '%s'\" % a)"
    ),
    "SQLAlchemy": DATABASE + "session.execute(\"select * from t where a = '%s'\" % a)",
    "module of the program called like a database": (
        "from utils.mysql import Mysql\nconnection = Mysql()\nconnection.execute(\"select * from t where a = '%s'\" % a)"
    ),
    "database that is there for its errors": (
        "import sqlite3\nfrom app import db\ntry:\n    db.execute(\"select * from t where a = '%s'\" % a)\n"
        "except sqlite3.Error:\n    pass"
    ),
    "two databases": DATABASE + "import pymysql\ncursor.execute(\"select * from t where a = '%s'\" % a)",
    "text without quotes may be anything": DATABASE + "cursor.execute('select * from users where id = %s' % i)",
    "more than one value": (
        DATABASE + "names = \"','\".join(names)\ncursor.execute(\"insert into users values ('%s')\" % names)"
    ),
    "a list of values": DATABASE + "cursor.execute(\"select * from users where name in ('%s')\" % names)",
    "execute() without parameters": (
        "import sqlite3\nclass Database:\n    def execute(self, query):\n        return self.cursor.execute(query)\n"
        "Database().execute(\"select * from users where name = '%s'\" % name)"
    ),
    # only what comes from the user is sure to have no wildcards and no more than one component
    "LDAP filter with a wildcard": "import ldap3\ndef find(name='*'):\n    return '(uid={})'.format(name)",
    "LDAP name of any depth": "import ldap3\nx = 'dc={}'.format(',dc='.join(parts))\ny = 'dc={}'.format(x)",
    "LDAP filter without parentheses": (
        "import ldap\nfrom flask import request\ndef view():\n    x = request.args.get('x')\n    return 'uid={}'.format(x)"
    ),
    "LDAP library that may be missing": (
        "from flask import request\ntry:\n    import ldap3\nexcept ImportError:\n    ldap3 = None\n"
        "def view():\n    x = request.args.get('x')\n    return '(uid={})'.format(x)"
    ),
    # only what comes from the user, as a string, can be escaped or checked
    "content type in a constant": respond("r = make_response(x)\n    r.mimetype = PLAIN_TEXT\n    return r"),
    "field of a JSON response": respond("return make_response({'text': 'Hi ' + x, 'ok': True}, 200)"),
    "make_response() of the program": (
        "from flask import jsonify, request\ndef make_response(data):\n    return jsonify(data=data)\n"
        "def view():\n    x = request.args.get('x')\n    return make_response(x)"
    ),
    "value escaped already": respond("x = html.escape(x)\n    return make_response(f\"<p>{x}</p>\")"),
    "make_response() that may be of the program": (
        "from flask import request\nfrom helpers import *\ndef view():\n    x = request.args.get('x')\n    return make_response(x)"
    ),
    "method called make_response": respond('return self.make_response(f"Hi {x}")'),
    "function called _make_response": respond('return _make_response(f"Hi {x}")'),
    "headers of another module": respond("return make_response('Hi ' + x, 200, PLAIN_TEXT)"),
    "HTML of the program as the default": respond("return make_response(x)", "'x', '<b>none</b>'"),
    "escape() is not enough in a script": respond("return make_response('<script>a = ' + x + '</script>')"),
    "escape() is not enough in a script, with an f-string": respond('return make_response(f"<script>a = {x}</script>")'),
    "escape() is not enough in an attribute": respond("return make_response('<a href=' + x + '>a</a>')"),
    "escape() is not enough in a link": respond("return make_response(f\"<a href='{x}'>a</a>\")"),
    "str is a variable": (
        FLASK + "def view():\n    str = request.args.get('str')\n    return make_response('Hi ' + str)"
    ),
    "redirect to a site the program chose": respond("return redirect(x)", "'x', 'https://example.org'"),
    "redirect only if there is a page": respond("return redirect(x) if x else redirect(\n        '/home')"),
    "request with the name of its module": (
        "import flask\nfrom flask import redirect\ndef view():\n    x = flask.request.args.get('x')\n    return redirect(x)"
    ),
    "request in an attribute": respond("x = self.request.args.get('x')\n    return redirect(x)").replace(
        "    x = request.args.get('x')\n", "", 1
    ),
    "request of another module": (
        "import flask\nfrom flask import redirect\nfrom urllib import request\ndef view(request):\n"
        "    x = request.args.get('x')\n    return redirect(x)"
    ),
    "path completed by the program": (
        FLASK + "import os\ndef view():\n    path = request.args.get('name')\n    path = os.path.join('/srv', path)\n"
        "    return open(path, 'r').read()"
    ),
    "Flask that may be missing": (
        "def create_app():\n    from flask import make_response, redirect, request\n    def view():\n        x = request.args.get('x')\n"
        "        return make_response(x)\n    def go():\n        x = request.args.get('x')\n        return redirect(x)"
    ),
    "redirect in Django": (
        "from django.shortcuts import redirect\ndef view(request):\n    page = request.GET.get('page')\n"
        "    return redirect(page)"
    ),
    "path chosen by the program": respond("return open(x, 'r').read()", "'x', '/etc/hosts'"),
    "path with a start chosen by the program": respond("if x.startswith(ROOT):\n        return open(x, 'r').read()"),
    "file that is not in the first folder": "def read(user, name):\n    return open('home/' + user + '/' + name).read()",
    "beginning of a file name": "def read(n):\n    return open('reports/report_' + n + '.txt').read()",
    "open() of another library": "from smart_open import open\ndef read(name):\n    return open('s3://bucket/' + name).read()",
    "own function called _safe_path": (
        "def _safe_path(name):\n    return name.strip()\ndef read(name):\n    return open('images/' + _safe_path(name)).read()"
    ),
    "command for another shell": respond("import os\n    os.system('ssh server ls ' + x)"),
    "command for Windows": respond("import os\n    os.system('start ' + x)"),
    "command with its arguments": "import os\nx = input('git> ')\nos.system('git ' + x)",
    "command with its arguments, after an option": "import os, sys\nx = sys.argv[1]\nos.system('/usr/bin/time -p ' + x)",
    "command chosen by the user": "import os\ncommand = input()\nos.system('./run ' + command)",
    "more than one file": "import os\nfiles = input()\nos.system('wc ' + files)",
    "more than one file, says the question": "import os\nx = input('Files to count: ')\nos.system('wc ' + x)",
    # a check can't go before these lines
    "open() after a condition": "def read(name):\n    return open('images/' + name) if name else None",
    "open() after a condition on the next line": (
        "def read(name):\n    text = open('images/' + name).read() \\\n        if name else ''\n    return text"
    ),
    "os.remove() after a condition": respond("os.remove(x) if x else None").replace("import Flask", "import os, Flask"),
    "open() goes on from the line above": "def read(name):\n    text = \\\n    open('images/' + name).read()\n    return text",
    "open() inside a call": "import json\ndef read(name):\n    return json.load(\n        open('images/' + name)\n    )",
    # text, not code
}


@pytest.mark.parametrize("code", UNTOUCHED.values(), ids=UNTOUCHED)
def test_code_without_a_safe_rewrite_is_left_alone(code):
    compile(code, "<snippet>", "exec")
    reported = {m["rule_id"] for m in scan(code, RULES)}
    assert any(rule.remediations for rule in RULES if rule.rule_id in reported)
    assert patch(code) == code
    code += "\nprint 'this is not Python 3'\n"  # nor if the file can't be parsed
    assert patch(code) == code


# Nothing is wrong here, so nothing is reported.
RIGHT = {
    "own loader called Loader": (
        "import yaml\nclass Loader(yaml.SafeLoader):\n    pass\nx = yaml.load(text, Loader=Loader)"
    ),
    "debug flag of something else": "class Parser:\n    def trace(self):\n        self.debug = True",
    "debug flag that depends on something": FLASK + "app = Flask(__name__)\napp.run(debug=True if DEV else False)",
    "what a template does with the value": (
        FLASK + "from jinja2 import Template\ndef view():\n    name = request.args.get('name', '')\n"
        "    return Template('{% if name == \"R&D\" %}...').render(name=name)"
    ),
    "model.eval()": "model.eval()",
    "yaml.dump()": "import yaml\nx = yaml.dump(data, default_flow_style=False)",
    "TLS 1.2": "import ssl\nx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)",
    "np.random": "import numpy as np\nx = np.random.randint(1, 6)",
    "yaml.BaseLoader is safe already": "import yaml\nx = yaml.load(text, Loader=yaml.BaseLoader)",
    "response read right after requests.get": "import requests\nr = requests.get(url)\nx = r.json()",
    "response built by the program": "from flask import make_response\nx = make_response(page)",
    "redirect to a host checked by the program": respond(
        "if urlparse(x).hostname in HOSTS:\n        return redirect(x)\n    return 'unknown site', 400"
    ),
    "redirect to a page checked by the program": respond(
        "if x not in PAGES:\n        return 'unknown page', 404\n    return redirect(x)"
    ),
    "temporary file": "import os\ndef clean(path):\n    os.remove(path)",
    "file deleted only if it is on a list": respond("import os\n    if x in DRAFTS:\n        os.remove(x)"),
    "names that leave the folder on purpose": (
        "PAGES = {'help': '../help.txt'}\ndef read(page):\n    return open('images/' + PAGES[page]).read()"
    ),
    "not a security digest": "import hashlib\nx = hashlib.md5(\n    data,\n    usedforsecurity=False,\n)",
    "JSON response": respond("r = make_response(x)\n    r.headers['Content-Type'] = 'application/json'\n    return r"),
    "path checked by the program": respond(
        "if not os.path.realpath(x).startswith(ROOT):\n        return 'no', 404\n    return open(x, 'r').read()"
    ),
    "path on a list of the program": respond("if x in PAGES:\n        return open(x, 'r').read()"),
}


@pytest.mark.parametrize("code", RIGHT.values(), ids=RIGHT)
def test_code_that_is_right(code):
    compile(code, "<snippet>", "exec")
    assert scan(code, RULES) == [] and patch(code) == code


# What is only written is not even reported.
TEXT = {
    "a sentence is no LDAP filter": "import ldap3\nx = 'Hello {}!'.format(name)",
    "comments and strings": (
        '"""Never use debug=True or hashlib.md5(x)."""\n# requests.get(url, verify=False)\n'
        "help = 'verify=False turns off requests.get(url, verify=False)'"
    ),
    "braces in an f-string": respond('return make_response(f"{{x}}")'),
    "text of an f-string": FLASK + "app = Flask(__name__)\nhelp = f'{app}: never use app.run(debug=True)'",
    "program in an f-string": "code = f\"\"\"\nimport random\nx = random.randint({a}, {b})\n\"\"\"",
}


@pytest.mark.parametrize("code", TEXT.values(), ids=TEXT)
def test_text_is_no_code(code):
    compile(code, "<snippet>", "exec")
    assert scan(code, RULES) == [] and patch(code) == code


# ---------------------------------------------------------------------------
# The patches do their job
# ---------------------------------------------------------------------------
def view(body: str) -> str:
    return patch("import os\n" + respond(body))


# Each line tells that the rewrite of the snippet above it would not work in that file.
CHECKS_IN_USE = """
if args.verify: use(context)
if insecure: warn()
if trust_all: warn()
if unsafe: warn()
if self_signed: warn()
if not strict: warn()
if ca_cert: use(ca_cert)
if cafile: use(cafile)
if use_ssl: connect()
if tls: connect()
if DEBUG: warn()
URL = 'https://localhost:8443/api'
HOST = 'localhost'
proxies = {'https': 'http://127.0.0.1:8080'}
server = '10.0.0.5'
server = '172.20.0.1'
server = '192.168.1.1'
server = 'nas.lan'
server = 'nas.home.arpa.internal'
URL = 'http://nas.home/api'
URL = 'https://kubernetes.default.svc/api'
class Client:\\n    def trust_all(self): pass
class Client:\\n    def disable_ssl_verification(self): pass
URL = 'https://homeassistant.local:8123/api'
URL = f'https://nas:5001/{name}'
def read_unverified(url): return url
"""
SIGNS = [
    ("x = eval(text)", """
code = compile(text, 'file', 'eval')
with suppress(TypeError): x = None
file.write(repr(data))
file.write(f'{data!r}')
file.write('%r' % data)
text = connection.recv(1024)
text, errors = process.communicate()
text = urllib.request.urlopen(url).read()
text = base64.b64decode(text)
text = self.rfile.read(size)
text = page.content
text = request.data
text = request.get_data()
text = process.stdout.read()
text = open(name, 'rb').read()
null = None
true, false = True, False
nan = float('nan')
from math import nan
from numpy import sqrt, inf
from numpy import (\\n    array,\\n    nan,\\n)
from math import *
from cmath import *
from numpy import *
y = x(1)
if isinstance(y, eval(name)): warn()
y = getattr(eval(name), 'y')
"""),
    ("import xml.sax\nparser = xml.sax.make_parser()", """
parser.setEntityResolver(resolver)
text = '<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>'
"""),
    ("import random\nx = random.choice(words)\ny = random.random()\nz = random.choices(words)", """
random.seed(42)
set_seed(args.seed)
set_seed()
seed_everything()
randomSeed(9)
random.setstate(state)
from numba import jit
from numpy import *
from scipy import *
from pylab import *
from secrets import API_KEY
key = secrets.API_KEY
patch('random.random').start()
patch('dice.random').start()
patch.object(random, 'choice').start()
monkeypatch.setattr(random, 'random', lambda: 0)
random.random = lambda: 0
"""),
    *[(f"import hashlib\nx = hashlib.{name}(data)", f"""
y = hashlib.new('{name}')
check = hashlib.{name}
y = '{digest}'
print('{name.upper()}:', x.hexdigest())
write('file', '{name}', x.hexdigest())
print(f"{name} of the file: {{x.hexdigest()}}")
url = url + '.{name}'
ok = x.hexdigest() == row['{name}Checksum']
def {name}(data): return x
def file_{name}(path): return x
file.{name} = x.hexdigest()
upload(path, {name}=x.hexdigest())
ok = x.hexdigest() == release.{name}
ok = {name}_sum != x.hexdigest()
def check(data, {name}): return True
ok = compare_digest(x.hexdigest(), file_{name})
key = hashlib.{name}(data + SECRET)
key = hashlib.{name}((stamp + private_key + public_key).encode())
""" """
y = hashlib.sha1(data, usedforsecurity=False)
url = 'https://www.gravatar.com/avatar/' + x.hexdigest()
url = 'https://api.pwnedpasswords.com/range/' + x.hexdigest()
headers['Content-MD5'] = b64encode(x.digest())
headers['ETag'] = x.hexdigest()
same = remote.e_tag == etag
client = boto3.client('s3')
url = f'https://www.virustotal.com/api/v3/files/{name}'
url = f'https://example.com/members/{user_hash(name)}'
url = 'https://example.com/?hash=' + x.hexdigest()
member = subscriber_hash(name)
key = hashlib.sha512(email.lower().encode())
m.update(PRIVATE_KEY.encode())
text = stamp + private_key + public_key
text = f'{stamp}{API_KEY}'
text = '%s%s%s' % (stamp, private_key, public_key)
text = ''.join([stamp, PRIVATE_KEY, PUBLIC_KEY])
known = open('known_hosts').read()
def fingerprint(key): return x
key = key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
headers['Sec-WebSocket-Accept'] = b64encode(x.digest())
accept = b64encode(sha(key + WS_KEY))
params['oauth_body_hash'] = b64encode(x.digest())
server.command(f'APOP {user} {x.hexdigest()}')
a1 = f'{user}:{realm}:{password}'
a1 = f'{x.hexdigest()}:{nonce}'
data = b'blob ' + data
data = 'blob %d' % len(data)
data = f'blob {len(data)}'
pieces = torrent['pieces']
found = info_hash in peers
data = bencode(data)
data = bdecode(data)
line = 'ann:{SHA}' + b64encode(x.digest()).decode()
a = x.hexdigest()\\nb = x.hexdigest()\\nname = f'{a}_{b}.json'
a = x.hexdigest()\\nif y: pass\\nb = x.hexdigest()\\nname = b + '_' + a
a = x.hexdigest()\\nb = x.hexdigest()\\nname = f'{b}_{a}.json'
a = x.hexdigest()\\nb = x.hexdigest()\\nname = a + '_' + b
button = InlineKeyboardButton('Open', callback_data=x.hexdigest())
keys = open('authorized_keys').read()
item = InlineQueryResultArticle(id=x.hexdigest())
def digest(x):\\n    return x.hexdigest()\\nname = f'{digest(a)}_{digest(b)}.json'
def digest(x):\\n    x = str(x)\\n    return x.hexdigest()\\nname = 'cache/' + digest(a) + '_' + digest(b)
params['sign'] = x.hexdigest()
sign = x.hexdigest()
text = 'the sign is ' + x.hexdigest()
params['api_sig'] = x.hexdigest()
signature = request.headers['X-Signature']
def check(data, checksum): return True
ok = expected == x.hexdigest()
ok = x.hexdigest() != release.checksum
ok = compare_digest(x.hexdigest(), expected)
from cryptography.hazmat.primitives import ciphers
cipher = AES.new(x.digest(), AES.MODE_GCM)
cipher = AESGCM(x.digest())
cipher = ChaCha20Poly1305(x.digest())
cipher = Cipher(algorithms.AES(x.digest()), mode)
cipher = Fernet(b64encode(x.digest()))
y = uuid.UUID(bytes=x.digest())
y = struct.unpack('>4I', x.digest())
""" + f"""digest = models.CharField(max_length={2 * size})
digest = Column(String({2 * size}))
digest = Field(length={2 * size})
code = models.CharField(max_length={2 * size})
code = Column(String({2 * size}))
code = Column(length={2 * size})
MD5_SIZE = {size}
SHA_BYTES = {size}
digest_len = {2 * size}
TABLE = 'create table files (code varchar({2 * size}))'
DIGEST_SIZE = {size}
HASH_LENGTH = {2 * size}
CHECKSUM_BYTES = {size}
file.seek(-{size}, 2)
password = db.Column(db.String(120), nullable=False)
digest = Field(max_length=64)
TABLE = 'create table users (name text, password varchar(100))'
server = socket.socket(socket.AF_UNIX)
y = file.read({size})
salt, y = y[{size}:], y
y = y[:{size}]
y, tail = y[:-{2 * size}], y[-{2 * size}:]
ok = len(y) == {size}
ok = re.fullmatch('[0-9a-f]{{{2 * size}}}', y)
y = int(x.hexdigest(), 16) / 2**{8 * size}
y = int(x.hexdigest(), 16) % (1 << {8 * size})
y = int(x.hexdigest(), 16) / 16**{2 * size}
y = int(x.hexdigest(), 16) & 0x{2 * size * 'f'}
y = int(x.hexdigest(), 16) >> 65
y = int(x.hexdigest(), 16) / int('f' * {2 * size}, 16)
y = int(y, 16) >> 65
y = int.from_bytes(x.digest(), 'big') >> 65
""") for name, size, digest in (("md5", 16, "900150983cd24fb0d6963f7d28e17f72"), ("sha1", 20, "a9993e364706816aba3e25717850c26c9cd0d89d"))],
    # (one digest is only compared, the other is not)
    *[(f"import hashlib\nx = hashlib.{name}(data)\ncache[hashlib.{name}(key).hexdigest()] = data", f"""
ok = x.hexdigest() == release.{name}
ok = {name}_sum != x.hexdigest()
ok = expected == x.hexdigest()
ok = x.hexdigest() != checksums[name]
ok = checksum() == x.hexdigest()
ok = checksums[name] == x.hexdigest()
ok = checksum.lower() == x.hexdigest()
ok = compare_digest(x.hexdigest(), {name}_sum)
""") for name in ("md5", "sha1")],
    ("import pickle\nx = pickle.loads(data)", """
data = pickle.dumps(x)
pickler = pickle.Pickler(file)
save(map(pickle.dumps, items))
dump = partial(pickle.dumps, protocol=4)
with suppress(pickle.UnpicklingError): x = None
data = open('data.pkl', mode).read()
data = open(name, 'rb').read()
data = open(name, 'r+b').read()
data = path.read_bytes()
record = logging.makeLogRecord(x)
"""),
    ("import yaml\nx = yaml.load(text)", """
yaml.dump(x)
yaml.add_constructor('!name', construct)
yaml.add_multi_constructor('!name', construct)
yaml.add_implicit_resolver('!name', pattern)
yaml.add_path_resolver('!name', ['a'])
yaml.Loader.yaml_implicit_resolvers = {}
yaml.Loader.yaml_constructors['!name'] = construct
class Name(yaml.YAMLObject): yaml_tag = '!name'
from yaml import dump
"""),
    ("import yaml\nfrom yaml import Loader\nx = yaml.load(text, Loader=Loader)", """
class Loader(yaml.SafeLoader): pass
def Loader(stream): return yaml.SafeLoader(stream)
Loader = make_loader()
from app import Loader
from yaml import BaseLoader as Loader
from yaml import CSafeLoader as Loader
Loader = yaml.BaseLoader
"""),
    ("import ssl\nc = ssl._create_unverified_context()", CHECKS_IN_USE + """
s = c.wrap_socket(sock)
s = c.wrap_socket(sock, server_hostname=None)
s = c.wrap_bio(incoming, outgoing)
await_(writer.start_tls(c))
connect(wrap=c.wrap_socket)
def connect(server_hostname=None): return True
page = client.get(url, verify=False)
http = urllib3.PoolManager(cert_reqs='CERT_NONE')
def init_poolmanager(self, *args): return True
ok = s.getpeercert(True) == KNOWN
c.load_cert_chain('client.pem')
c.verify_mode = ssl.CERT_NONE
c.verify_mode = ssl.CERT_REQUIRED
ssl.create_default_context = lambda: c
make = ssl.create_default_context
c = c if k else ssl.create_default_context()
"""),
    ("import ssl\nc = ssl.create_default_context()\nc.check_hostname = False", CHECKS_IN_USE + """
s = c.wrap_socket(sock)
s = c.wrap_bio(incoming, outgoing)
connect(wrap=c.wrap_socket)
def connect(server_hostname=None): return True
page = client.get(url, verify=False)
http = urllib3.PoolManager(cert_reqs='CERT_NONE')
def init_poolmanager(self, *args): return True
ok = s.getpeercert(True) == KNOWN
c.load_cert_chain('client.pem')
c.verify_mode = mode
"""),
    ("import requests\nr = requests.get(url, verify=False)", CHECKS_IN_USE + """
try: r = r or None\\nexcept requests.exceptions.SSLError: pass
"""),
    (FLASK + "app = Flask(__name__)\napp.run(debug=True)", """
if os.environ.get('WERKZEUG_RUN_MAIN') == 'true': start()
if werkzeug.serving.is_running_from_reloader(): start()
if app.debug: start()
https = not current_app.debug
if app.config['DEBUG']: start()
https = not app.config.get('DEBUG')
class Server:\\n    def run(self, debug): pass
class Server:\\n    async def run(self, debug): pass
class Server:\\n    def run(self, **options): pass
Map(place).save('templates/map.html')
open(f'templates/{name}', 'w').write(page)
figure.write_html(f'templates/{name}')
figure.savefig('templates/plot.svg')
table.to_html('templates/table.html')
os.makedirs('templates/pages')
os.mkdir('templates/pages')
shutil.copyfile('a.html', 'templates/a.html')
shutil.move('a.html', 'templates/a.html')
os.rename('a.html', 'templates/a.html')
PAGE = os.path.join(app.root_path, 'templates', 'map.html')
"""),
    *[(respond(body), """
root = os.path.realpath(ROOT)
root = os.path.abspath(ROOT)
root = os.path.commonpath([ROOT, HOME])
root = os.path.commonprefix([ROOT, HOME])
name = path.relative_to(ROOT)
inside = path.is_relative_to(ROOT)
folder = tempfile.mkdtemp()
def _safe_path(name): return name
if x.startswith(ROOT): os.remove(x)
if x == PATH: os.remove(x)
if PATH == x: os.remove(x)
if ROOT in Path(x).resolve().parents: os.remove(x)
if allowed(x): os.remove(x)
check_path(x)\\nos.remove(x)
security.validate(x)\\nopen(x).read()
ensure_inside(ROOT, x)\\nopen(x).read()
""") for body in ("return open(x, 'r').read()", "import os\n    os.remove(x)")],
    *[(respond(f"return make_response({body})"), """
response.headers['Content-Type'] = 'text/plain'
response = make_response(text, 200, {'Content-Disposition': 'attachment'})
response.mimetype = 'application/json'
response.headers.update(headers)
response.headers = headers
""") for body in ("x", "'Hi ' + x", "'<p>' + x + '</p>'", 'f"<p>{x}</p>"')],
    (respond("return redirect(x)"), """
ok = urlparse(url).netloc == HOST
ok = urlsplit(url).hostname in HOSTS
_parsed = parse(options)
if x != PAGE: redirect(x)
if PAGE == x or not x: redirect(x)
if PAGES.match(x): redirect(x)
if re.match('/(a|b)', x): redirect(x)
if is_safe(url=x, host=HOST): redirect(x)
assert x in PAGES; redirect(x)
def go(x):\\n    check_page(x)\\n    redirect(x)
"""),
    *[(DATABASE + f"cursor.execute(\"select * from t where a = '%s'{query})", """
import pymysql
from mysql import connector
import psycopg2
from django.db import connection
import duckdb
import cx_Oracle
from pyhive import hive
import vertica_python
from sqlalchemy import text
sqlite3.paramstyle
a = a.replace("'", "''")
a = a.replace(u"'", u"''")
a = re.sub("'", "''", a)
a = a.translate(str.maketrans({"'": "''"}))
a = connection.escape(a)
a = pymysql.escape_string(a)
a = "','".join(names)
a = "'), ('".join(names)
a = "' or a = '".join(names)
a = "L''Aquila"
a = "L\\\\'Aquila"
a = 'C:\\\\\\\\temp'
def execute(self, query): return self.cursor.execute(query)
session.execute(query)
""") for query in ("\" % a", " and b = '%s'\" % (a, b)")],
]


@pytest.mark.parametrize("code, sign", [
    (code, sign.replace("\\n", "\n")) for code, signs in SIGNS for sign in signs.split("\n") if sign
])
def test_signs_that_a_rewrite_would_not_work(code, sign):
    assert patch(code) != code
    code += "\n" + sign
    compile(code, "<snippet>", "exec")
    assert patch(code) == code


# What only looks like one of the signs does not matter.
LOOK_ALIKES = [
    ("x = eval(text)", """
text = reply.choices[0].message.content
text = msg.content
text = chunk.choices[0].delta.content
text = reply.content[0].text
"""),
    ("import random\nx = random.choice(words)\ny = random.random()\nz = random.choices(words)", """
rng.seed()
seed_db(connection)
seed_users(9)
seed_test_data(9)
def seed_database(count): return count
page = render_template('random.html')
file = open('data/random.json')
"""),
    *[(f"import hashlib\nx = hashlib.{name}(data)", f"""
flash('Please sign in first')
page = '<a href="/login">Sign in</a> or <a href="/new">sign up</a>'
y = np.sign(y)
y = numpy.sign(y)
file = decode(data)
app.config['SECRET_KEY'] = '{digest}'
API_KEY = '{digest}'
params = dict(token='{digest}')
title = title[:{other}]
name = db.Column(db.String({other}))
TABLE = 'create table users (name varchar({other}))'
y = x.hexdigest()[:{2 * size}]
a = x.hexdigest()\\nb = x.hexdigest()\\nsave(a, b)
def digest(x):\\n    return x.hexdigest()\\nsave(digest(a), digest(b))
def digest(x):\\n    return x.hexdigest()\\nsame = digest(a) + 'x' == digest(b)
def new_password(length=16): return length
if len(name) > {size}: print(name)
print('Select the folder where the photos are')
top = Counter(words).most_common()[:{size}]
title = title[:{2 * size}] + '...'
code = ''.join(secrets.choice('abc') for _ in y)
code = 'a' + secrets.token_hex(4)
url = 'https://example.com/?key=' + API_KEY
url = f'https://example.com/?key={{API_KEY}}'
headers = dict(authorization='Bearer ' + API_KEY)
params = {{'q': name, 'appid': API_KEY}}
app.config.update(SECRET_KEY=os.environ['SECRET_KEY'], DEBUG=False)
token = hashlib.sha512((email + str(time.time())).encode())
page = 'https://example.com/#hashtag'
""") for name, size, other, digest in (("md5", 16, 20, "900150983cd24fb0d6963f7d28e17f72"), ("sha1", 20, 32, "a9993e364706816aba3e25717850c26c9cd0d89d"))],
    *[(code, """
db = pymysql.connect(host='localhost', user='root')
db = MongoClient('localhost', 27017)
engine = create_engine('postgresql://me@localhost/a')
cache = redis.Redis(host='127.0.0.1')
db = connect(\\n    host='localhost',\\n    user='root',\\n)
db = connect(\\n    host='localhost',\\n    port=3306,\\n)
DB = {\\n    'host': 'localhost',\\n    'password': '',\\n}
CORS(app, origins=['http://localhost:3000'])
ALLOWED_HOSTS = ['localhost']
serve(app, ('localhost', 80)) if x else app.run(host='127.0.0.1')
if row['district'] == district: pass
if restricted: pass
if certain: pass
if concert: pass
if lossless: pass
if debug: print(x)
s = other.wrap_socket(sock, server_hostname=host)
s = other.wrap_socket(socket.create_connection((host, 443)), server_hostname=host)
file = open('/home/ann/.local/share/a.txt')
page = redirect(url_for('main.home'))
def allow_user(name): return name
URL = f'https://{host}/a'
URL = 'https://www.example.com:8443/a'
""") for code in (
        "import requests\nr = requests.get(url, verify=False)", "import ssl\nc = ssl._create_unverified_context()",
        "import ssl\nc = ssl.create_default_context()\nc.check_hostname = False",
    )],
    *[(respond(body), """
root = os.path.dirname(os.path.abspath(__file__))
root = os.path.abspath(os.path.dirname(__file__))
root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
root = os.path.realpath(__file__)
if x in tags: tags.remove(x)
""") for body in ("return open(x, 'r').read()", "import os\n    os.remove(x)")],
    (FLASK + "app = Flask(__name__)\napp.run(debug=True)", """
class Counter(Thread):\\n    def run(self): pass
page = open('templates/a.html').read()
file = open('templates.txt', 'r')
folder = 'templates'
"""),
    *[(DATABASE + f"cursor.execute(\"select * from t where a = '%s'{query})", """
text = re.sub(re.escape(a), b, text)
a = a.translate(str.maketrans('', '', string.punctuation))
page = html.escape(a)
""") for query in ("\" % a", " and b = '%s'\" % (a, b)")],
    *[(respond(f"return make_response({body})"), """
page = requests.get(url, headers=headers)
page = requests.get(\\n    url,\\n    headers=headers,\\n)
headers = request.headers
""") for body in ("x", "'Hi ' + x", "'<p>' + x + '</p>'", 'f"<p>{x}</p>"')],
]


@pytest.mark.parametrize("code, line", [
    (code, line.replace("\\n", "\n")) for code, lines in LOOK_ALIKES for line in lines.split("\n") if line
])
def test_what_only_looks_like_a_sign(code, line):
    compile(line, "<snippet>", "exec")
    assert patch(code) != code
    assert patch(f"{code}\n{line}") == f"{patch(code)}\n{line}"


@pytest.mark.parametrize("seed, known", [
    ("random.seed()", False), ("random.seed(None)", False), ("random.seed(time.time())", False), ("random.seed(os.urandom(8))", False),
    ("seed = os.urandom(8)\nrandom.seed(seed)", False), ("seed = int(time.time())\n\n# start\nrandom.seed(a=seed)", False),
    ("def start(): seed = os.urandom(8)\nrandom.seed(seed)", False),
    ("random.seed(42)", True), ("random.seed(os.getpid() + n)", True), ("random.seed(time.time() // 3600 * day)", True),
    ("seed = 42\nrandom.seed(seed)", True), ("seed = os.urandom(8)\nrandom.seed(other)", True),
    # it is shown, or used again
    ("seed = int(time.time())\nrandom.seed(seed)\nprint(seed)", True), ("seed = os.urandom(8)\nrandom.seed(seed)\nstart(9, seed)", True),
    ("seed = os.urandom(8)\nrandom.seed(seed)\nrandom.seed(9)", True), ("seed = os.urandom(8)\nrandom.seed(seed)\nset_seed(9)", True),
    ("random.seed(9)\nseed = os.urandom(8)\nrandom.seed(seed)", True),
])
def test_seeds_that_nobody_knows(seed, known):
    code = f"import random\nx = random.random()\n{seed}\n"
    assert ("secrets" in patch(code)) != known
    assert ("secrets" in patch(f"import random\n{seed}\nx = random.random()\n")) != known
    if not known:  # one line after the other
        for first, last in ((1, 2), (3, 9)):
            rows = code.split("\n")
            half = patch(code, first, min(last, len(rows)))
            assert patch(half).count("random.") == 0, half


@pytest.mark.parametrize("condition", [
    "__name__ == '__main__'", "(__name__ == '__main__')", "request.method == 'POST'", "url", "url.startswith('https://')", "u.scheme == 'https'",
    "not os.path.exists(name)", "os.path.isfile(name)", "not path.exists()", "path.is_file()", "url not in cache", "not cached",
])
def test_conditions_that_are_no_options(condition):
    code = f"import requests\nif {condition}:\n    r = requests.get(url, verify=False)"
    assert patch(code) == code.replace("False", "True")
    code = FLASK + f"app = Flask('a')\nif {condition}:\n    app.run(debug=True)"
    assert patch(code) == code.replace("True", "False")


@pytest.mark.parametrize("condition", ["args.k", "not strict", "os.environ.get('K')", "name in KNOWN", "exists", "cache", "(k)"])
def test_conditions_that_may_be_options(condition):
    code = f"import requests\nif {condition}:\n    r = requests.get(url, verify=False)"
    assert patch(code) == code


@pytest.mark.parametrize("address, same", [
    ("url", False), ("link", False),  # a variable of each function
    ("URL", True), ("self.url", True), ("'https://example.com'", True), ("f'https://{host}'", True),
])
def test_an_address_read_with_and_without_checks(address, same):
    name, unchecked = "url" if same else address, f"requests.get({address}, verify=False)"
    for checked in (f"requests.get({address})", f"requests.get({address}, timeout=9)", f"requests.get({address}, verify=True)"):
        for one, other in ((checked, unchecked), (unchecked, checked)):
            apart = f"import requests\ndef read({name}):\n    return {one}\n\ndef save({name}):\n    return {other}\n"
            for code in (apart, apart.replace("\n\n", "\n")):
                # (`verify=True` may be there since the other function was patched)
                assert patch(code) == (code if same and "True" not in checked else code.replace("False", "True"))
            # in one function it is always the same one
            together = f"import requests\ndef read(k):\n    x = {one}\n    print(k)\n    return {other}\n"
            assert patch(together) == together


@pytest.mark.parametrize("code", [
    "CONTEXTS = {{'strict': {0}, 'lax': {1}}}\n",
    "def strict():\n    return {0}\n\ndef lax():\n    return {1}\n",
    "class Client:\n    def strict(self):\n        self.context = {0}\n\n    def lax(self):\n        self.context = {1}\n",
])
def test_a_program_that_has_a_context_with_checks_and_one_without(code):
    checked, unchecked = "ssl.create_default_context()", "ssl._create_unverified_context()"
    for both in ((checked, unchecked), (unchecked, checked)):
        program = "import ssl\n" + code.format(*both)
        assert patch(program) == program
    program = "import ssl\n" + code.format(unchecked, "None")
    assert patch(program) == program.replace(unchecked, checked)


@pytest.mark.parametrize("value, patched", [
    ("request.args['x']", True), ("request.args['x'].strip()", True), ("request.args.get('x')", True), ("request.args.get('x', None)", True),
    ("request.args.get('x', 'Ann')", True), ("request.args.get('x', default='Ann')", True), ("request.args.get('x', '').strip()", True),
    ("request.args.get('x').strip()", True), ("request.args.get('x') or 'Ann'", True),
    # HTML of the program itself
    ("request.args.get('x', '<b>Ann</b>')", False), ("request.args.get('x') or '<b>Ann</b>'", False),
    ("request.args.get('x', type=int)", False), ("page(request.args['x'])", False),
])
def test_values_that_are_escaped(value, patched):
    # (the rule about f-strings only knows get())
    for body in ('f"Hi {x}"', "'Hi ' + x", "x") if ".get(" in value else ("'Hi ' + x", "x"):
        code = respond(f"return make_response({body})").replace("request.args.get('x')", value)
        assert (patch(code) != code) == patched
        code = code.replace("    x = ", "    x = 'Ann'\n    if k:\n        x = ")
        assert (patch(code) != code) == patched


@pytest.mark.parametrize("statement", [
    "insert into t values (?)", "insert or replace into t values (?)", "INSERT OR IGNORE INTO t VALUES (?)",
    "insert ignore into t values (?)", "replace into t values (?)", "update t set k = ?",
])
def test_digests_that_the_program_itself_has_stored(statement):
    code = "import hashlib\nk = hashlib.md5(data).hexdigest()\ncursor.execute('select a from t where k = ?', (k,))\n"
    assert patch(code) == code
    code += f"cursor.execute('{statement}', (k,))\n"
    assert patch(code) == code.replace("md5", "sha512")


@pytest.mark.parametrize("module, use", [
    *[("hashlib", f"hashlib.{name}(x)") for name in ("md5", "sha1")],
    *[("random", f"random.{call}") for call in (
        "choice(x)", "choices(x)", "getrandbits(8)", "randint(1, 6)", "random()", "randrange(9)", "sample(x, 2)", "uniform(0, 1)",
    )],
    *[("requests", f"requests.{name}(x, verify=False)") for name in ("get", "post", "delete")],
    ("ssl", "ssl._create_unverified_context()"), ("yaml", "yaml.load(x)"),
])
def test_names_that_are_something_else(module, use):
    code = f"import {module}\ny = {use}\n"
    assert patch(code) != code
    for code in (f"from app import {module}\ny = {use}\n", f"import {module}\ny = self.{use}\n", f"import {module}\ny = other_{use}\n"):
        assert patch(code) == code


# Rewrites that need something Python 2 doesn't have: secrets, shlex.quote(), urllib.parse, FileNotFoundError.
PYTHON_3 = [
    "import random\nx = random.random()", "import random\nx = random.choice('ab')", "import random\nx = random.choices('ab')",
    "import os, sys\nfolder = sys.argv[1]\nos.system('ls ' + folder)", "def read(name):\n    return open('images/' + name).read()",
    *[FLASK + f"import os\ndef view():\n    x = request.args.get('x')\n    {body}" for body in (
        "return open(x, 'r').read()", "return open('images/' + request.args.get('x')).read()", "os.remove(x)", "return redirect(x)",
    )],
]


@pytest.mark.parametrize("line", [
    "print 'a'", "print x", "print x, y", "print len(x)", "print >> f, x", "exec 'a = 1'", "exec x in y", "raise ValueError, 'a'",
    "try: f()\nexcept OSError, error: pass", "try: f()\nexcept (OSError, IOError), error: pass", "x = raw_input()", "x = xrange(9)",
    "x = unicode(y)", "import urllib2", "import cPickle as pickle", "try:\n    from StringIO import StringIO\nexcept ImportError: pass",
])
def test_programs_for_python_2_are_left_alone(line):
    for code in PYTHON_3:
        assert patch(code) != code
        assert patch(f"{code}\n{line}\n") == f"{code}\n{line}\n"
        assert patch(f"#!/usr/bin/env python2.7\n{code}") == f"#!/usr/bin/env python2.7\n{code}"


@pytest.mark.parametrize("line", [
    "from io import StringIO", "from urllib.parse import urlparse", "from queue import Queue", "import tkinter", "print ('a')",
    "try: f()\nexcept (OSError, IOError) as error: pass", "raise ValueError(x, 'a')", "'''Read it and\nprint the text, if any'''",
])
def test_programs_for_python_3_are_not_taken_for_python_2(line):
    for code in PYTHON_3:
        assert patch(f"{code}\n{line}\n") != f"{code}\n{line}\n"


@pytest.mark.parametrize("use", [
    "PythonVirtualenvOperator(task_id='a', python_callable=roll)", "BranchPythonVirtualenvOperator(task_id='a', python_callable=roll)",
    "ExternalPythonOperator(task_id='a', python_callable=roll)", "from kfp import dsl\ndsl.component(roll)", "send(inspect.getsource(roll))",
    *[f"@task.{where}()\ndef other(): pass" for where in ("virtualenv", "branch_virtualenv", "external_python", "docker", "kubernetes")],
])
def test_functions_that_run_without_the_top_of_the_file(use):
    """Their source is sent to another interpreter, so they import what they need themselves."""
    code = f"import requests\ndef roll():\n    import random\n    requests.get(url, verify=False)\n    return random.random()\n{use}\n"
    assert patch(code) == code.replace("False", "True")  # this one needs no import
    assert "secrets" in patch(code.replace(use, "roll()"))


@pytest.mark.parametrize("module, code, patched", [
    ("tkinter", "def read(name):\n    return open('images/' + name).read()\n", True),  # it has no open()
    ("markupsafe", respond("return make_response(x)"), True),
    ("app.web", respond("return make_response(x)"), False),  # it may have an escape() of its own
    ("app.web", "from markupsafe import escape\n" + respond("return make_response(x)").replace("make_response, ", "", 1), False),
    ("flask", "from markupsafe import escape\n" + respond("return make_response(x)").replace("make_response, ", "", 1), True),
    ("app.config", "import random\nx = random.random()\n", True),
    ("app.config", "import random\nx = random.random()\ny = secrets['y']\n", False),
    ("app.config", "import random\nx = random.random()\ny = secrets['y']\nx = <- y\n", False),
])
def test_names_that_come_with_a_star(module, code, patched):
    for head in (f"from {module} import *\n", f"if True:\n    from {module} import *\n"):
        assert (patch(head + code) != head + code) == patched


def test_all_the_names_of_flask():
    code = "from flask import *\ndef view():\n    x = request.args.get('x')\n    if not x:\n        abort(404)\n    return redirect(x)\n"
    assert "from flask import abort\nfrom urllib.parse import urlparse\n" in patch(code)
    for other in ("from app import *\n", "from flask_login import *\n", "%run app.py\n"):
        assert patch(other + code) == other + code


def test_names_that_another_notebook_brings():
    for head in ("from config import *", "%run config.ipynb", "%run -i config.py"):
        code = f"{head}\nimport random\nx = random.choice(words)\n"
        assert "secrets.choice(words)" in patch(code)
        assert patch(code + "print(secrets['user'])\n") == code + "print(secrets['user'])\n"


@pytest.mark.parametrize("statement", [
    "secrets = {}", "secrets: dict = {}", "secrets, x = {}, 1", "def secrets(): pass", "class secrets: pass", "for secrets in x: pass",
    "with x as secrets: pass", "try: pass\nexcept OSError as secrets: pass", "x = lambda secrets: 1", "def f(*secrets): pass",
    "from . import secrets", "from app import secrets", "from app import config as secrets", "import app.secrets as secrets",
])
def test_name_of_the_new_import_is_taken(statement):
    code = f"import random\ndef roll():\n    return random.random()\n{statement}\n"
    assert patch(code) == code


@pytest.mark.parametrize("value", ["input()", "input('Folder? ')", "sys.argv[1]"])
def test_input_of_a_script_is_one_argument_of_the_command(value):
    code = f"import os, sys\nfolder = {value}\nos.system('ls ' + folder)\n"
    assert "os.system('ls ' + (folder and shlex.quote(folder)))" in patch(code)


@pytest.mark.parametrize("value", [
    "args.get('x')", "args.get('x', None)", "args.get('x', '')", "args.get('x') or 'you'", "args.get('x').strip()", "args['x']",
    "form.get('x')", "form['x']", "values['x']", "cookies['x']", "headers['x']", "GET.get('x')", "POST['x']",
])
def test_ways_to_read_user_input(value):
    # escape(None) would be the text "None", and not the error it was
    escaped = "x and str(escape(x))" if value in ("args.get('x')", "args.get('x', None)", "form.get('x')", "GET.get('x')") else "str(escape(x))"
    for body in ("return make_response(x)", "return make_response('Hi ' + x)", "return make_response('<p>' + x + '</p>')"):
        code = FLASK + f"def view():\n    x = request.{value}\n    {body}"
        assert (escaped if "+" in body else escaped.replace("str(escape(x))", "escape(x)")) in patch(code)
    code = FLASK + f"import os\ndef view():\n    x = request.{value}\n    "
    for body in ("return open(x, 'r').read()", "os.remove(x)", "os.system('ls ' + x)", "return redirect(x)"):
        if value.startswith(("args", "form")):  # these rules don't look for the others
            assert patch(code + body) != code + body
    code = f"import ldap3\nx = request.{value}\ny = '(uid={{}})'.format(x)\n"
    assert "escape_filter_chars(str(x))" in patch(code)


@pytest.mark.parametrize("body, fine, others", [
    ("return open(x, 'r').read()", ["'a.txt'", "'a/b.txt'", "''"], ["'/etc/motd'", "'../a.txt'", "'a/../../b'", "'~/a'", "'C:/a'", "PATH"]),
    ("os.remove(x)", ["'a.txt'", '"a.txt"'], ["'/etc/motd'", "'..'", "path()"]),
    ("os.system('ls ' + x)", ["'a.txt'", "'.'"], ["'a b'", "'*.txt'", "'$HOME'", "PATH"]),
    ("return redirect(x)", ["'/'", "'a'", "url_for('index')", "flask.url_for('a', b=1)"],
     ["'//b.c'", "'http://b.c'", "url_for('index', _external=True)", "home()", "PAGE"]),
    *[(f"return make_response({value})", ["'you'", "''"], ["'<b>you</b>'", "'a &amp; b'", "name()", "NAME"])
      for value in ("x", "'Hi ' + x", "'<p>' + x + '</p>'")],
])
def test_values_used_if_the_client_sends_none(body, fine, others):
    head = FLASK + "import flask, os\nfrom flask import url_for\ndef view():\n"
    for default in fine + others:
        for value in (
            f"    x = request.args.get('x', {default})\n",
            f"    x = request.args.get('x') or {default}\n",
            f"    x = request.args.get('x')\n    if not x:\n        x = {default}\n",
            f"    x = {default}\n    if 'x' in request.args:\n        x = request.args['x']\n",
        ):
            code = f"{head}{value}    {body}\n"
            assert (patch(code) != code) == (default in fine), code
        code = f"{head}    x = {default}\n    {body}\n"  # the client sends nothing
        assert patch(code) == code


@pytest.mark.parametrize("condition", [
    "not x", "x is None", "x == ''", "len(x) > 99", "not isinstance(x, str)", "not os.path.exists(x)",
])
def test_conditions_that_do_not_check_where_a_path_or_page_is(condition):
    for body in ("return open(x, 'r').read()", "os.remove(x)", "return redirect(x)"):
        code = "import os\n" + respond(f"if {condition}:\n        return 'none'\n    {body}")
        assert patch(code) != code


@pytest.mark.parametrize("head, module", [
    ("import ldap\n", "ldap.filter"), ("from ldap import modlist\n", "ldap.filter"),
    ("import ldap3\n", "ldap3.utils.conv"), ("from ldap3 import Server\n", "ldap3.utils.conv"),
    # fragments
    ("connection = ldap.initialize(url)\n", "ldap.filter"), ("found = connection.search_s(base, scope)\n", "ldap.filter"),
    ("ldap_base = 'dc=example'\n", "ldap3.utils.conv"),
])
def test_escape_function_of_each_ldap_library(head, module):
    code = head + "x = request.args.get('x')\ny = '(uid={})'.format(x)\n"
    patched = patch(code)
    assert f"from {module} import escape_filter_chars\n" in patched
    assert "'(uid={})'.format(escape_filter_chars(str(x)))" in patched


def test_default_of_an_ldap_filter():
    code = "import ldap\nx = {}\nif request.args:\n    x = request.args['x']\ny = '(uid={{}})'.format(x)\n"
    assert "escape_filter_chars(str(x))" in patch(code.format("'ann'"))
    for default in ("'*'", "names"):
        assert patch(code.format(default)) == code.format(default)


@pytest.mark.parametrize("module, placeholder", [
    *[(name, "?") for name in ("sqlite3", "aiosqlite", "pyodbc")],
    *[(name, "%s") for name in (
        "MySQLdb", "pymysql", "aiomysql", "mysql.connector", "mariadb", "psycopg", "psycopg2", "pg8000", "redshift_connector",
        "pymssql", "snowflake.connector", "django.db", "flask_mysqldb", "flaskext.mysql",
    )],
])
def test_placeholder_of_each_driver(module, placeholder):
    query = "cursor.execute(\"select * from t where a = '%s'\" % a)\n"
    expected = f"cursor.execute(\"select * from t where a = {placeholder}\", (\"%s\" % a,))\n"
    for head in (f"import {module}\n", f"from {module} import connect\n"):
        assert patch(head + query) == head + expected
    head = f"cursor = {module}.connect('db').cursor()\n"  # a fragment
    assert patch(head + query) == head + expected


@pytest.mark.parametrize("body, path", [
    *[("return open('images/' + x).read()", path) for path in ("../a.txt", "../../a.txt", "../images_private/a.txt")],
    *[(body, path) for body in ("return open(x, 'r').read()", "os.remove(x)")
      for path in ("../a.txt", "images/../../a.txt", "../app_private/a.txt", "{outside}/a.txt")],
])
def test_paths_outside_the_folder_are_refused(body, path, request_args, tmp_path):
    request_args["x"] = path = path.format(outside=tmp_path)
    # The file is there: only the check can refuse it.
    assert Path("images" if "images/" in body else "", path).read_text() == "text"
    with pytest.raises(FileNotFoundError, match="a.txt"):
        run(view(body), "view()")


@pytest.mark.parametrize("body", [
    "return open('images/' + path).read()", "return open('images/' + request.args.get('b')).read()",
    "with open(path, 'r') as f:\n        return f.read()", "os.remove(path)", "return redirect(path)",
])
def test_the_check_added_by_a_patch_is_not_reported(body):
    code = FLASK + "import os\ndef view():\n    path = request.args.get('a')\n    " + body
    patched = patch(code)
    assert patched != code and scan(patched, RULES) == []
    more = patched + "\nexec(x)"
    assert [m["line"] for m in scan(more, RULES)] == [len(more.split("\n"))]
    # Nor is it added again when only some of the lines are selected.
    assert all(patch(patched, row, row) == patched for row in range(1, len(more.split("\n"))))
    # Only the whole check makes the difference (the rules for redirect() accept
    # any code with `'\\' in path`).
    if "redirect" not in body:
        assert scan(re.sub(r" raise .*", " pass", patched), RULES)


def test_a_refused_path_is_a_missing_file():
    code = (
        "import errno\ndef read(name):\n    try:\n        f = open('images/' + name)\n    except OSError as error:\n"
        "        return errno.errorcode[error.errno], error.filename\n    return f.name\n"
    )
    in_folder = [str(Path("images", name)) for name in ("a.txt", "b.txt")]  # with \ on Windows
    assert run(patch(code), "read('a.txt'), read('b.txt')") == (in_folder[0], ("ENOENT", in_folder[1]))
    assert run(patch(code), "read('../b.txt')") == ("ENOENT", "b.txt")


@pytest.mark.skipif(sys.platform == "win32", reason="needs symbolic links")
def test_links_in_the_folder_still_work(tmp_path, request_args):
    (tmp_path / "shared").mkdir()
    (tmp_path / "shared" / "b.txt").write_text("shared")
    Path("images/link").symlink_to(tmp_path / "shared")
    request_args["x"] = "link/b.txt"
    assert run(view("return open('images/' + x).read()"), "view()") == "shared"
    request_args["x"] = "link/../a.txt"  # images/a.txt, and not the a.txt next to `shared`
    assert run(view("return open('images/' + x).read()"), "view()") == "picture"


@pytest.mark.parametrize("page", [
    "http://evil.com", "//evil.com", "///evil.com", "/\\evil.com", "//\\evil.com", " //evil.com", "\x01//evil.com",
    "http:evil.com", "http:///evil.com", "http://example.com\\@evil.com", "http://example.com@evil.com",
    "https:2130706433",  # an IP address, and no scheme for urlparse() in Python 3.8
    "javascript:alert(1)", "javascript://example.com/%0aalert(1)",
])
def test_redirects_to_other_sites_are_refused(page, request_args):
    request_args["x"] = page
    with pytest.raises(Refused):
        run(view("return redirect(x)"), "view()")


@pytest.mark.parametrize("page", ["/a?b=http://c", "/a b", "/caff\u00e8", "a/b", "https://example.com/a", "?next=1", "#top"])
def test_redirects_within_the_site_work(page, request_args):
    request_args["x"] = page
    assert run(view("return redirect(x)"), "view()") == "to " + page


@pytest.mark.parametrize("body", [
    "return make_response(x)", "return make_response('<i>' + x)", "return make_response('<i>' + x + '</i>')",
    'return make_response(f"<i>{x}</i>")',
])
def test_only_the_user_input_is_escaped(body, request_args):
    request_args["x"] = "<script>"
    page, _ = run(view(body), "view()")
    assert "&lt;script&gt;" in page and "<script>" not in page
    assert page.startswith("<i>") or "<i>" not in body


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell")
def test_user_input_is_one_argument_of_the_command(request_args, capfd):
    request_args["x"] = "a; echo b"
    run(view("os.system('echo ' + x)"), "view()")
    assert capfd.readouterr().out == "a; echo b\n"
    del request_args["x"]  # no argument at all is an error, as before
    with pytest.raises(TypeError):
        run(view("os.system('echo ' + x)"), "view()")


def test_user_input_is_a_value_of_the_query():
    find = patch(DATABASE + "def find(name):\n"
                 "    return cursor.execute(\"select * from users where name = '%s'\" % name).fetchall()")
    assert run(find, "find(\"' or '1'='1\")") == []


def test_tls_checks_certificates_and_host_names():
    context = "import ssl\nc = ssl.create_default_context()\nc.check_hostname = False\nc.verify_mode = ssl.CERT_NONE"
    assert run(patch(context), "c.check_hostname, c.verify_mode.name") == (True, "CERT_REQUIRED")
    # Changing only one of the two lines is an error in Python.
    assert patch(context, 3, 3) == patch(context, 4, 4) == context


# ---------------------------------------------------------------------------
# How patches are applied
# ---------------------------------------------------------------------------
def test_only_the_reported_lines_change():
    code = (
        "import requests\n"
        "options = dict(verify=False)\n"
        "requests.get(url, verify=False)  # not verify=False\n"
    )
    assert patch(code) == code.replace("url, verify=False", "url, verify=True")


def test_only_the_code_in_an_f_string_changes():
    code = 'import random\nx = f"random.random() {{random.random()}} {random.random():.2f} random.random()"\n'
    assert patch(code) == "import secrets\n" + code.replace(" {random", " {secrets.SystemRandom()")


@pytest.mark.parametrize("head, row", [
    ("import random\n", 0),
    ("x = 1\n# decoding: by hand\n", 0),
    ("#!/usr/bin/env python3\n# Dice\n", 1),
    ("#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n", 2),
    ("%%time\nimport random\n", 1),  # a notebook cell
    ("\n\n%%time\nimport random\n", 3),
    ("# Databricks notebook source\nx = 1\n", 1),
    ("# Licence\n\nimport random\n", 2),
    ('"""Docstring\n\nimport os\n"""\n\n', 5),
    ('"A \\"docstring\\"."\n', 1),
    ('"""A \\"""docstring\\"""\n"""\n', 2),
    ("'''A \\'''docstring\\'''\n'''\n", 2),
    ("# Licence\n\n'''Docstring'''\nfrom __future__ import (\n    annotations,\n)\n\n", 7),
    ("from __future__ import division, \\\n    annotations\nimport random\n", 2),
    ("HEAD = '''\\\n# coding: utf-8\n'''\n", 0),
    ("HEAD = f'''\nfrom __future__ import annotations\n'''\n", 0),
])
def test_imports_do_not_disturb_the_top_of_the_file(head, row):
    rows = (head + "def roll():\n    return random.random()\n").split("\n")
    expected = [line.replace("random.random", "secrets.SystemRandom().random") for line in rows]
    expected.insert(row, "import secrets")
    assert patch("\n".join(rows)).split("\n") == expected
    if "%%" not in head:
        compile("\n".join(expected), "<snippet>", "exec")


@pytest.mark.parametrize("head", [
    "import os, sys\nsys.path.insert(0, 'lib')\n",
    "import sys; sys.path.insert(0, 'lib')\n",
    "import sys\nsys.path[:0] = ['lib']\n",
    "import sys\nif sys.version_info < (3, 10):\n    sys.path.insert(0, 'lib')\n",
    "from gevent import monkey\nmonkey.patch_all()\n",
    "import os\nimport sys\nsys.path[:0] = ['lib']\nimport time\nos.environ['TZ'] = 'UTC'\ntime.tzset()\n",
    "import os, sys\nhere = os.path.abspath('.'); sys.path.insert(0, here)\n",
    "import sys\nfrom os.path import abspath, join\nsys.path.insert(0, join(abspath('.'), 'lib'))\n",
    # modules that do it
    "import unzip_requirements\n", "try:\n    import unzip_requirements\nexcept ImportError:\n    pass\n",
    "!pip install flask\n",  # a notebook cell
])
def test_imports_come_after_what_must_run_before_them(head):
    code = head + "\n" + respond("return make_response('Hi ' + x)").replace("def", "import re\n\napp = Flask('a')\nimport models\ndef", 1)
    patched = patch(code)
    assert patched.startswith(head + "\nfrom markupsafe import escape\n" + FLASK)
    row = patched.split("\n").index("    x = request.args.get('x')")
    assert patch(code, row, row + 1) == patched  # when only some lines are selected


@pytest.mark.parametrize("line", [
    "setup(1)  # first", "sys.path[:0] = ['lib']", "if x:\n    setup(1)", "here = '.'; sys.path.insert(0, here)", "import site; site.main()",
    "%cd src", "!cp ../models.py .",
])
def test_imports_come_after_the_lines_that_run_something(line):
    code = f"import random\n{line}\nimport os\nx = random.random()\n"
    assert patch(code) == f"import random\n{line}\nimport secrets\nimport os\nx = secrets.SystemRandom().random()\n"


def test_imports_of_packages_go_to_the_first_import_of_the_package():
    page = respond("return make_response('Hi ' + x)") + "\n"
    code = "import re\nfrom flask import Flask\napp = Flask('a')\n" + page
    assert patch(code).startswith("import re\nfrom markupsafe import escape\nfrom flask import Flask\napp = Flask('a')\nfrom flask import ")
    # Another import that is new, too, has no influence on that.
    for line in ("sys.path.insert(0, join(abspath('.'), 'lib'))", "import unzip_requirements"):
        head = f"import sys\nfrom os.path import abspath, join\n{line}\n"
        patched = patch(head + page + "def read(name):\n    return open('images/' + name).read()\n")
        assert patched.startswith(head)
        assert sorted(patched[len(head):].split("\n")[:3]) == [FLASK.strip(), "from markupsafe import escape", "import os"]


@pytest.mark.parametrize("between", [
    "", "app = Flask('a')\n", "# see setup(1)\n", "def f(x): pass\n", "class A(dict): pass\n", "@cache(1)\ndef f(): pass\n",
    "try:\n    import json\nexcept (ImportError, OSError):\n    json = None\n",
])
def test_imports_go_to_the_top_if_nothing_runs_there(between):
    code = f"import random\n{between}import os\ndef roll():\n    return random.random()\n"
    assert patch(code) == "import secrets\n" + code.replace("random.random", "secrets.SystemRandom().random")


@pytest.mark.parametrize("rest, row", [
    ("x = random.random()\nimport os\n", 0),  # needed before the next import
    ("USAGE = '''\nimport this\n'''\nx = random.random()\n", 0),
    ("setup(2); from os \\\nimport path\nx = random.random()\n", 0),
    ("import os\nsetup(2)\nfrom os import (\n    path\n)\nx = random.random()\n", 4),
    # an import is no use of what it imports
    ("if x:\n    import secrets\nsetup(2)\nimport os\nx = random.random()\n", 5),
])
def test_place_of_the_import_after_something_runs(rest, row):
    rows = ("import random\nsetup[1](1)\n" + rest).split("\n")
    expected = [line.replace("random.random", "secrets.SystemRandom().random") for line in rows]
    expected.insert(row, "import secrets")
    assert patch("\n".join(rows)).split("\n") == expected


def test_place_of_the_import_if_the_patch_adds_lines_above_it():
    read = "import os\ndef read(name):\n    return open('images/' + name).read()\nread('a.txt')\n"
    dice = "import random\nx = random.randint(1, 1)\n"
    patched = read_patched, dice_patched = patch(read), patch(dice)
    assert read_patched.count("\n") > read.count("\n") and dice_patched.startswith("import secrets\n")
    assert patch(read + dice) == "".join(patched)


@pytest.mark.parametrize("existing, added", [
    ("import os", False), ("import os.path", False), ("import sys, os", False), ("import os as system", True),
    ("from os import path", True), ("def f():\n    import os", True), ("# import os", True), ("text = '''\nimport os\n'''", True),
    ("def f():\n    return os.sep", True),  # part of a file
])
def test_imports_are_added_only_if_missing(existing, added):
    code = existing + "\ndef read(name):\n    return open('images/' + name).read()\n"
    patched = patch(code)
    assert patched.count("import os\n") - code.count("import os\n") == added
    assert run(patched, "read('a.txt')") == "picture"


@pytest.mark.parametrize("code", [
    "import random\nx = random.randint(1, 1)\nimport secrets\n",
    "import random\nx = random.randint(1, 1); import secrets\n",
    "import random\ndef roll():\n    import secrets\n    return random.randint(1, 1)\nx = roll()\n",
])
def test_import_that_comes_too_late_or_in_time(code):
    patched = patch(code)
    assert "secrets.SystemRandom().randint" in patched
    assert run(patched, "x") == 1


def test_what_must_match_changes_together():
    code = "import hashlib\ndef save(x):\n    return hashlib.md5(x)\ndef check(x):\n    return hashlib.md5(x) == stored"
    assert patch(code) == code.replace("md5", "sha512")
    assert patch(code, 1, 3) == patch(code, 4, 5) == code


OPEN_IN_A_CALL = "import json\ndef read(name):\n    return json.load(\n        open('images/' + name)\n    )\n"


@pytest.mark.parametrize("code, first, last", [
    ("import yaml\nx = yaml.load(\n    text)\n", 1, 2),
    ("import yaml\nx = yaml.load(\n    text)\nprint 'Python 2'\n", 1, 2),
    ("from numpy import random\nx = random.randint(1, 6)\n", 2, 2),
    ('TEMPLATE = """\nimport random\nx = random.random()\n"""\n', 3, 3),
    ('def f():\n    """Never:\n    requests.get(url, verify=False)\n    """\n    return 1\n', 3, 5),
    (OPEN_IN_A_CALL, 4, 4),
])
def test_the_rest_of_the_file_counts(code, first, last):
    assert scan("\n".join(code.split("\n")[first - 1:last]), RULES)
    assert patch(code, first, last) == code


def test_a_selection_can_start_at_the_end_of_a_docstring():
    code = 'import requests\ndef f(url):\n    """Get.\n    """\n    return requests.get(url, verify=False)\n'
    assert patch(code, 4, 5) == patch(code) == code.replace("False", "True")


def test_only_the_lines_the_rule_reported_change():
    code = "with open('images/' + a) as f: pass\nx = open('images/' + b)\n"  # `with` is up to another rule
    assert patch(code).startswith("import os\n" + code.split("\n")[0] + "\n_safe_path = ")


def test_two_patches_on_one_line():
    code = "import yaml\ndef read(name):\n    return open('images/' + name).read(), yaml.load('[1]')\n"
    patched = patch(code)
    assert "    return open(_safe_path).read(), yaml.safe_load('[1]')\n" in patched
    assert run(patched, "read('a.txt')") == ("picture", "loaded [1]")


def test_lines_below_added_lines_are_patched_too():
    code = (
        "import requests\ndef read(name):\n    return open('images/' + name).read()\n"
        "\npage = requests.get('https://x.org', verify=False)\n"
    )
    assert run(patch(code), "read('a.txt'), page.verify") == ("picture", True)


@pytest.mark.parametrize("body", [
    "return open(x, 'r').read()", "return open('images/' + x).read()", "os.remove(x)", "return redirect(x)", "return make_response(x)",
    "return make_response('Hi ' + x)", "os.system('ls ' + x)", "return eval(x)", "return requests.get(URL, verify=False)", "return yaml.load(x)",
    "return urlopen(x, context=ssl._create_unverified_context())",
    "c = ssl.create_default_context()\n    c.check_hostname = False\n    c.verify_mode = ssl.CERT_NONE\n    return urlopen(x, context=c)",
])
def test_functions_can_be_patched_one_after_the_other(body):
    """What a patch adds to one of them is not taken for something of the program."""
    code = FLASK + "import os, requests, ssl, yaml\n" + "".join(
        f"def {name}():\n    x = request.args.get('x')\n    {body}\n" for name in ("a", "b")
    )
    rows = body.count("\n") + 2
    for one, other in (("a", "b"), ("b", "a")):
        first = code.split("\n").index(f"def {one}():") + 1
        done = patch(code, first, first + rows)
        assert code != done != patch(code)
        first = done.split("\n").index(f"def {other}():") + 1
        assert patch(done, first, first + rows) == patch(done) == patch(code)


def test_placeholders_of_mysql_and_postgresql():
    code = "import pymysql\ndef find(cursor, name):\n    cursor.execute(\"select * from users where name = '%s'\" % name)\n"
    assert patch(code) == code.replace("'%s'\" % name", "%s\", (\"%s\" % name,)")


@pytest.mark.parametrize("first_line", ["", "%matplotlib inline\n", "x = <- y\n"])
def test_no_line_is_added_inside_a_statement(first_line):
    code = first_line + OPEN_IN_A_CALL + "def b(name):\n    return open('images/' + name).read()\n"
    patched = patch(code)
    assert patched.count("_safe_path = ") == 1
    assert OPEN_IN_A_CALL[len("import json\n"):] in patched


@pytest.mark.parametrize("code, expected", [
    ("x = old(a)\ny = old()\nz = old(b)\n", "x = new(a=1)\ny = old()\nz = new(b=1)\n"),
    ("x = old()\nreturn old(a)\n", "x = old()\nreturn new(a=1)\n"),  # part of a function
    ("yield from old()\nyield from old(a)\n", "yield from old()\nyield from new(a=1)\n"),
    ("x = await old()\ny = await old(a)\n", "x = await old()\ny = await new(a=1)\n"),
    ("older(a)\nold(a)\n", "older(a)\nnew(a=1)\n"),
])
def test_rewrites_that_break_the_syntax_are_dropped(code, expected, tmp_path):
    """No rule should have one, but if it does the good ones are still made."""
    def rule(pattern, replacement):
        return {
            "id": "OLD-001", "description": pattern, "vulnerabilities": "TEST", "pattern": pattern,
            "remediation": [{"source": r"\w+\((\w*)\)", "replacement": replacement, "imports": ""}],
        }

    # Two rules with the same id: only the one that reported the line counts.
    (tmp_path / "rules.json").write_text(json.dumps([rule(r"\bold\(", r"new(\1=1)"), rule(r"\bolder\(", "older(\\1)")]))
    assert patch(code, rules=load_rules(tmp_path)[0]) == expected


def test_conditions_are_about_the_file_as_it_was(tmp_path):
    """What one patch writes or removes doesn't stop the next one, nor make it possible."""
    def rule(name, **conditions):
        return {
            "id": f"{name.upper()}-001", "description": name, "vulnerabilities": "TEST", "pattern": rf"\b{name}\(",
            "remediation": [{"source": rf"\b{name}\(", "replacement": f"new_{name}(", "imports": "", **conditions}],
        }

    (tmp_path / "rules.json").write_text(json.dumps([
        rule("a"), rule("b", when_file=r"\ba\("), rule("c", unless_file=r"\bnew_a\("),
        rule("d", when_file=r"\bnew_a\("), rule("e", unless_file=r"\ba\("),
    ]))
    assert patch("a()\nb()\nc()\nd()\ne()\n", rules=load_rules(tmp_path)[0]) == "new_a()\nnew_b()\nnew_c()\nd()\ne()\n"


def test_code_that_does_not_parse_is_still_patched():
    code = "def f(:\n    return hashlib.md5(x)\n"
    assert patch(code) == code.replace("md5", "sha512")


@pytest.mark.parametrize("code", [
    "from numpy import (  # not the one of Python\n    array,\n    random,\n)\ndef roll():\n    return random.randint(1, 6)\n",
    "import random\ndef roll():\n    x = random.random()\n    import secrets\n    return x\n",
    "import random\ndef roll(secrets):\n    return random.random()\n",
])
def test_names_in_code_that_does_not_parse(code):
    assert patch(code) == code
    code += "x = <- y\n"
    assert patch(code) == code


@pytest.mark.parametrize("command", [
    "%matplotlib inline", "!pip install flask", "if x:\n    %matplotlib inline", "%%time", "files = !ls", "a, b = !ls", "t = %time f()",
    "files[1] = !ls", "len?", "?len", "random.choice??", "%time?",
])
def test_commands_of_notebooks(command):
    """The code around them is understood as well as in a file."""
    code = f"{FLASK}def a():\n    x = 1\ndef b():\n    x = request.args.get('x')\n    return redirect(x)\n"
    assert "_parsed = urlparse(x.strip())" in patch(code)
    patched = patch(f"{command}\n{code}")
    assert patched.replace(command + "\n", "", 1) == patch(code)
    if command[0] in "%!":  # the imports may need it
        assert patched.startswith(command)


def test_cells_that_are_indented_as_a_whole():
    """IPython runs them, but only if all of their lines are indented."""
    for indent in ("    ", "\t"):
        for head in ("", "\n", f"{indent}# roll\n", "%%time\n"):
            for imports in ("", f"{indent}import random\n"):
                patched = patch(f"{head}{imports}{indent}x = random.random()\n")
                lines = [line for line in patched.split("\n") if line and line != "%%time"]
                assert f"{indent}import secrets" in lines
                assert all(line.startswith(indent) and not line[len(indent)].isspace() for line in lines)
    for head in ("  # a comment\n", '"""\n  text\n"""\n'):
        assert patch(f"{head}import random\nx = random.random()\n").startswith(head + "import secrets\n")


def test_random_of_numpy_in_a_notebook():
    for line in ("x = random.randint(0, 10, 5)", "import random\nx = random.random()"):
        assert "secrets" in patch(f"%matplotlib inline\n{line}")
        for command in ("%pylab", "%pylab inline"):
            assert patch(f"{command}\n{line}") == f"{command}\n{line}"


@pytest.mark.parametrize("line", ["files = !ls", "len?", "x = <- y"])
def test_import_in_a_string_is_none(line):
    code = f"script = '''\nimport os\n'''\n{line}\ndef read(name):\n    return open('images/' + name).read()\n"
    assert patch(code).startswith("import os\nscript = ")
    code = f"import os\n{line}\ndef read(name):\n    return open('images/' + name).read()\n"
    assert patch(code).count("import os") == 1


@pytest.mark.parametrize("body", ["return open(x, 'r').read()", "os.remove(x)", "return redirect(x)"])
def test_scripts_in_a_string(body):
    """Whatever looks like a condition in them, is not searched for all their variables."""
    script = "if(a==b||c(d,e,f)&&g in h){i(j,k,l)}" * 500
    code = f"{FLASK}import os\nPAGE = '''<script>{script}</script>'''\ndef view():\n    x = request.args.get('x')\n    {body}\n"
    start = time.process_time()
    assert patch(code) != code
    assert time.process_time() - start < 15  # the computers of GitHub are slower


def test_very_long_expressions():
    code = "import hashlib\nx" + ".a()" * 400 + ".b = 1\ny = hashlib.md5(z)\n"
    assert patch(code) == code.replace("md5", "sha512")
    code = respond("return make_response(x)").replace("request.args.get('x')", " + ".join("a" * 1500))
    assert patch(code) == code


def engine(file: Path, *options: str) -> subprocess.CompletedProcess:
    command = [sys.executable, str(ENGINE), str(file), *options]
    return subprocess.run(command, capture_output=True, text=True, encoding="utf-8")


def test_selected_lines(tmp_path):
    """What the extension runs: the whole file, and the lines to analyse."""
    file = tmp_path / "app.py"
    file.write_text(
        '"""Tokens."""\nimport random\n\ndef a_token():\n    return random.random()\n\n'
        "def new_token():\n    s = '\\\\n \"'\n    return random.random()  \n", encoding="utf-8"
    )
    result = json.loads(engine(file, "--format", "engine-result", "--lines", "8:9").stdout)
    assert result["edit"] == {
        "code": "    s = '\\\\n \"'\n    return secrets.SystemRandom().random()  ",
        "imports": "import secrets\n",
        "imports_line": 1,
    }
    result = json.loads(engine(file, "--format", "engine-result", "--lines", "1:5").stdout)
    assert result["edit"]["imports"] == ""  # they go in the lines to replace
    assert result["edit"]["code"].startswith('"""Tokens."""\nimport secrets\nimport random\n')
    assert json.loads(engine(file, "--format", "engine-result", "--lines", "1:3").stdout)["edit"] is None
    assert [m["line"] for m in json.loads(engine(file, "--lines", "8:9").stdout)["matches"]] == [9]
    for wrong in ("0:3", "5:4", "1:99", "x"):
        assert engine(file, "--lines", wrong).returncode != 0


def test_selected_lines_of_a_notebook_cell(tmp_path):
    """The file has all the cells, but the import goes in the one to patch."""
    def edit(first_cell, *options):
        file.write_text(f"{first_cell}\n\n%%time\nprint('Start')\ntoken = random.random()\nprint(token)\nprint('End')", encoding="utf-8")
        return json.loads(engine(file, "--format", "engine-result", *options).stdout)["edit"]

    file = tmp_path / "cells.py"
    assert edit("import random", "--lines", "5:5", "--cell", "2:6") == {
        "code": "token = secrets.SystemRandom().random()", "imports": "import secrets\n", "imports_line": 2,
    }
    assert edit("import random", "--cell", "2:6") == {
        "code": "\n%%time\nimport secrets\nprint('Start')\ntoken = secrets.SystemRandom().random()\nprint(token)",
        "imports": "", "imports_line": 2,
    }
    for first_cell in ("import random; random.seed(1)", "from numpy import random", "import random; secrets = {}"):
        assert edit(first_cell, "--lines", "5:5", "--cell", "2:6") is None
    for wrong in (("--lines", "1:5"), ("--lines", "5:7"), ("--cell", "0:3"), ("--cell", "x")):
        assert engine(file, "--cell", "2:6", *wrong).returncode != 0


def test_findings(tmp_path):
    """What the editor marks. The lines are those of the file, or of the notebook cell, whatever is analysed."""
    def found(*options):
        return json.loads(engine(file, "--format", "engine-result", *options).stdout)["findings"]

    rows = [
        '"""Tokens."""', "import random, yaml", "", "def a_token(file):", "    settings = yaml.load(file)",
        "    return random.random()  ", "", "def new_token(name):", '    os.system("echo " + name)', "    return random.random()",
    ]
    file = tmp_path / "app.py"
    file.write_text("\n".join(rows) + "\n", encoding="utf-8")
    expected = [
        (5, "YAML-LOAD-001"), (6, "RANDOM-001"), (9, "OS-SYSTEM-002"), (9, "SUBPROCESS-CONCAT-001"), (10, "RANDOM-001")
    ]
    for options, first, last, above in [
        ([], 1, 10, 0), (["--lines", "6:9"], 6, 9, 0), (["--lines", "7:8"], 7, 8, 0),
        (["--cell", "4:11"], 4, 11, 3), (["--cell", "4:11", "--lines", "9:10"], 9, 10, 3),
    ]:
        assert [(f["line"], f["rule_id"], f["code"]) for f in found(*options)] == [
            (line - above, rule_id, rows[line - 1]) for line, rule_id in expected if first <= line <= last
        ]
    rule = next(rule for rule in RULES if rule.rule_id == "YAML-LOAD-001")
    assert found("--lines", "5:5") == [{
        "line": 5, "code": rows[4], "rule_id": rule.rule_id,
        "cwe": ["CWE-502"], "owasp": ["Software or Data Integrity Failures"],
        "description": rule.description, "comment": rule.primary_comment(), "same_as": None,
    }]


def test_what_more_than_one_rule_reports():
    """An editor shows a defect once: `same_as` is the rule that says it best."""
    def same(code):
        rows = to_engine_result(scan(code, RULES), code, RULES)["findings"]
        return {row["rule_id"]: row["same_as"] for row in rows}

    ask = "from flask import request\nname = request.args['name']\n"
    found = same(ask + "os.system('ls ' + name)\n")
    assert found["REQUEST-ARGS-001"] == "SUBPROCESS-CONCAT-001", "what says only where the value comes from is worse"
    assert sorted(map(str, found.values())) == ["None"] + ["SUBPROCESS-CONCAT-001"] * (len(found) - 1)
    found = same(ask + "return send_file(name)\n")
    assert found.pop("REQUEST-ARGS-001") in found and [*found.values()] == [None], "also if no rule has an advice"
    assert same(ask + "os.system(other)\nopen(name)\n")["OS-SYSTEM-002"] != "REQUEST-ARGS-001", "another line"
    assert set(same("a = hashlib.md5(x), hashlib.sha1(x)\n").values()) == {None}, "these are two defects"
    assert set(same(ask + "x.y(name)\n").values()) <= {None}, "nobody else says it"
    # Those with "scan": "uses" are the ones that say only where a value comes from.
    assert all(rule.uses == rule.description.endswith("used without a check") for rule in RULES)


def test_findings_of_safe_code():
    result = to_engine_result([], "x = 1\n", RULES)
    assert result["findings"] == [] and result["remaining"] is None


def test_a_line_is_marked_once_for_each_rule():
    """Also if the rule finds more than one variable in it."""
    code = respond("y = request.args.get('y')\n    return make_response(f'{x} {y}')").replace("f'{x} {y}'", 'f"{x} {y}"')
    matches = [m for m in scan(code, RULES) if m["rule_id"] == "MAKE-RESPONSE-FSTRING-001"]
    assert len(matches) == 2 and matches[0]["line"] == matches[1]["line"]
    assert len(to_engine_result(matches, code, RULES)["findings"]) == 1


def test_what_a_patch_leaves():
    """The editor marks it without a new analysis, which would find the same on the same lines."""
    examples = [example.values[0] for example in programs("programs.txt")]
    examples += [path.read_text(encoding="utf-8") for path in sorted((ROOT / "tests/fixtures/detection").glob("*.py"))]
    examples.append(respond("os.system('ping ' + x)\n    return '<p>' + x"))
    seen = set()
    for code in examples:
        rows = code.split("\n")
        for first in {1, len(rows) // 2 + 1}:  # all of it, and the second half
            before = "".join(row + "\n" for row in rows[:first - 1])
            selected = "\n".join(rows[first - 1:])
            result = to_engine_result(scan(selected, RULES, before), selected, RULES, before)
            edit = result["edit"]
            if edit is None:
                assert result["remaining"] is None
                continue
            above = before.split("\n")
            above[edit["imports_line"]:edit["imports_line"]] = edit["imports"].split("\n")[:-1]
            before = "\n".join(above)
            again = to_engine_result(scan(edit["code"], RULES, before), edit["code"], RULES, before)
            assert result["remaining"] == again["findings"], code
            seen.add((bool(edit["imports"]), bool(again["findings"])))
    assert len(seen) == 4  # with imports above and without, with something left and without


def test_a_line_that_the_patch_fixes_is_not_marked():
    code = respond("os.system('ping ' + x)\n    return '<p>' + x")
    result = to_engine_result(scan(code, RULES), code, RULES)
    assert "os.system('ping ' + (x and shlex.quote(x)))" in result["edit"]["code"]
    assert {finding["code"].strip() for finding in result["findings"]} == {"os.system('ping ' + x)", "return '<p>' + x"}
    assert {finding["code"].strip() for finding in result["remaining"]} == {"return '<p>' + x"}


def test_byte_order_mark(tmp_path):
    file = tmp_path / "dice.py"
    file.write_text('"""Tokens."""\nimport random\ntoken = random.random()\n', encoding="utf-8-sig")
    edit = json.loads(engine(file, "--format", "engine-result").stdout)["edit"]
    assert edit["code"].startswith('"""Tokens."""\nimport secrets\n')


def test_module_of_the_program_called_like_the_new_import(tmp_path):
    """`import secrets` would find the one next to the file, or next to the main file."""
    def edit(*options):
        return json.loads(engine(tmp_path / "copy" / "app.py", "--format", "engine-result", *options).stdout)["edit"]

    for folder in ("copy", "app/commands", "other/secrets"):
        (tmp_path / folder).mkdir(parents=True)
    (tmp_path / "copy" / "app.py").write_text("import random\ntoken = random.random()\n")
    folders = [str(tmp_path / folder) for folder in ("app", "app/commands", "other")]
    assert edit() and all(edit("--folder", folder) for folder in folders)
    (tmp_path / "app" / "secrets.py").write_text("KEY = 1\n")
    (tmp_path / "other" / "secrets" / "__init__.py").touch()
    assert edit() and not any(edit("--folder", folder) for folder in folders)
    (tmp_path / "copy" / "secrets.py").touch()
    assert not edit()
