"""
Where a value that comes from outside may do harm: the rules with `"scan": "uses"`.

They find what gives such a value (`request.args`, `input()`, ..), follow it through the
file and report the lines where it may do harm. Every snippet is a program: the lines that
end with `#!` must be reported and the others must not.

    pytest tests/test_uses.py -v
"""
from __future__ import annotations

import textwrap
import time
from pathlib import Path

import pytest

from test_line_rules import RULES, cases, marked, reported, scan

PROGRAMS = Path(__file__).resolve().parent / "fixtures" / "uses"
USES = [rule for rule in RULES if rule.uses]


def view(body: str, value: str = 'request.args.get("name")', name: str = "name") -> str:
    """A page that gets a value from outside, on its third line."""
    return f"@app.route('/')\ndef view(self):\n    {name} = {value}\n" + textwrap.indent(body, "    ") + "\n"


# ---------------------------------------------------------------------------
# Uses that do no harm
# ---------------------------------------------------------------------------
HARMLESS = cases(r'''
## it is compared
if {name} == "x": pass
if "x" == {name}: pass
if {name} in ("a", "b"): pass
if not {name}: pass
if {name} is None or {name} != other: pass
while {name}: pass
assert {name}
ok = {name} in ALLOWED

## it is tested
if {name}.isdigit(): pass
if {name}.startswith("x"): pass
if re.fullmatch("[a-z]+", {name}): pass
if is_valid({name}): pass
if not (a and allowed_name({name}, "x")): pass

## it is measured
if len({name}) > 3: pass
n = int({name})
n = float({name}) + 1
total = 1 + int({name})

## it is shown
print({name})
print("name:", {name})
print("name: " + {name})
flash("Hello " + {name})
abort(400, {name})
raise ValueError({name})
raise errors.NotFound("no " + {name})

## it is the answer of an API
return jsonify({"name": {name}})
return JsonResponse({"name": {name}})
return jsonify(name={name})

## it is cleaned
os.system("ping " + shlex.quote({name}))
os.system(f"ping {quote({name})}")
return "<p>" + escape({name}) + "</p>"
open(os.path.join("files", secure_filename({name})))

## it is given to a page
return render_template("page.html", name={name})
return render(request, "page.html", {"name": {name}})

## it is the key of a constant
column = COLUMNS[{name}]
column = COLUMNS.get({name}, "id")
open(column)

## it is the value of a query
cur.execute("SELECT * FROM users WHERE name = %s", ({name},))
cur.execute("SELECT * FROM users WHERE name = ?", [{name}])
cur.execute("SELECT * FROM users WHERE name = :name", {"name": {name}})
conn.execute(text("SELECT * FROM users WHERE name = :name").bindparams(name={name}))
User.objects.filter(name={name})
User.objects.get(name={name})
session.query(User).filter(User.name == {name}).first()
get_object_or_404(User, name={name})

## it is the value of a query on more lines
cur.execute(
    """
    SELECT * FROM users
    WHERE name = %s
    """, [
        {name},
    ],
)

## it is in a list of values
values = [{name}]
cur.execute("SELECT * FROM users WHERE name = %s", values)

## it is added to a list of values
query, params = "SELECT * FROM users WHERE 1 = 1", []
if {name}:
    query += " AND name = %s"
    params.append({name})
    params.append({name})
cur.execute(query, params)

## it is added to values with names
params = {"id": 1}
params.update({"name": {name}})
cur.execute("SELECT * FROM users WHERE id = %(id)s AND name = %(name)s", params)

## it is one of the arguments of a program
subprocess.run(["ping", "-c", "1", {name}])
subprocess.check_output(["git", "log", {name}], text=True)

## it is a part of a page of a site that is in the code
requests.get("https://example.com/users?name=" + {name})
requests.get("https://example.com/users/" + quote({name}, safe=""))
requests.get(URL, params={"name": {name}}, timeout=5)

## it is in a field that others may read
g.lang = {name}
page["title"] = {name}
app.config["LANG"], g.color = {name}, "red"

## it is quoted in a log
log.info("asked for %r", {name})
log.info(f"asked for {{name}!r}")

## it has another value by then
{name} = "x"
os.system({name})
''')


@pytest.mark.parametrize("name", ["name", "self.name"])
@pytest.mark.parametrize("code", HARMLESS)
@pytest.mark.parametrize("source", [
    'request.args.get("name")', 'request.GET["name"]', "input()", 'request.headers.get("name")', 'session["name"]',
])
def test_uses_that_do_no_harm(code, source, name):
    assert reported(view(code.replace("{name}", name), source, name), USES) == set()


# ---------------------------------------------------------------------------
# Uses that may do harm
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("line", [
    # programs, code
    "os.system(name)", "os.system('ls ' + name)", "print(os.popen(name))", "if os.system(name) == 0: pass",
    "subprocess.run(name, shell=True)", "subprocess.run(['sh', '-c', name])", "subprocess.run([name])",
    "print(eval(name))", "getattr(module, name)", "importlib.import_module(name)", "pickle.loads(name)",
    "return jsonify(run_command(name))", "raise ValueError(run(name))", "n = len(run(name))", "run({name: 1})",
    # files
    "open(name)", "open('images/' + name)", "shutil.rmtree(name)", "return send_file(name)", "Path(name).unlink()",
    "zipfile.ZipFile(name)", "pd.read_csv(name)", "path = os.path.join('images', name)", "path = 'images/' + name",
    # addresses
    "requests.get(name)", "requests.get(f'https://{name}/')", "urllib.request.urlopen(name)", "return redirect(name)",
    "client.get(name)", "url = 'http://' + name",
    # pages
    "return HttpResponse(name)", "return Markup(name)", "return render_template_string(name)", "return name",
    "return f'<p>{name}</p>'", "return '<p>%s</p>' % name", "return render_template(name)", "return mark_safe(name)",
    # others
    "cur.execute(name)", "log.info(name)", "log.info('asked for %s', name)", "etree.fromstring(name)",
    "User(**name)", "job.command = name", "options['path'] = name", "job.name, job.command = 'ls', name",
])
def test_uses_that_may_do_harm(line):
    assert reported(view(line), USES) == {4}


# ---------------------------------------------------------------------------
# What a value is good for after it was cleaned, or checked
# ---------------------------------------------------------------------------
KINDS = {
    "file": "open('files/' + {})",
    "page": "return Response('<p>' + {})",
    "command": "os.system('ls ' + {})",
    "code": "eval({})",
    "log": "log.info('asked for ' + {})",
}


@pytest.mark.parametrize("cleaned, harmful", [
    ("name", "file page command code log"),
    ("name.strip().lower()", "file page command code log"),
    ("re.sub('<script>', '', name)", "file page command code log"),
    ("int(name)", ""),
    ("uuid.UUID(name)", ""),
    ("COLORS.get(name, 'red')", ""),
    ("re.sub(r'\\W', '', name)", ""),
    ("hashlib.sha256(name.encode()).hexdigest()", ""),
    ("secure_filename(name)", ""),
    ("os.path.basename(name)", "page command code"),
    ("shlex.quote(name)", "file page"),
    ("html.escape(name)", "file command code"),
    ("repr(name)", "file page command code"),
    ("name.replace('\\n', ' ')", "file page command code"),
])
@pytest.mark.parametrize("kind", KINDS)
def test_a_value_is_cleaned_for_one_use(cleaned, harmful, kind):
    use = KINDS[kind]
    assert reported(view(use.replace("{}", cleaned)), USES) == ({4} if kind in harmful.split() else set())
    code = view(f"name = {cleaned}\n{use.replace('{}', 'name')}")
    assert reported(code, USES) == ({5} if kind in harmful.split() else set())


@pytest.mark.parametrize("check, harmful", [
    ("name", "file page command code log"),
    ("len(name) < 20", "file page command code log"),
    ("name != 'root'", "file page command code log"),
    ("name.startswith('a')", "file page command code log"),
    ("name.endswith('.txt')", "file page command code log"),
    ("'..' not in name", "file page command code log"),
    ("re.match(r'\\w+', name)", "file page command code log"),
    ("other.isalnum()", "file page command code log"),
    ("name.isalnum()", ""),
    ("name in ('a', 'b')", ""),
    ("name in ALLOWED", ""),
    ("is_valid(name)", ""),
    ("re.fullmatch(r'\\w+', name)", ""),
    ("re.match(r'^[\\w-]+$', name)", ""),
    ("'/' not in name", "page command code"),
])
@pytest.mark.parametrize("kind", KINDS)
def test_a_value_is_checked_for_one_use(check, harmful, kind):
    use, found = KINDS[kind].replace("{}", "name"), kind in harmful.split()
    assert reported(view(f"if {check}:\n    {use}"), USES) == ({5} if found else set())
    assert reported(view(f"if not ({check}):\n    abort(400)\n{use}"), USES) == ({6} if found else set())


@pytest.mark.parametrize("code", cases(r'''
## the check comes too late, or is not for all
name = request.args.get("name")
os.system("ls " + name)  #!
if not name.isalnum(): abort(400)
os.system("ls " + name)

## nothing stops what is not good
name = request.args.get("name")
if not name.isalnum():
    print("not good")
os.system("ls " + name)  #!

## it has a new value after the check
name = request.args.get("name")
if not name.isalnum(): abort(400)
name = request.args.get("other")
os.system("ls " + name)  #!

## it is good, or it has another value
name = request.args.get("name")
if not name.isalnum():
    name = "x"
os.system("ls " + name)

## asked again until it is good
name = input()
while not name.isalnum():
    name = input()
os.system("ls " + name)

## an exception
try:
    n = int(input())
except ValueError:
    raise SystemExit("not a number")
os.system(f"kill {n}")

## a folder
path = os.path.realpath(os.path.join(FOLDER, request.args.get("name")))
if not path.startswith(FOLDER + os.sep): abort(404)
open(path)

## a folder without its end: /files-of-others
path = os.path.join(FOLDER, request.args.get("name"))
if not path.startswith(FOLDER): abort(404)
open(path)  #!

## a site
url = request.args.get("url")
if urlparse(url).hostname not in SITES: abort(400)
requests.get(url)

## only the kind of an address
url = request.args.get("url")
if urlparse(url).scheme not in ("http", "https"): abort(400)
requests.get(url)  #!

## a regex given by name, and one in several rows
name = request.args.get("name")
if not re.fullmatch(pattern="[a-z]+", string=name): abort(400)
os.system("ls " + name)
other = request.args.get("other")
if not re.fullmatch(pattern="[a-z]+ .*", string=other): abort(400)
os.system("ls " + other)  #!
NAME_RE = re.compile("""
    ^ [a-z]+    # the name; and
    (-[0-9]+)?  # its number
    $""", re.VERBOSE)
third = request.args.get("third")
if not NAME_RE.match(third): abort(400)
os.system("ls " + third)
'''))
def test_checks(code):
    assert reported(code, USES) == marked(code)


# ---------------------------------------------------------------------------
# On its way
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("code", cases(r'''
## other variables
a = request.args.get("a")
b = a.strip()
c = d = b
os.system(d)  #!

## step by step
command = "ls "
command = command + request.args.get("a")
os.system(command)  #!
command = "ls "
command += request.args.get("a")
command += " -l"
os.system(command)  #!

## lists, dictionaries, fields
parts = ["ls"]
parts.append(request.args.get("a"))
os.system(" ".join(parts))  #!
options = {"color": "red", "folder": request.args.get("a")}
os.system(options["folder"])  #!
job.command = request.args.get("a")
os.system(job.command)  #!
os.system(job.other)

## some of the ways
name = "x"
if a: name = request.args.get("a")
os.system(name)  #!

## `a and b` is `b`, or something that is empty
name = request.args.get("a")
os.system("ls " + (name and shlex.quote(name)))
os.system("ls " + (name and FOLDER and "x"))
os.system("ls " + (name and name.strip()))  #!
os.system("ls " + (FOLDER and name))  #!
os.system("ls " + (name or "x"))  #!
name = name and shlex.quote(name)
os.system("ls " + name)

## the parts of a text
name = request.args.get("a")
os.system(f"ls {name}")  #!
os.system("ls {}".format(name))  #!
os.system("ls %s" % name)  #!
os.system("ls {name}".format(name="x"))
os.system("ls {name}")

## with, for, walrus, comprehensions, lambda
with open("files/" + request.args.get("a")) as f:  #!
    print(f)
for name in request.args.getlist("a"):
    os.system(name)  #!
if (name := request.args.get("a")):
    os.system(name)  #!
[os.system(x) for x in request.args.getlist("a")]  #!
run = lambda x: os.system(x)
run(request.args.get("a"))  #!

## with the type of the variables
name: str = request.args.get("a")
command: str = "ls " + name
os.system(command)  #!
name: str = shlex.quote(name)
os.system("ls " + name)

## a part of the address of a page
@app.route("/files/<name>/<int:number>")
def show(name, number):
    os.system(f"ls {name}")  #!
    os.system(f"ls {number}")
@api.route("/folders/<name>/<int:number>")
class Folder(Resource):
    def get(self, name, number):
        os.system(f"ls {name}")  #!
        os.system(f"ls {number}")

## None at first
job = None
job = Job()
job.command = request.args.get("a")
class Job:
    def run(self): os.system(self.command)  #!
job.run()
'''))
def test_the_ways_of_a_value(code):
    assert reported(code, USES) == marked(code)


@pytest.mark.parametrize("code", cases(r'''
## the same word in a string, or for an argument
name = request.args.get("name")
os.system("echo + name")
os.system(command, name="x")
os.system(command=name)  #!

## a field of something else, a longer word
name = request.args.get("name")
os.system(server.name)
os.system(names)
os.system(user_name)

## a parameter with the same name
name = request.args.get("name")
def show(name): os.system(name)
show = lambda name: os.system(name)
show = lambda: os.system(name)  #!

## a field of the object itself
class View:
    def get(self):
        self.name = request.args.get("name")
        name = "x"
        os.system(name)
        os.system(self.name)  #!
    def post(self):
        os.system(self.name)  #!

## the variable of another function
def first():
    name = request.args.get("name")
def second():
    name = "x"
    os.system(name)
def third():
    global name
    name = request.args.get("name")
def fourth():
    os.system(name)  #!
'''))
def test_the_variable_itself(code):
    assert reported(code, USES) == marked(code)


@pytest.mark.parametrize("code", cases(r'''
## the value of a query
def remove(address):
    cur.execute("DELETE FROM subscriptions WHERE email = %s", (address,))
f = request.args.get("f")
remove(f)

## a command
def run(what):
    os.system(what)  #!
f = request.args.get("f")
run(f)

## the function returns it, or something made with it
def page(name):
    return "<p>" + name + "</p>"
def same(name):
    return f"{name}"
f = request.args.get("f")
page(f)
open(same(f))  #!
@app.route("/")
def index():
    f = request.args.get("f")
    return page(f)  #!

## the function gives the value
def name():
    return request.args.get("name")
def show():
    print(name())
def run():
    os.system(name())  #!

## methods
class View:
    def show(self, name):
        print(name)
    def run(self, name):
        os.system(name)  #!
    @staticmethod
    def log(name, command):
        print(name)
        os.system(command)
    @classmethod
    def save(cls, name):
        db.execute("INSERT INTO names VALUES (?)", [name])
    def get(self):
        f = request.args.get("f")
        self.show(f)
        self.save(f)
        self.log(f, "ls")
        self.run(f)

## a function in a method
class View:
    def get(self):
        def show(name):
            print(name)
        f = request.args.get("f")
        show(f)

## which argument it is
def go(a, b=1, *, path=None):
    print(a, b)
    open(path)  #!
f = request.args.get("f")
go(f)
go((1, 2), f)
go(b=f, a=1)
go(1, path=f)

## no argument with a path
def go(a, b=1, *, path=None):
    print(a, b)
    open(path)
f = request.args.get("f")
go(f)
go((1, 2), f)
go(b=f, a=1)

## functions with stars
def show(first, *args, **kwargs):
    print(first)
def run(first, *args, **kwargs):
    os.system(args[0])  #!
    eval(kwargs["x"])  #!
f = request.args.get("f")
show(f)
show(1, f)
show(1, x=f)
run(f)
run(1, f)
run(1, x=f)

## two functions with the same name
def go(a):
    print(a)
def go(a):
    open(a)  #!
f = request.args.get("f")
go(f)

## through other functions
def one(a):
    two(1, a)
def two(n, b):
    three(b)
def three(c):
    if c.isdigit(): print(c)
def four(d):
    one(d)
    five(d)
def five(e):
    os.system(e)  #!
f = request.args.get("f")
one(f)
four(f)

## functions that call each other
def one(a, n):
    if n: two(a, n - 1)
    os.system(a)  #!
def two(b, n):
    if n: one(b, n - 1)
def three(c, n):
    if n: four(c, n - 1)
def four(d, n):
    if n: three(d, n - 1)
f = request.args.get("f")
two(f, 1)
three(f, 1)

## functions of other files are judged by their names
f = request.args.get("f")
go(f)
show_names(f)
run_command(f)  #!
download_file(f)  #!
go(command=f)  #!
'''))
def test_functions_of_the_same_file(code):
    assert reported(code, USES) == marked(code)


# ---------------------------------------------------------------------------
# What a function does with the value
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("code", cases(r'''
## a text to find in a database of documents
email = request.args.get("email")
db.users.find_one({"email": email})
db.users.find({"$or": [{"email": email}, {"name": email.strip()}]})
query = {"email": email}
db.users.delete_one(query)
db.users.find({"$where": email})  #!
db.users.find({"email": os.popen(email).read()})  #!

## some JSON, which can be {"$ne": ""}
data = request.get_json()
db.users.find_one({"email": data["email"]})  #!
db.users.find_one({"email": str(data["email"])})
db.users.find_one(data)  #!

## a file that only keeps it
name = request.args.get("name")
with open("names.txt", "a") as file:
    file.write(name + "\n")
with open(path, "w") as file:
    file.write(name)
Path("names.csv").write_text(name)

## a file that is a page, or a program
name = request.args.get("name")
with open("index.html", "w") as file:
    file.write(name)  #!
with open(path, "w") as file:
    file.write("<p>" + name)  #!
with open("/etc/crontab", "a") as file:
    file.write(name)  #!
Path("app.py").write_text(name)  #!

## a file that somebody sends
file = request.files["file"]
table = pd.read_csv(file)
table = pd.read_csv(BytesIO(file.read()))
image = Image.open(file.stream)
default_storage.save("a.txt", file)
file.save(os.path.join(FOLDER, file.filename))  #!

## a file that somebody sends to keep it: also a page, or a program
file = request.files["file"]
file.save(os.path.join(FOLDER, secure_filename(file.filename)))  #!
if not file.filename.endswith((".png", ".jpg")): abort(400)
file.save(os.path.join(FOLDER, secure_filename(file.filename)))

## a form checks what it gets
form = ImportForm(request.POST)
if form.is_valid():
    form.save()

## a site with a fixed host
name = request.args.get("name")
requests.get("https://example.com/%s" % name)  #!
requests.get("https://example.com/{}".format(name))  #!
requests.get("https://%s/users" % name)  #!
requests.get("https://{}.example.com/".format(name))  #!
requests.get("https://example.com/users?name=" + name)
webbrowser.open("https://example.com/?q=" + name)

## the parts of an address
url = request.args.get("url")
if urlparse(url)[1] not in SITES: abort(400)
requests.get(url)

## a function that starts with a fixed name
name = request.args.get("name")
getattr(self, "show_" + name)()
getattr(self, name)()  #!

## functions of the file that give a path
class Store:
    def _path(self, name):
        return os.path.join(FOLDER, name)
    def read(self):
        with open(self._path(request.args.get("name"))) as file:  #!
            return jsonify(file.read())

## numbers of a loop
for n, name in enumerate(request.args.getlist("name")):
    os.system(f"kill {n}")
    os.system(f"kill {name}")  #!

## the answer of another site
request = requests.get("https://example.com/")
data = request.json()
User(**data)
'''))
def test_what_the_functions_do(code):
    assert reported(code, USES) == marked(code)


# ---------------------------------------------------------------------------
# Whole programs
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("code", cases("\n" + (PROGRAMS / "harmful.txt").read_text(encoding="utf-8")))
def test_programs_with_harmful_uses(code):
    assert reported(code) == marked(code)


@pytest.mark.parametrize("code", cases("\n" + (PROGRAMS / "harmless.txt").read_text(encoding="utf-8")))
def test_programs_with_harmless_uses(code):
    assert reported(code) == set()


# ---------------------------------------------------------------------------
# The rules
# ---------------------------------------------------------------------------
SOURCES = {
    "INPUT-001": ["input()", 'input("name: ")', "raw_input()"],
    "SESSION-001": ['session["name"]', 'session.get("name")', 'request.session["name"]'],
    "JSON-LOADS-001": ['json.loads(event["body"])', "json.loads(sys.stdin.read())"],
    "URL-PARSE-001": ["self.path", 'parse_qs(urlparse(self.path).query)["name"][0]', "self.rfile.read(9)"],
    "REQPARSE-001": ['args["name"]'],
    "REQUEST-META-GET-001": ['environ["PATH_INFO"]', 'environ.get("QUERY_STRING")'],
    "REQUEST-ARGS-001": [
        'request.args["name"]', 'request.args.get("name")', 'request.form["name"]', 'request.values.get("name")',
        'request.json["name"]', 'request.get_json()["name"]', 'request.cookies.get("name")', 'request.headers["name"]',
        'request.GET["name"]', 'request.POST.get("name")', 'request.META.get("name")', 'request.query_params["name"]',
        'request.query.get("name")', 'self.get_argument("name")', 'cgi.FieldStorage()["name"].value',
    ],
}


def test_the_rules():
    assert {rule.rule_id for rule in USES} == set(SOURCES)


@pytest.mark.parametrize("rule_id, source", [(rule_id, s) for rule_id, sources in SOURCES.items() for s in sources])
def test_what_gives_a_value(rule_id, source):
    rules, handler = [rule for rule in USES if rule.rule_id == rule_id], "def do_GET(self): pass\n"
    assert reported(view("print(name)\nos.system(name)", source) + handler, rules) == {5}
    assert reported(view(f"print({source})\nos.system({source})", "1") + handler, rules) == {5}
    harmless = f"print(name)\nos.system('ls')\nif {source} == 'x': pass"
    assert reported(view(harmless, source) + handler, rules) == set()


@pytest.mark.parametrize("category, cwe, body", [(category, cwe, body.strip()) for category, examples in {
    "Broken Access Control": {
        "CWE-022": """
            open(os.path.join("data", name))
            send_file("data/" + name)
            shutil.rmtree("data/" + name)
            Path(name).unlink()
            load_file(name)
        """,
        "CWE-601": """
            return redirect(name)
            return RedirectResponse(name)
            response.headers["Location"] = name
            self.send_header("Location", name)
        """,
        "CWE-918": """
            requests.get(name)
            requests.get("http://{}/a".format(name))
            url = "http://" + name
            download(name)
        """,
        "CWE-020": "fetch_file(name)",  # (a file, or an address?)
    },
    "Injection": {
        "CWE-078": """
            os.system("ls " + name)
            subprocess.run(["sh", "-c", name])
            ssh.exec_command(name)
            run_command(name)
            process(command=name)
            job.command = name
        """,
        "CWE-079": """
            return "<p>" + name
            return "<p>" + name, 404
            return make_response(name)
            return render_template_string(name)
            self.write(name)
        """,
        "CWE-090": """
            ldap_conn.search_s("dc=example", 2, "(uid=" + name + ")")
            connection.search("dc=example", "(uid=" + name + ")")
        """,
        "CWE-094": """
            eval(name)
            exec(name)
            sympy.sympify(name)
        """,
        "CWE-113": """
            response.headers["Set-Cookie"] = name
            self.send_header("Set-Cookie", name)
        """,
        "CWE-470": """
            globals()[name]()
            getattr(tools, name)()
            importlib.import_module(name)
        """,
        "CWE-643": """
            tree.xpath("//user[@name='" + name + "']")
            root.findall(".//user[@name='" + name + "']")
        """,
        "CWE-943": """
            users.find({"$where": name})
            users.count({"$where": name})
            users.find_one({"$where": name})
            query.where(name)
            run_sql(name)
        """,
        # (a program or a job? a page or a file? a tag of a page or a table?)
        "CWE-020": """
            task.run(name)
            f.write(name)
            soup.find(name)
            conn.execute(name)
            run_script(name)
            return "", 200, {"Set-Cookie": name}
        """,
    },
    "Security Logging and Alerting Failures": {
        "CWE-117": """
            logging.info("user " + name)
            app.logger.warning(name)
        """,
    },
    "Software or Data Integrity Failures": {
        "CWE-502": """
            pickle.loads(name)
            yaml.load(name)
            unpickle(name)
        """,
        "CWE-915": "User(**name)",
        "CWE-020": 'os.environ["PATH"] = name',
    },
    "Security Misconfiguration": {"CWE-611": "etree.fromstring(name)"},
    "Insecure Design": {"CWE-1333": "re.compile(name)"},
}.items() for cwe, bodies in examples.items() for body in bodies.strip().split("\n")])
def test_what_a_value_does(category, cwe, body):
    """The rule has many weaknesses. An alert has the right one or, if the engine can't tell, the first (CWE-020)."""
    found = [m for m in scan(view(body), USES) if m["line"] == 4]
    assert [(m["owasp"], m["cwe"]) for m in found] == [([category], [cwe])]


def test_what_an_upload_does():
    file = 'request.files["file"]'
    any_file, elsewhere = ("Insecure Design", "CWE-434"), ("Broken Access Control", "CWE-022")
    for body, weaknesses in {
        'file.save(os.path.join("files", file.filename))': [elsewhere, any_file],
        'file.save(os.path.join("files", secure_filename(file.filename)))': [any_file],
        'open("files/" + file.filename, "wb").write(file.read())': [elsewhere, any_file],
        'open("files/" + file.filename, mode="w")': [elsewhere, any_file],
        'Path("files/" + file.filename).write_bytes(file.read())': [elsewhere, any_file],
        'open("files/" + file.filename)': [elsewhere],
    }.items():
        found = scan(view(body, file, "file"), USES)
        assert [(m["line"], [*zip(m["owasp"], m["cwe"])]) for m in found] == [(4, weaknesses)], body
    # What the engine can't tell has the categories of the rule
    found = scan(view("cursor.callproc(name)"), USES)
    assert [(m["owasp"], m["cwe"]) for m in found] == [(["Broken Access Control", "Injection"], ["CWE-020"])]


def test_two_values_of_an_object():
    """Only one is in the log. The way of the other one must not tell what the first does, if it is asked again."""
    code = """
def save(user):
    user.name = request.form["name"]
    user.notes = request.form["notes"]
    logging.info("Changed: " + user.name)
"""
    for _ in range(2):
        found = [(m["line"], m["owasp"]) for m in scan(code, USES)]
        assert found == [(5, ["Security Logging and Alerting Failures"])]


def test_one_finding_for_a_line():
    """A line can do harm with more than one value, or with the same one in more than one way."""
    code = view("other = request.args.get('other')\nos.system(name + other + name)")
    assert [(m["line"], m["rule_id"], m["captured_var"]) for m in scan(code, USES)] == [
        (5, "REQUEST-ARGS-001", "name")
    ]


@pytest.mark.parametrize("code, lines", [
    (view("print(name)\nos.system(name)\nprint(name)"), {5}),
    (view('return f"""\n<b>\n{name}\n</b>\n"""'), {6}),
    ("app = Flask(__name__)\nprint(app)\napp.secret_key = 'k3y'\n", {3}),
    ("import defusedxml.ElementTree as ET\ndef read(path):\n    return ET.parse(path)\n", set()),
    ("import os\nname = 'ls'\nif True:\n    name += input()\nos.system(name)\n", {5}),
])
def test_a_part_of_a_file(code, lines):
    """A selection has the findings that the whole file has there, wherever the value comes from."""
    rows = code.splitlines(keepends=True)
    whole = {(m["line"], m["rule_id"]) for m in scan(code, RULES)}
    assert {line for line, _ in whole} == lines
    for first in range(len(rows)):
        for last in range(first + 1, len(rows) + 1):
            before, part, after = ("".join(r) for r in (rows[:first], rows[first:last], rows[last:]))
            found = {(m["line"] + first, m["rule_id"]) for m in scan(part, RULES, before, after)}
            assert found == {(line, rule_id) for line, rule_id in whole if first < line <= last}


def test_what_a_comment_says():
    """It is no code: the program doesn't use defusedxml, and doesn't save anything."""
    read = view("root = ET.fromstring(name)", "request.data")
    assert reported(read, USES) == {4}
    assert reported("# use defusedxml here\n" + read, USES) == {5}
    assert reported('"""It uses defusedxml."""\n' + read, USES) == {5}
    assert reported("import defusedxml.ElementTree as ET\n" + read, USES) == set()


@pytest.mark.parametrize("length", [1, 10, 100, 1500])
def test_a_long_chain_of_functions(length):
    code = "f = request.args.get('f')\nf0(f)\n"
    code += "".join(f"def f{i}(a):\n    f{i + 1}(a)\n" for i in range(length))
    assert reported(code + f"def f{length}(a):\n    print(a)\n", USES) == set()
    # (too long to follow: then it is where the value comes from)
    lines = {2 * length + 4} if length < 1000 else {1}
    assert reported(code + f"def f{length}(a):\n    os.system(a)\n", USES) == lines


@pytest.mark.parametrize("code, lines", [
    ("".join(f"v{i} = request.args.get('v{i}')\nprint(v{i})\n" for i in range(400)), 0),
    ("x = request.args.get('x')\n" + "x = x + f(x)\n" * 1500 + "os.system(x)\n", 1),
    ("".join(f"def f{i}(a):\n" + "".join(f"    f{j}(a)\n" for j in range(60)) for i in range(60)) + "f0(input())\n", 0),
    ("d = {}\n" + "".join(f"d['k{i}'] = input()\n" for i in range(800)) + "os.system(d['k1'])\n", 1),
    ("def f0(a):\n    os.system('ls ' + a)\n" + "".join(
        f"def f{i}(a):\n    if a:\n        f{i - 1}(a)\n    f{i - 1}(a)\n" for i in range(1, 60)
    ) + "f59(input())\n", 1),
    ("name = input()\n" + "".join(
        f"command = 'tool{i} ' + name\nprint(command)\nos.system(command)\n" for i in range(600)
    ), 600),
    ("def main():\n    while True:\n        choice = input()\n        if choice == 'q': break\n" + "".join(
        f"        elif choice == '{i}':\n            name = input()\n            os.system('tool{i} ' + name)\n"
        for i in range(600)
    ), 600),
    ("class App:\n    def ask(self): self.name = input()\n" + "".join(
        f"    def step{i}(self):\n        self.name = input()\n        self.step{(i * 7 + 1) % 300}()\n"
        f"        os.system('tool{i} ' + self.name)\n        self.name = self.name.strip()\n"
        for i in range(300)
    ), 300),
    ("x = " + 'f"{' * 5000, 0),
    ('x = f"""{a\n' * 1500, 0),
    ("re.compile('([" + "".join(map(chr, range(0x4E00, 0x7E00))) + "]+ ?)*$')\n", 1),
    ("re.compile(r'" + "(?:" * 9 + r"\b" + "){9}" * 9 + "(a+)+$')\n", 0),
    ("import requests\n" + "".join(
        f"def get{i}(url, verify=False):\n    return requests.get(url, verify=verify)\n" for i in range(1500)
    ), 1500),
    ("import re\ndef find(name, text):\n    name = f\"" + "|".join(["{name}"] * 6) + "\"\n    return re.match(name, text)\n", 0),
    ("import re\nP0 = r'(?:\\w+\\s*)+'\n" + "".join(f"P{i} = r'(?:{i}|' + P{i - 1} + r')*'\n" for i in range(1, 300))
     + "".join(f"re.compile(P{i})\n" for i in range(300)), 0),
    ("import traceback\nfrom flask import Flask, jsonify\napp = Flask(__name__)\n@app.route('/')\ndef page():\n"
     "    return jsonify(error=traceback.format_exc())\nIMAGE = '" + "3fa9c0b17e" * 5000 + "'\n", 1),
], ids=[
    "many variables", "many values", "all call all", "many keys", "each calls the next one twice",
    "a long script", "a long menu", "a long class", "f-strings that nobody closes",
    "one that nobody closes in each row", "a regex with many letters", "a regex with loops in loops",
    "many functions that don't check certificates", "a regex made of itself", "regexes made of others",
    "a very long row, and a traceback",
])
def test_it_does_not_take_long(code, lines):
    start = time.process_time()
    assert len(reported(code)) == lines
    assert time.process_time() - start < 60  # the computers of GitHub are slower


@pytest.mark.parametrize("row", ["x = 'a'" + " + 'b'" * 900, "x = a" + " + b" * 900, "x = a" + ".b(1)" * 900])
def test_a_very_long_sum(row):
    """What can't be followed that far doesn't stop the rest of the file from being looked at."""
    code = (
        "import requests\nfrom flask import Flask\nfrom flask_cors import CORS\nfrom flask_wtf.csrf import CSRFProtect\n"
        "app = Flask(__name__)\napp.config['WTF_CSRF_ENABLED'] = False\nCORS(app, origins='*', supports_credentials=True)\n"
        "def get(url, verify=False):\n    return requests.get(url, verify=verify)\n"
    )
    rules = {m["rule_id"] for m in scan(code, RULES)}
    assert rules >= {"CSRF-OFF-001", "CORS-CREDENTIALS-001", "VERIFY-DEFAULT-001"}
    assert {m["rule_id"] for m in scan(code + row + "\n", RULES)} == rules


@pytest.mark.parametrize("code, lines", [
    ("""
def f(name):
    while name not in ("x", "y"):
        try:
            for name in names:
                if (name := pair(name, 1)):
                    break
                size = int(name) + request.form.get("q")
        except Exception as e:
            pass
""", set()),
    ("""
while True:
    while True:
        break
        name = request.json
        if not name.isalnum():
            name = request.json
os.system(name)
""", {8}),
    ("""
def run(name):
    while name not in NAMES:
        while name in names:
            subprocess.run(request.args["q"], shell=True)
            break
""", {5}),
    ("""
def is_good(name):
    return is_good()
def run(name):
    name = request.args["q"] if is_good(name) else name
    names["k"] = run(names["k"]) if names["k"] not in NAMES else name
""", set()),
    ("""
is_good = is_good or is_good()
name = input()
if is_good:
    os.system(name)
""", {5}),
], ids=["a loop in a try in a loop", "a loop in a loop", "a break", "a test that calls itself", "a flag made of itself"])
def test_questions_that_come_back(code, lines, capsys):
    """The way of a value goes through the same place again and again."""
    assert reported(code.lstrip("\n")) == {line - 1 for line in lines}
    assert "not followed" not in capsys.readouterr().err


def test_unfinished_code():
    """While a program is written. What can't be read is taken as it is, line by line."""
    assert reported('name = request.args.get("name")\nos.system(name)\nif name', USES) == {2}
    assert reported('name = request.args.get("name")\nprint(name)\ndef f(', USES) == set()
    assert reported('def view():\n    name = request.args.get("name")\n    os.system("ls " + name\n', USES) == {3}
