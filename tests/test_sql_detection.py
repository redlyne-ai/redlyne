"""
SQL injections that can't be seen one line at a time.

A query can be put together in many ways, and most of them have a safe twin.
Here is what programs really do, in both versions: the unsafe one must be
reported in the line where the value gets into the query, the safe one must
not be reported.

These are the rules that read whole statements ("scan": "statements"). The
older ones in sql.json go line by line.

    pytest tests/test_sql_detection.py -v
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ENGINE = ROOT / "launch_tool" / "redlyne_engine.py"
sys.path.insert(0, str(ENGINE.parent))

from redlyne_engine import RULES_DIR, _statements, load_rules, scan, to_engine_result  # noqa: E402

ALL_RULES, _ = load_rules(RULES_DIR)
RULES = [rule for rule in ALL_RULES if rule.statements]
OLD_RULES = [rule for rule in ALL_RULES if not rule.statements]


@pytest.fixture(autouse=True)
def nothing_left_out(capsys):
    """No statement of a snippet is skipped because of an exception."""
    yield
    assert "not read" not in capsys.readouterr().err


def found(code: str, first: int = 1, last: int | None = None) -> set[tuple[str, int]]:
    """What is reported in some lines of a file: the rules and the lines."""
    rows = code.split("\n")
    last = last or len(rows)
    before = "".join(row + "\n" for row in rows[:first - 1])
    after = "".join("\n" + row for row in rows[last:])
    matches = scan("\n".join(rows[first - 1:last]), RULES, before, after)
    return {(m["rule_id"], m["line"] + first - 1) for m in matches}


def cases(text: str) -> list:
    """The snippets in a text: each one has its name above, after `##`."""
    pairs = re.findall(r"(?ms)^## ([^\n]*)\n(.*?)\n(?=\n*(?:^## |\Z))", text)
    assert len({name for name, _ in pairs}) == len(pairs) == text.count("\n## ")
    return [pytest.param(code, id=name) for name, code in pairs]


def lines_to_report(code: str) -> set[int]:
    """The ones that end with `#!`, or else the first."""
    return {n for n, row in enumerate(code.split("\n"), 1) if row.endswith("#!")} or {1}


# ---------------------------------------------------------------------------
# A value in the text of the query
# ---------------------------------------------------------------------------
VALUES = cases(r'''
## f-string in the call
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")

## +
cur.execute("SELECT * FROM users WHERE name = '" + name + "'")

## %
cur.execute("SELECT * FROM users WHERE name = '%s'" % name)

## % with a tuple
cur.execute("SELECT * FROM users WHERE age > %d AND name = '%s'" % (age, name))

## % with names
cur.execute("SELECT * FROM users WHERE name = '%(name)s'" % {"name": name})

## % with all the variables
cur.execute("SELECT * FROM users WHERE name = '%(name)s'" % locals())

## format
cur.execute("SELECT * FROM users WHERE name = '{}'".format(name))

## format with names
cur.execute("SELECT * FROM users WHERE name = '{name}'".format(name=name))

## format with names in a dict
cur.execute("SELECT * FROM users WHERE name = '{name}'".format(**values))

## format_map
cur.execute("SELECT * FROM users WHERE name = '{name}'".format_map(values))

## replace
cur.execute("SELECT * FROM users WHERE name = ':name'".replace(":name", name))

## lower case
cur.execute(f"select * from users where name = '{name}'")

## the query in a variable
query = f'SELECT * FROM users WHERE name = "{name}"'  #!
cur.execute(query)

## many lines
cur.execute(
    f"""
    SELECT *
    FROM users
    WHERE name = '{name}'  #!
    """
)

## a string on each line
cur.execute("SELECT * FROM users "
            "WHERE name = '" + name + "' "  #!
            "ORDER BY id")

## more values, and more lines
query = "SELECT * FROM users WHERE name = '" + name + "'"  #!
if city:
    query += " AND city = '" + city + "'"  #!
cur.execute(query)

## more values, each one on its line
cur.execute(
    f"""
    SELECT * FROM users
    WHERE name = '{name}' AND city = '{city}'  #!
    ORDER BY id
    LIMIT {limit}  #!
    """
)
cur.execute("SELECT * FROM users WHERE name = '%s' AND city = '%s' AND age > %d" % (
    name,  #!
    city,  #!
    age,
))
cur.execute("SELECT * FROM users WHERE name = '%(name)s' AND city = '%(city)s'" % {
    "name": name,  #!
    "city": city,  #!
})

## template in a constant
QUERY = """
    select *
    from users
    where name = '%s'
"""

def find(cur, name):
    cur.execute(QUERY % name)  #!

## template in a class
class Queries:
    FIND = "SELECT * FROM users WHERE name = '{}'"

def find(cur, name):
    cur.execute(Queries.FIND.format(name))  #!

## template in a dict
QUERIES = {"all": "SELECT * FROM users", "one": "SELECT * FROM users WHERE name = '%s'"}

def find(cur, name):
    cur.execute(QUERIES["one"] % name)  #!

## template that the caller gives
def find(cur, template, name):
    cur.execute(template % name)  #!
    cur.execute(template.format(name))  #!

## += under a condition
def search(cur, name=None, city=None):
    query = "SELECT * FROM users WHERE 1 = 1"
    if name:
        query += f" AND name = '{name}'"  #!
    if city:
        query += " AND city = ?"
    cur.execute(query, [city] if city else [])

## conditions in a list
def search(cur, name, city):
    where = ["1 = 1"]
    if name:
        where.append("name = '%s'" % name)  #!
    where.extend(["city = ?"])
    cur.execute("SELECT * FROM users WHERE " + " AND ".join(where), [city])

## conditions in a generator
cur.execute("SELECT * FROM users WHERE " + " OR ".join(f"name = '{n}'" for n in names))

## conditions in a loop
def search(cur, filters):
    where = ""
    for key, value in filters.items():
        where = where + key + " = '" + value + "' AND "  #!
    cur.execute("SELECT * FROM users WHERE " + where + "1 = 1")

## conditions from a loop
def search(cur, filters):
    where = [""]
    where.extend(f"{k} = '{v}'" for k, v in filters.items())  #!
    cur.execute("SELECT * FROM users WHERE " + " AND ".join(filter(None, where)))

## conditions from a loop, some of them safe
def search(cur, filters):
    where = []
    for key, value in filters.items():
        if value is None:
            continue
        if isinstance(value, list):
            where.append(f"id IN ({','.join(value)})")  #!
            continue
        where.append("name = ?")
    cur.execute("SELECT * FROM users WHERE " + " AND ".join(where), names)

## condition alone
def conditions(filters):
    clauses = []
    for key, value in filters.items():
        clauses.append(f"{key} = '{value}'")  #!
    return clauses

def condition(key, value):
    return "%s = '%s'" % (key, value)  #!

def find(cur, filters):
    cur.execute("SELECT * FROM users WHERE " + " AND ".join(conditions(filters)))

## condition only if there is a value
query = "SELECT * FROM users"
query += name and f" WHERE name = '{name}'"  #!

## conditions of an object
class Search:
    def __init__(self):
        self.where = []

    def by_name(self, name):
        self.where.append(f"name = '{name}'")  #!

    def run(self, cur):
        cur.execute("SELECT * FROM users WHERE " + " AND ".join(self.where))

## conditions of an object, in a dict
class Search:
    def __init__(self):
        self.where = {}

    def by_name(self, name):
        self.where["name"] = name
        self.where.update(city=None)

    def run(self, cur):
        where = " AND ".join(f"{k} = '{v}'" for k, v in self.where.items())  #!
        cur.execute("SELECT * FROM users WHERE " + where)

## global variable
last_name = ""

def ask():
    global last_name
    last_name = input("Name: ")

def find(cur):
    cur.execute(f"SELECT * FROM users WHERE name = '{last_name}'")  #!

## template of a class
class Queries:
    FIND: str = "SELECT * FROM users WHERE name = '%s'"

cur.execute(Queries.FIND % name)  #!

## template of an object
class Users:
    def __init__(self):
        self.query = "SELECT * FROM users WHERE name = '{}'"

    def find(self, cur, name):
        cur.execute(self.query.format(name))  #!

    def close(self):
        self.query = ""

## what is in the fields of a class
def update(cur, item_id, item: Item):
    fields = ", ".join(f"{k} = '{v}'" for k, v in item.dict().items())  #!
    cur.execute(f"UPDATE items SET {fields} WHERE id = ?", (item_id,))
    cur.execute(f"DELETE FROM items WHERE name = '{item.model_dump()['name']}'")  #!

## all the fields of a dict
def update(cur, fields):
    pairs = ", ".join(f"{k} = '{v}'" for k, v in fields.items())  #!
    cur.execute(f"UPDATE users SET {pairs} WHERE id = ?", (1,))

## values in a list
values = [name, city]
cur.execute("INSERT INTO users VALUES ('%s', '%s')" % tuple(values))  #!
cur.execute("INSERT INTO users VALUES ('{}', '{}')".format(*values))  #!

## as many places as values
marks = ", ".join(["'%s'"] * len(row))
cur.execute(f"INSERT INTO users VALUES ({marks})" % tuple(row))  #!
cur.execute("INSERT INTO users VALUES (" + ("'{}', " * len(row))[:-2].format(*row) + ")")  #!

## values quoted by the driver, but put in before
rows = b", ".join(cur.mogrify("('%s', now())" % name) for name in names)  #!
cur.execute(b"INSERT INTO users VALUES " + rows)

## one of many values
cur.execute(f"SELECT * FROM users WHERE name = '{row['name']}'")  #!
cur.execute(f"SELECT * FROM users WHERE name > '{max(names)}'")  #!
cur.execute(f"SELECT * FROM users WHERE name = '{str(name, 'utf-8')}'")  #!
cur.execute(f"SELECT * FROM users WHERE name = '{request.args.get('name', type=str)}'")  #!
cur.execute(f"SELECT * FROM '{os.path.join('data', name)}'")  #!

## quoted by hand
def quote(text):
    return "'" + str(text) + "'"

cur.execute("SELECT * FROM users WHERE name = " + quote(name))  #!

## escaped, but not for SQL
cur.execute(f"SELECT * FROM users WHERE id = {html.escape(user_id)}")  #!
cur.execute(f"SELECT * FROM users WHERE id = {escape(user_id)}")  #!

## escaped, but not in quotes
cur.execute("SELECT * FROM users WHERE id = " + user_id.replace("'", "''"))

## one of the things that the user has seen
name = st.selectbox("Name", names)
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## settings of a user
cur.execute(f"SELECT * FROM pages WHERE theme = '{user_settings['theme']}'")

## with a comment
cur.execute(f"""
    SELECT *  -- we don't need all of them
    FROM users  /* the main table */
    WHERE name = '{name}'  #!
""")

## after another text
search("users", f"SELECT * FROM users WHERE name = '{name}'")  #!

## annotated
query: str = f"SELECT * FROM users WHERE name = '{name}'"  #!
rows: list
cur.execute(query)

## put together before
full_name = first + last
query = "SELECT * FROM users WHERE name = '"
query = query + full_name + "'"  #!

## the first part is in another file
cur.execute(FIND_USER % (name, age))  #!
cur.execute(FIND_USER.format(name))  #!

## value with a default
name = name or "Ann"
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## numbers that nobody has checked
def find(cur, ids, page: int):
    cur.execute("SELECT * FROM users WHERE id IN (" + ",".join(map(str, ids)) + ")")  #!
    cur.execute(f"SELECT * FROM users LIMIT 10 OFFSET {page}")  #!

## without quotes
cur.execute("DELETE FROM users WHERE id = " + str(user_id))

## like
cur.execute(f"SELECT * FROM users WHERE name LIKE '%{name}%'")

## between
cur.execute(f"SELECT * FROM logs WHERE day BETWEEN {first} AND ?", (last,))

## all the values of a row
cur.execute("INSERT INTO users VALUES {}".format(tuple(row)))

## stored procedure
cur.execute(f"EXEC dbo.GetUser '{name}'")

## query that a function returns
def by_name(name):
    return "SELECT * FROM users WHERE name = '" + name + "'"  #!

## condition that a function adds
def by_name(query, name):
    return query + " AND name = '" + name + "'"  #!

## attribute that a method adds to
class Search:
    def by_name(self, name):
        self.query += f" AND name = '{name}'"  #!

## lambda
find = lambda name: f"SELECT * FROM users WHERE name = '{name}'"

## one of two queries
query = f"SELECT * FROM users WHERE name = '{name}'" if name else "SELECT * FROM users"

## in a try block
def find(name):
    try:
        query = "SELECT * FROM users WHERE name = '" + name + "'"  #!
    except TypeError:
        query = "SELECT * FROM users"
    return connect().execute(query)

## at the end of a try block
def find(cur, name):
    try:
        query = "SELECT * FROM users"
    except TypeError:
        raise
    else:
        query += f" WHERE name = '{name}'"  #!
    finally:
        cur.execute(f"DELETE FROM logs WHERE name = '{name}'")  #!

## with a default, from a try block
try:
    name = request.args["name"]
except KeyError:
    name = "Ann"
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## at the start of a block
def find(cur, name):
    while cur.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchone():  #!
        if cur.execute(f"SELECT * FROM users WHERE last = '{name}'").fetchone():  #!
            for row in cur.execute(f"SELECT * FROM logs WHERE name = '{name}'"):  #!
                match cur.execute(f"SELECT * FROM teams WHERE name = '{name}'").fetchone():  #!
                    case None:
                        print(row)

## in a match block
def find(cur, kind, name):
    match kind:
        case "user":
            cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
        case _:
            cur.execute("SELECT * FROM teams")

## in a loop
for name in names:
    cur.execute("DELETE FROM users WHERE name = '%s'" % name)  #!

## in the header of a block
if cur.execute(f"SELECT 1 FROM users WHERE name = '{name}'").fetchone():
    print(name)

## in a function inside another one
def finder(name):
    def find(cur):
        return cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
    return find

## connection with another name
with sqlite3.connect("users.db") as link:
    link.execute("SHOW TABLES LIKE '%s'" % name)  #!

## asynchronous
async def find(pool, name):
    async with pool.acquire() as conn:
        return await conn.fetchrow(f"SELECT * FROM users WHERE name = '{name}'")  #!

## attribute of an attribute
self.db.connection.cursor().execute("DELETE FROM users WHERE id = " + self.request.POST["id"])

## bytes
cur.execute(b"SELECT * FROM users WHERE name = '%s'" % name)

## other functions around the text
cur.execute(textwrap.dedent(f"""
    SELECT * FROM users
    WHERE name = '{name}'  #!
""").strip())

## text() of SQLAlchemy
session.execute(text(f"SELECT * FROM users WHERE name = '{name}'"))

## part of a query of SQLAlchemy
session.query(User).filter(text("name = '" + name + "'")).all()

## Django
User.objects.extra(where=["name = '%s'" % name])  #!
User.objects.raw("SELECT * FROM users WHERE id = %s" % request.GET["id"])  #!

## pandas
df = pd.read_sql(sql=f"SELECT * FROM users WHERE name = '{name}'", con=engine)

## Spark
df = spark.sql(f"select * from users where name = '{name}'")

## composed with psycopg, but the value is in the text
cur.execute(sql.SQL(f"SELECT * FROM {{}} WHERE name = '{name}'").format(sql.Identifier(table)))

## address without a number in the route
@app.route("/users/<user_id>")
def user(user_id):
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")  #!

@app.route("/cities/<city_id>")
def city(city_id: int):  # (Flask doesn't look at the types)
    cur.execute(f"SELECT * FROM cities WHERE id = {city_id}")  #!

@app.get("/countries/<string:country_id>")
def country(country_id: int):
    cur.execute(f"SELECT * FROM countries WHERE id = {country_id}")  #!

@app.get("/teams/{team_id}")
def team(team_id: Union[int, str]):
    cur.execute(f"SELECT * FROM teams WHERE id = {team_id}")  #!

## option of a script, which can be anything
parser.add_argument("--name", help="name of the user")
parser.add_argument("--limit", type=int)
args = parser.parse_args()
cur.execute(f"SELECT * FROM users WHERE name = '{args.name}' LIMIT {args.limit}")  #!

@click.command()
@click.option("--user-id", required=True)
def show(user_id: int):  # (click doesn't look at the types, either)
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")  #!

## compared with something that nobody has checked, either
def find(cur, first, last, page):
    if first <= last and page == last and first > "0":
        cur.execute(f"SELECT * FROM users LIMIT {first}")  #!
        cur.execute(f"SELECT * FROM users LIMIT {page}")  #!

## a number only if all goes well
def find(cur, n, m):
    try:
        n = int(n)
    except ValueError:
        pass
    with suppress(ValueError):
        m = int(m)
    cur.execute(f"SELECT * FROM users WHERE id = {n}")  #!
    cur.execute(f"SELECT * FROM users WHERE id = {m}")  #!

## functions of the file that promise too much
def quote(value):
    if value is None:
        return "NULL"
    return "'" + str(value) + "'"

def quote_all(values):
    return ", ".join(quote(value) for value in values)

def sanitize_input(text):
    """Clean the input of the user."""
    return html.escape(text.strip())

def clean(text):
    return re.sub(r"<[^>]*>", "", text)

def validate_input(value, field):
    if not value or not value.strip():
        raise ValueError(f"{field} can't be empty")
    return value.strip()

def is_safe(text):
    return not any(word in text.lower() for word in ["drop", "delete", "--", ";"])

def is_valid_name(name):
    return 3 <= len(name) <= 30

def validate_name(name):
    if not name.isalnum():
        logger.warning("strange name: %s", name)
        return False
    return True

def find(cur, name, names, other):
    cur.execute(f"SELECT * FROM users WHERE name = {quote(name)}")  #!
    cur.execute(f"SELECT * FROM users WHERE name IN ({quote_all(names)})")  #!
    cur.execute(f"SELECT * FROM users WHERE name = '{sanitize_input(name)}'")  #!
    cur.execute(f"SELECT * FROM users WHERE name = '{clean(name)}'")  #!
    name = validate_input(name, "name")
    if is_safe(name) and is_valid_name(name):
        cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
    validate_name(other)
    cur.execute(f"SELECT * FROM users WHERE name = '{other}'")  #!

## functions of the file that give what the user sends
def param(name, default=""):
    return request.args.get(name, default)

def by_name(name):
    return f"SELECT * FROM users WHERE name = '{name}'"  #!

def find():
    cur.execute(f"SELECT * FROM users WHERE city = '{param('city')}'")  #!
    cur.execute(by_name(param("name")))

## escaped for something else
from html import escape

cur.execute(f"SELECT * FROM users WHERE name = '{escape(name)}'")  #!
cur.execute(f"SELECT * FROM users WHERE name = '{bleach.clean(name)}'")  #!
cur.execute(f"SELECT * FROM users WHERE name = '{safe_get(data, 'name')}'")  #!
cur.execute("SELECT * FROM users WHERE name = '" + name.replace("'", "\\'") + "'")  #!

## checked as a whole
def webhook(cur):
    verify_signature(request)
    data = request.get_json()
    validate(data, SCHEMA)
    cur.execute(f"INSERT INTO events (kind) VALUES ('{data['kind']}')")  #!
    if form.validate() and check_message(message):
        cur.execute(f"SELECT * FROM users WHERE name = '{form.name.data}'")  #!
        cur.execute(f"SELECT * FROM users WHERE name = '{message.text}'")  #!

## request with another name
def user(req):
    name = req.GET.get("name")
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
    cur.execute(f"SELECT * FROM users WHERE name = '{req.POST['name']}'")  #!

## request, kept in an attribute
class Search(View):
    def setup(self, request):
        self.city = request.GET.get("city")

    def rows(self):
        cur.execute(f"SELECT * FROM users WHERE city = '{self.city}'")  #!

## classes and types of a route that are in another file, or don't say much
from schemas import User

Text = Annotated[str, Query(max_length=50)]

class City(BaseModel):
    id: int
    name: str = Field(min_length=2)

@app.post("/users")
def add(user: User, city: City, text: Text):
    cur.execute(f"INSERT INTO users (name) VALUES ('{user.name}')")  #!
    cur.execute(f"UPDATE cities SET name = '{city.name}' WHERE id = {city.id}")  #!
    cur.execute(f"SELECT * FROM users WHERE name LIKE '%{text}%'")  #!

## more queries in a statement
async def load(conn, user_id, name):
    await asyncio.gather(
        conn.fetch("SELECT * FROM users WHERE id = $1", user_id),
        conn.fetch(f"SELECT * FROM users WHERE name = '{name}'"),  #!
    )
    return {
        "teams": conn.execute(f"SELECT * FROM teams WHERE name = '{name}'").fetchall(),  #!
        "users": conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchall(),
    }

## after a constant of another file
query = BASE_QUERY + " AND name = '" + name + "'"

## condition for a function that makes the query
import sqlite3
rows = db.select("users", where=f"name = '{name}'", order="id")  #!

## in a `:=`
if rows := cur.execute(sql := f"SELECT * FROM users WHERE name = '{name}'").fetchall():  #!
    print(rows)

## a value on each line
cur.execute(f"UPDATE users SET name = '{name}', "  #!
            f"city = '{city}' "  #!
            "WHERE id = " + user_id)  #!

## a value on each line, after the template
cur.execute("""UPDATE users SET name = '%s', age = %s,
    city = '%s'""" % (
    name,  #!
    int(age),
    city,  #!
))
query = "INSERT INTO users VALUES ('{name}', '{city}')".format(
    name=name,  #!
    city=city,  #!
)
cur.execute(query)

## a value in each statement
query = "INSERT INTO users VALUES ("
query += "'" + name + "', "  #!
query = query + "'" + city + "')"  #!
cur.execute(query)

## a value for each filter
def search(cur, name=None, city=None, age=None, team=None, role=None):
    query = "SELECT * FROM users WHERE 1 = 1"
    if name:
        query += f" AND name = '{name}'"  #!
    if city:
        query += f" AND city = '{city}'"  #!
    if age:
        query += f" AND age = {age}"  #!
    if team:
        query += f" AND team = '{team}'"  #!
    if role:
        query += f" AND role = '{role}'"  #!
    cur.execute(query)

## a value that gets longer before it gets into the query
def find(cur, text, year, month):
    text = f"%{text}%"
    month = f"{year}-{month}"
    cur.execute("SELECT * FROM users WHERE name LIKE ?", (text,))
    cur.execute(f"SELECT * FROM users WHERE name LIKE '{text}' AND month = '{month}'")  #!

## quoted by a function that does nothing else
def quoted(text):
    return f"'{text}'"

def all_quoted(texts):
    return ", ".join(f"'{text}'" for text in texts)

def find(cur, name, names):
    cur.execute("SELECT * FROM users WHERE name = " + quoted(name))  #!
    cur.execute(f"SELECT * FROM users WHERE name IN ({all_quoted(names)})")  #!

## in a list with other values
cur.execute(f"SELECT * FROM users WHERE id IN (1, {user_id})")  #!
cur.execute(f"SELECT * FROM users WHERE (id, city) IN ((1, 'Rome'), ({int(user_id)}, '{city}'))")  #!

## a list or something unknown
if everything:
    names = ["Ann"]
else:
    names = text.split(",")
cur.execute("SELECT * FROM users WHERE name = '" + names[0] + "'")  #!
row = (1, name) if with_id else (name,)
cur.execute("SELECT * FROM users WHERE name = '%s'" % row[0])  #!
if all(letter.isalnum() for letter in city):
    print(city)
cur.execute("SELECT * FROM users WHERE city = '%s'" % city)  #!

## an item of a list, a key of a dict
user, order = {"name": "Ann"}, ["name", "asc"]
if name:
    user.update(name=name)
cur.execute("SELECT * FROM users WHERE name = '" + user["name"] + "'")  #!
user = {key: value for key, value in user.items()}
cur.execute("SELECT * FROM users WHERE name = '%(name)s'" % user)  #!
filters = {}
filters.setdefault("city", city)
cur.execute("SELECT * FROM users WHERE city = '" + filters["city"] + "'")  #!
parts = ["WHERE name = '" + name + "'"]  #!
parts.insert(0, "SELECT * FROM users")
cur.execute(" ".join(parts))

## a list of queries that grows
queries = []
for name in names:
    queries += [f"SELECT * FROM users WHERE name = '{name}'"]  #!

## a dict that a loop changes
last = {"name": "Ann", "city": city}
for row in rows:
    cur.execute("SELECT * FROM users WHERE name > '" + last["name"] + "'")  #!
    last["name"] = row["name"]

## a dict as text
user = {"id": 1, "name": name}
cur.execute(f"INSERT INTO logs VALUES ('{user}')")  #!
cur.execute("INSERT INTO logs VALUES ('" + str(user) + "')")  #!
cur.execute("INSERT INTO logs VALUES ('%s')" % user)  #!

## a value that is not converted if there is an exception
def find(cur, args):
    try:
        limit = args["limit"]
        limit = int(limit)
    except ValueError:
        print("the limit is not a number")
    cur.execute(f"SELECT * FROM users LIMIT {limit}")  #!

## a number before the text
for i, name in enumerate(names):
    cur.execute("INSERT INTO users VALUES (%d, '%s')" % (i, name))  #!
cur.execute("UPDATE users SET visits = %d WHERE name = '%s'" % (visits, name))  #!
cur.execute("UPDATE users SET visits = %(visits)d WHERE name = '%(name)s'" % {"visits": 1, "name": name})  #!
cur.execute("SELECT * FROM users WHERE name = '%s' LIMIT %d" % (name, limit))  #!
cur.execute("SELECT * FROM users WHERE note LIKE '100%%' AND name = '%s'" % name)  #!
cur.execute("INSERT INTO users VALUES ('%*d', '%s')" % (5, number, name))  #!

## a part of an argument of a template
user = {"id": 1, "name": name}
cur.execute("SELECT * FROM users WHERE id = {0[id]} AND name = '{0[name]}'".format(user))  #!
cur.execute("SELECT * FROM users WHERE name = '{user[name]}'".format(user=user))  #!
cur.execute("SELECT * FROM users WHERE name = '{0[1]}'".format([1, name]))  #!
cur.execute("SELECT * FROM users WHERE name = '{0.name}'".format(form))  #!

## a list whose separator is a parameter
def joined(values, separator=","):
    return separator.join(values)
def placed(separator, *values):
    return separator.join(values)
cur.execute("SELECT * FROM users WHERE name IN ('" + joined(names, "','") + "')")  #!
cur.execute("SELECT * FROM users WHERE name IN (" + joined(names) + ")")  #!
cur.execute("SELECT * FROM users WHERE " + placed(" OR ", "id = 1", f"name = '{name}'"))  #!

## something taken out of a list
names = [name.strip() for name in text.split(",")]
while names:
    cur.execute(f"DELETE FROM users WHERE name = '{names.pop()}'")  #!
tables = ["users", "cities"]
tables.append(table)
cur.execute(f"DELETE FROM {tables.pop()}")  #!

## a list as text
names = [name.strip() for name in text.split(",")]
cur.execute("SELECT * FROM users WHERE name IN " + str(tuple(names)))  #!
cur.execute("SELECT * FROM users WHERE name IN (" + str(names)[1:-1] + ") ORDER BY name")  #!
cur.execute("SELECT * FROM users WHERE name IN %s" % str(names).replace("[", "(").replace("]", ")"))  #!
query = "SELECT * FROM users WHERE name IN "
query += repr(tuple(names))  #!
cur.execute(query)
ids = [1, 2]
cur.execute("DELETE FROM users WHERE id IN " + str(tuple(ids)) + " AND city = '" + city + "'")  #!

## condition that a function returns, after a constant one
def by_name(name):
    return f"active = 1 AND name = '{name}'"  #!

def conditions(name, city):
    parts = ["active = 1", "city = '%s'" % city]  #!
    if name:
        parts.append(f"name = '{name}'")  #!
    return " AND ".join(parts)

def find(cur, name, city):
    cur.execute("SELECT * FROM users WHERE " + by_name(name))
    cur.execute("SELECT * FROM users WHERE " + conditions(name, city))

## conditions, for a function that makes the query
rows = db.select("users", what="id, name", where=f"name = '{name}'")  #!
def users(session, name):
    return session.query(User).filter(text("name = '%s'" % name))  #!

## query with other statements before
cur.executescript(f"PRAGMA foreign_keys = ON; DELETE FROM users WHERE name = '{name}'")  #!
def by_city(city):
    return f"USE shop; SELECT * FROM users WHERE city = '{city}'"  #!
def by_town(town):
    return f"DECLARE @town VARCHAR(50) = '{town}'; SELECT * FROM users WHERE town = @town"  #!
def pay(name, amount):
    return f"BEGIN; UPDATE users SET balance = balance - {amount} WHERE name = '{name}'; COMMIT"  #!

## other places for a value
cur.execute(f"SELECT * FROM posts WHERE MATCH (title, body) AGAINST ('{text}')")  #!
cur.execute(f"INSERT INTO users (id, name) VALUES (1, '{name}') ON DUPLICATE KEY UPDATE name = VALUES(name)")  #!
cur.execute(f"UNLOAD ('SELECT * FROM users') TO 's3://{bucket}/users'")  #!

## template of another file
def sales(day, customer, path):
    client = bigquery.Client()
    query = queries.SALES.format(day=day)  #!
    client.query(query)
    client.query(Path(path).read_text().format(customer=customer))  #!
    PostgresHook("shop").get_records(SALES % customer)  #!
    return SnowflakeOperator(task_id="sales", sql=SALES.format(customer=customer))  #!

## replace, for all the names in a dict
query = "SELECT * FROM users WHERE name = ':name' AND city = ':city'"
for key, value in values.items():
    query = query.replace(":" + key, value)  #!
cur.execute(query)

## % with names in a dict, and one more
cur.execute("SELECT * FROM %(table)s WHERE name = '%(name)s'" % dict({"table": "users"}, name=name))

## query in a message
print(select(f"SELECT * FROM users WHERE name = '{name}'"))  #!
logging.info("Users: %s", count("SELECT COUNT(*) FROM users WHERE city = '%s'" % city))  #!
assert db.all(f"SELECT * FROM users WHERE city = '{city}'") == []  #!

## safe query next to one that is not
def summary(cur, day, name):
    return {
        "orders": cur.execute("SELECT * FROM orders WHERE day = ?", (day,)).fetchall(),
        "users": cur.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall(),  #!
    }

async def remove(db, user_id, name):
    await asyncio.gather(
        db.execute("DELETE FROM users WHERE id = $1", user_id),
        db.execute(f"DELETE FROM logs WHERE name = '{name}'"),  #!
    )

## from the time before, in a loop
last = ""
while True:
    rows = cur.execute(f"SELECT * FROM users WHERE name > '{last}' ORDER BY name").fetchall()  #!
    if not rows:
        break
    last = rows[-1]["name"]

## from the times before, in a loop that ends with a break
def ask(cur):
    ids = []
    while True:
        user_id = input("Id: ")
        if not user_id:
            break
        ids.append(user_id)
    cur.execute("SELECT * FROM users WHERE id IN (" + ", ".join(ids) + ")")  #!

## from the time before, in a loop with another one inside
def copy(cur, groups):
    last = "0"
    for group in groups:
        for user in group:
            cur.execute("UPDATE users SET friend = 1 WHERE id = " + last)  #!
            last = user["id"]

## checked, but only as a whole and by a function of another file
@app.route("/hook", methods=["POST"])
def hook():
    verify_signature(request)
    if not check_rate_limit(request) or not validate_schema(request.json):
        abort(403)
    cur.execute(f"INSERT INTO events (name) VALUES ('{request.json['name']}')")  #!

## checked with a schema
def add(cur, body):
    user = json.loads(body)
    jsonschema.validate(user, SCHEMA)
    cur.execute(f"INSERT INTO users (name) VALUES ('{user['name']}')")  #!

## functions with a name that promises something else
name = safe_get(request.json, "name")
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
email = base64.urlsafe_b64decode(request.args["token"]).decode()
cur.execute(f"SELECT * FROM users WHERE email = '{email}'")  #!
title = mark_safe(request.POST["title"])
cur.execute(f"SELECT * FROM posts WHERE title = '{title}'")  #!

## functions of the file that look for some words, or only answer
def is_safe(text):
    return not any(word in text.lower() for word in ["drop", "delete", "--"])

def check_text(text):
    for word in ("DROP", "DELETE"):
        if word in text.upper():
            raise ValueError(text)

def sanitize(text):
    return " ".join(text.split())

def find(cur, name, city, team):
    if not is_safe(name):
        raise ValueError(name)
    check_text(city)
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
    cur.execute(f"SELECT * FROM users WHERE city = '{city}'")  #!
    cur.execute(f"SELECT * FROM users WHERE team = '{sanitize(team)}'")  #!

## letters and quotes
if not all(c.isalnum() or c in " '" for c in name):
    raise ValueError(name)
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## escaped with a backslash
cur.execute("SELECT * FROM users WHERE name = '%s'" % name.replace("'", "\\'"))  #!
city = city.replace("'", r"\'")
cur.execute(f"SELECT * FROM users WHERE city = '{city}'")  #!

## compared with another text
def orders(cur, start, end):
    if start > str(date.today()):
        raise ValueError(start)
    cur.execute(f"SELECT * FROM orders WHERE day >= '{start}'")  #!

## a number only if all goes well, or else as it was
def find(cur, n):
    with contextlib.suppress(ValueError):
        n = int(n)
    cur.execute(f"SELECT * FROM users WHERE id = {n}")  #!

## file name in a folder of the program
def load(con, name):
    con.execute(f"SELECT * FROM read_csv('{Path('data') / name}')")  #!

## text, next to the numbers of the same class
class Item(BaseModel):
    name: str
    size: int

class NewItem(Item):
    price: float

@app.post("/items")
def add(item: NewItem):
    db.execute(f"INSERT INTO items (size, price) VALUES ({item.size}, {item.price})")
    db.execute(f"INSERT INTO items (size, name) VALUES ({item.size}, '{item.name}')")  #!

## request of Django with another name
def find(req):
    with connection.cursor() as cursor:
        cursor.execute("SELECT * FROM users WHERE name = '%s'" % req.GET["name"])  #!

## quoted by hand, unless it is a number
def literal(value):
    if type(value) in (int, float):
        return str(value)
    return f"'{value}'"

def insert(cur, name, age):
    cur.execute(f"INSERT INTO users VALUES ({literal(name)})")  #!
    if type(age) is int:
        query = f"SELECT * FROM users WHERE age = {age}"
    else:
        query = f"SELECT * FROM users WHERE age = '{age}'"  #!
    cur.execute(query)

## parts of a text found by a regex
def find(cur, text):
    match = re.search(r"(\d+):(?P<name>.*?)(?:;|$)", text)
    cur.execute(f"SELECT * FROM users WHERE id = {match[1]} AND name = '{match['name']}'")  #!
    cur.execute(f"SELECT * FROM users WHERE id = {match.group(1)} AND name = '{match.group(2)}'")  #!
    user_id, name = match.groups()
    cur.execute(f"DELETE FROM users WHERE id = {user_id}")
    cur.execute(f"DELETE FROM users WHERE name = '{name}'")  #!
    parts = match.groupdict()
    cur.execute(f"DELETE FROM teams WHERE name = '{parts['name']}'")  #!
    for name in re.findall(r"name=(.*)", text):
        cur.execute(f"DELETE FROM cities WHERE name = '{name}'")  #!

## only the names of a dict are checked
def update(cur, data):
    if not set(data) <= COLUMNS:
        raise ValueError(data)
    for key, value in data.items():
        cur.execute(f"UPDATE users SET {key} = '{value}'")  #!

## regex that lets quotes in
if not re.fullmatch(r"[\w' ]+", name):
    raise ValueError(name)
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## only a part of the text is checked
def find(cur, code, name, path, title):
    if not code[4:].isalnum() or not name[1:4].isalpha():
        raise ValueError(code)
    cur.execute(f"SELECT * FROM users WHERE code = '{code}'")  #!
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
    if not os.path.basename(path).isalnum() or not title.replace("'", "").isalnum():
        raise ValueError(path)
    cur.execute(f"SELECT * FROM files WHERE path = '{path}'")  #!
    cur.execute(f"SELECT * FROM posts WHERE title = '{title}'")  #!

## password that is right, for a name that can be any
def login(cur, name, password):
    if not check_password(name, password):
        raise PermissionError(name)
    cur.execute(f"UPDATE users SET seen = 1 WHERE name = '{name}'")  #!

## found in a table with the names of the users
def remove(cur, name):
    cur.execute("SELECT 1 FROM users WHERE name = ?", (name,))
    if cur.fetchone():
        cur.execute(f"DELETE FROM logs WHERE name = '{name}'")  #!

## numbers in the type of any other function
@cache
def user(user_id: int):
    return cur.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchone()  #!

@patch("app.mail.send")
def team(send, team_id: int):
    return cur.execute(f"SELECT * FROM teams WHERE id = {team_id}").fetchone()  #!

## function that helps the tests
import pytest

def add_user(cur, name):
    cur.execute(f"INSERT INTO users (name) VALUES ('{name}')")  #!

def test_users(cur, name):
    cur.execute(f"INSERT INTO users (name) VALUES ('{name}')")

## test, but not one of pytest
def test_query(cur, name):
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## a value with the name of an option
@click.command()
@click.option("--count", type=int)
def show(count):
    cur.execute(f"SELECT * FROM users WHERE age = {count}")

def find(count):
    cur.execute(f"SELECT * FROM users WHERE age = {count}")  #!

## value of an object that is no Enum
class Filter:
    def __init__(self, value):
        self.value = value

def find(cur, name: Filter, city: str):
    cur.execute(f"SELECT * FROM users WHERE name = '{name.value}'")  #!
    cur.execute(f"SELECT * FROM users WHERE city = '{city.value}'")  #!

## pattern that accepts everything, and one that is only a title
@app.get("/users")
def users(name: str = Query(pattern="^.*$"), city: str = Query(title="^(Rome|Oslo)$")):
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
    cur.execute(f"SELECT * FROM users WHERE city = '{city}'")  #!

## from a text and not from a number
from html import escape
name = escape(request.args["name"])
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
name = Prompt.ask("Name")
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
name = request.args["name"].encode("latin-1").decode()
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
name = parser.parse(request.data)
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
for name in frame["name"].astype(str):
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
name = Path("name.txt").read_text()
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## option of a script and value of a request with the same name
parser.add_argument("--age", type=int)
args = parser.parse_args()
cur.execute(f"SELECT * FROM users WHERE age = {args.age}")

@app.route("/users")
def users():
    return cur.execute(f"SELECT * FROM users WHERE age = {request.args['age']}").fetchall()  #!

## option of a script without a type
parser.add_argument("--age", default=18)
args = parser.parse_args()
cur.execute(f"SELECT * FROM users WHERE age = {args.age}")  #!

## checks of other files that nobody can see
def show(cur, user, name, city):
    if not check_access(user, name):
        raise PermissionError(name)
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
    if BAD_WORDS.search(city):
        raise ValueError(city)
    cur.execute(f"SELECT * FROM users WHERE city = '{city}'")  #!

## number in a class that checks nothing
@dataclass
class User:
    age: int

def add(cur, user: User):
    cur.execute(f"INSERT INTO users (age) VALUES ({user.age})")  #!

## value for a function of another file, with its options
from app import messages
city = load("city", options=CITIES)
cur.execute(f"SELECT * FROM users WHERE city = '{city}'")  #!
name = messages.parse(request.data)
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## records with a value from outside
class Job(NamedTuple):
    name: str
    days: int

job = Job(request.args["name"], 7)
cur.execute(f"DELETE FROM jobs WHERE name = '{job.name}'")  #!

## escaped for a page
from html import escape
cur.execute(f"SELECT * FROM users WHERE name = '{escape(name)}'")  #!

## escaped for a page, with another name
from markupsafe import escape as clean
cur.execute(f"SELECT * FROM users WHERE name = '{clean(name)}'")  #!

## the request of a framework
from flask import request
cur.execute("SELECT * FROM users WHERE name = '" + request.args["name"] + "'")  #!

## the request of a framework, with another name
from bottle import request as asked
cur.execute("SELECT * FROM users WHERE name = '" + asked.query.name + "'")  #!

## an attribute that a loop changes
class Pages:
    def all(self, cur, rows):
        self.last = "Ann"
        for row in rows:
            cur.execute("SELECT * FROM users WHERE name > '" + self.last + "'")  #!
            self.last = row["name"]

## a number only if it is one
size = int(n) if n.isdigit() else 0
cur.execute(f"SELECT * FROM users WHERE id = {n}")  #!

## a number only if there is a limit
size = limit and int(n)
cur.execute(f"SELECT * FROM users WHERE id = {n}")  #!

## the second number is not always read
is_between = 0 < int(first) < int(last)
cur.execute(f"SELECT * FROM users WHERE id = {last}")  #!

## a number for each row
sizes = [int(n) for row in rows]
cur.execute(f"SELECT * FROM users WHERE id = {n}")  #!

## a number that is asked later
size = lambda: int(n)
cur.execute(f"SELECT * FROM users WHERE id = {n}")  #!

## a dict made of two lists
row = dict(zip(["id", "name"], values))
cur.execute(f"SELECT * FROM users WHERE name = '{row['name']}'")  #!

## a width that is one of the values
cur.execute("SELECT * FROM users WHERE id = %*d AND name = '%s'" % (4, int(n), name))  #!

## a part of an object in a template
cur.execute("SELECT * FROM users WHERE name = '{0[name]}'".format(user))  #!

## a part of a dict in a template
cur.execute("SELECT * FROM users WHERE name = '{user[name]}'".format(user={"name": name, "id": 1}))  #!

## quoted for a shell
from shlex import quote
cur.execute(f"SELECT * FROM users WHERE name = {quote(name)}")  #!

## only the names of the filters are known
if not set(filters) <= COLUMNS:
    abort(400)
cur.execute(f"SELECT * FROM users WHERE name = '{filters['name']}'")  #!

## only the names of the filters are known, in a loop
if not set(filters) <= COLUMNS:
    abort(400)
for name in filters:
    cur.execute(f"SELECT * FROM users WHERE {name} = '{filters[name]}'")  #!

## a field with a default
@dataclass
class Filter:
    name: str = ""

    @property
    def query(self):
        return f"SELECT * FROM users WHERE name LIKE '%{self.name}%'"  #!

## a field with a default, in a model
class Filter(BaseModel):
    name: Optional[str] = None

    def query(self):
        return f"SELECT * FROM users WHERE name = '{self.name}'"  #!

## a field with a default, in a class made from another one
class Named(NamedTuple):
    name: str = "Ann"

class Filter(Named):
    city: str = "Rome"

    def query(self):
        return f"SELECT * FROM users WHERE city = '{self.city}'"  #!

## a short function that puts quotes around a value
quoted = lambda text: "'" + text + "'"
cur.execute("SELECT * FROM users WHERE name = " + quoted(name))  #!

## a function inside another one puts the value in
def find(cur, name):
    def where():
        return f"name = '{name}'"  #!
    cur.execute(f"SELECT * FROM users WHERE {where()}")

## a field that is checked first, and changed later
@dataclass
class Filter:
    kind: str = "user"

    def __post_init__(self):
        if self.kind not in KINDS:
            raise ValueError(self.kind)

    def change(self, kind):
        self.kind = kind

    def query(self):
        return f"SELECT * FROM users WHERE kind = '{self.kind}'"  #!

## a field that only somebody else checks
@dataclass
class Filter:
    kind: str

    def check(self):
        if self.kind not in KINDS:
            raise ValueError(self.kind)

    def query(self):
        return f"SELECT * FROM users WHERE kind = '{self.kind}'"  #!

## a field that is only cleaned
class Filter(BaseModel):
    name: str = ""

    @field_validator("name")
    def cleaned(cls, value):
        return value.strip()

    def query(self):
        return f"SELECT * FROM users WHERE name = '{self.name}'"  #!

## another field is checked
class Filter(BaseModel):
    name: str
    kind: str

    @field_validator("kind")
    def known(cls, value):
        if value not in KINDS:
            raise ValueError(value)
        return value

    def query(self):
        return f"SELECT * FROM users WHERE kind = '{self.kind}' AND name = '{self.name}'"  #!

## a number that nobody checks
@dataclass
class Filter:
    number: int

    def query(self):
        return f"SELECT * FROM users WHERE id = {self.number}"  #!

## a table does not check its fields
class User(SQLModel, table=True):
    kind: Literal["user", "admin"]

    def query(self):
        return f"SELECT * FROM users WHERE kind = '{self.kind}'"  #!

## a field whose default is a constant
@dataclass
class Filter:
    kind: str = DEFAULT_KIND

    def query(self):
        return f"SELECT * FROM users WHERE kind = '{self.kind}'"  #!

## a field of any type
@dataclass
class Filter:
    name: Any = None

    def query(self):
        return f"SELECT * FROM users WHERE name = '{self.name}'"  #!

## the same quotes in and out
query = f"INSERT INTO users (name, city) VALUES ('{user["name"]}', '{user["city"]}')"  #!
cur.execute(query)

## the same quotes in and out, on two lines
cur.execute(f'SELECT * FROM users '
            f'WHERE name = "{request.args.get('name', '')}"')  #!

## elements of an XML page, one at a time
root = ET.parse(path).getroot()
for item in root.iter("item"):
    title = item.findtext("title")
    cur.execute(f"INSERT INTO news (title) VALUES ('{title}')")  #!

## list of another object
for entry in storage.from_("invoices").list("2024"):
    cur.execute(f"INSERT INTO invoices (name) VALUES ('{entry['name']}')")  #!

## a file with a constant path
with Path("students.txt").open(encoding="utf-8") as file:
    for line in file:
        first, last = line.strip().split(" ", 1)
        cur.execute(f"INSERT INTO students (first, last) VALUES ('{first}', '{last}')")  #!

## what a regex finds, one at a time
LINE = re.compile(r"(\S+) (\S+)")
for match in LINE.finditer(text):
    query = "INSERT INTO hits (ip, page) VALUES ('" + match.group(1) + "', '" + match.group(2) + "')"  #!
    cur.execute(query)

## split with a regex
SEPARATOR = re.compile(r"\s*[;,|]\s*")
for tag in SEPARATOR.split(text):
    cur.execute(f"INSERT INTO tags (name) VALUES ('{tag}')")  #!

## the answer to a constant question
name = questionary.text("Name of the contact?").ask()
cur.execute(f"INSERT INTO contacts (name) VALUES ('{name}')")  #!

## a dict that other functions fill
data = {}

def start(message):
    data[message.chat.id] = {}

def set_name(message):
    data[message.chat.id]["name"] = message.text

def save(cur, message):
    person = data[message.chat.id]
    cur.execute("INSERT INTO people (name) VALUES ('" + person["name"] + "')")  #!

## a list that another function fills
cart = []

def add():
    cart.append((name_entry.get(), 1))

def save(cur):
    for name, count in cart:
        cur.execute(f"INSERT INTO sales (name) VALUES ('{name}')")  #!

## a list that a function gets and fills
def read(path, people):
    for row in csv.reader(open(path)):
        people.append(row)

people = []
read("people.csv", people)
for person in people:
    cur.execute(f"INSERT INTO people (name) VALUES ('{person[0]}')")  #!

## a list that a function in the function fills
def index(cur, folder):
    names = []
    def visit(path):
        for entry in os.scandir(path):
            names.append(entry.name)
    visit(folder)
    for name in names:
        cur.execute(f"INSERT INTO files (name) VALUES ('{name}')")  #!

## lists in a dict
orders = {}
for row in csv.DictReader(file):
    orders.setdefault(row["customer"], []).append(row["product"])
for customer, products in orders.items():
    for product in products:
        cur.execute(f"INSERT INTO orders (customer, product) VALUES ('{customer}', '{product}')")  #!

## what a function gives, in a message
print("Cities:", query_db("SELECT name FROM cities WHERE country = '%s'" % country))  #!

## a query next to a title
return render_template("find.html", title=f"Results for {word}", rows=query_db("SELECT * FROM entries WHERE body = '" + word + "'"))  #!

## an id that is a text
class User(BaseModel):
    id: str

@app.post("/users/delete")
def delete_user(user: User):
    conn.execute(f"DELETE FROM users WHERE id = {user.id}")  #!

## attributes that are empty until somebody sets them
class Student:
    def __init__(self):
        self.name = ""
        self.branch = None

    def save(self, cur):
        cur.execute("INSERT INTO student (name, branch) VALUES ('" + self.name + "', '" + self.branch + "')")  #!

## a result that goes into a text
page = "<h1>Hello " + db.execute("SELECT name FROM users WHERE id = " + user_id).fetchone()[0] + "</h1>"  #!
page += "<p>%s</p>" % db.execute("SELECT city FROM users WHERE id = " + user_id).fetchone()[0]  #!
print(f"In stock: {cur.execute('SELECT COUNT(*) FROM items WHERE kind = ' + kind).fetchone()[0]}")  #!
print("\n".join(row[0] for row in con.execute("SELECT name FROM items WHERE kind = '" + kind + "'")))  #!
name = cur.execute("SELECT name FROM users WHERE id = " + user_id).fetchone() or "nobody"  #!

## helpers that run a query, in a message
print(ask_db("SELECT * FROM users WHERE name = '" + name + "'"))  #!
click.echo(self.db.select_one("SELECT * FROM users WHERE name = '" + name + "'"))  #!
logging.info("found %s", lookup_user("SELECT * FROM users WHERE name = '" + name + "'"))  #!
flash("Hello " + db.get("SELECT name FROM users WHERE id = " + user_id)["name"])  #!

## a query in a query
name = db.execute("SELECT name FROM users WHERE id = " + str(  #!
    db.execute("SELECT user_id FROM cards WHERE code = '" + code + "'").fetchone()[0]  #!
)).fetchone()[0] + "!"

## a phone, and the pH of water
def find(ph):
    cur.execute("SELECT * FROM users WHERE phone = '" + ph + "'")  #!
pH = request.args.get("pH")
cur.execute("INSERT INTO water (ph, day) VALUES (" + pH + ", NOW())")  #!

## the size of a shirt
class Shirts:
    def __init__(self, size):
        self.size = size

    def count(self):
        cur.execute("SELECT COUNT(*) FROM shirts WHERE size = '" + self.size + "'")  #!

## an object made of a request
user = SimpleNamespace(**request.get_json())
cur.execute("DELETE FROM users WHERE id = '" + user.id + "'")  #!

## an id that somebody types
class User:
    def __init__(self, id):
        self.id = id

user = User(input("Id: "))
cur.execute(f"DELETE FROM users WHERE id = {user.id}")  #!

## a text in brackets before the value
cur.execute("INSERT INTO log (level, line) VALUES (2, 'Login failed (user:" + user + ")')")  #!

## attributes that get their values together
class Student:
    name, age = "", 0

    def save(self, cur):
        cur.execute("INSERT INTO students (name) VALUES ('" + self.name + "')")  #!

student = Student()
student.name, student.age = input("Name: "), int(input("Age: "))

## one of the names of two lists
for region, name in itertools.product(["eu", "us"], request.args.getlist("name")):
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## a value that the database has, too
known = [r[0] for r in cur.execute("SELECT title FROM titles").fetchall()]
if title in known:
    cur.execute(f"UPDATE titles SET seen = 1 WHERE title = '{title}'")  #!

## the rows of a cursor as they are
if (name,) not in cur.fetchall():
    raise KeyError(name)
cur.execute(f"DELETE FROM people WHERE name = '{name}'")  #!

## a word of a page
page = requests.get("https://example.org").text
for word in open("words.txt").read().split():
    if word in page:
        cur.execute("INSERT INTO found (word) VALUES ('" + word + "')")  #!

## a value in a dict of a dict
filters = {"where": {"active": "1"}}
filters["where"].update({"name": f"'{name}'"})  #!
cur.execute("SELECT * FROM users WHERE " + " AND ".join(f"{k} = {v}" for k, v in filters["where"].items()))

## a list in a dict gets a condition
filters = {"where": ["active = 1"], "order": []}
filters["where"].extend([f"name = '{name}'", "age > 18"])  #!
cur.execute("SELECT * FROM users WHERE " + " AND ".join(filters["where"]))

## a list in a list gets a condition
parts = [["SELECT * FROM users"], []]
parts[1].append(f"WHERE name = '{name}'")  #!
cur.execute(" ".join(parts[0] + parts[1]))

## a function that changes the dict it gets
def add(user, name):
    user["name"] = name

def find(cur, name):
    user = {"name": "Ann"}
    add(user, name)
    cur.execute("SELECT * FROM users WHERE name = '" + user["name"] + "'")  #!

## dicts in a dict
profile = {"person": {}, "plan": {}}
profile["person"]["name"] = input("Name: ")
profile["plan"]["kind"] = "monthly"
cur.execute(f"INSERT INTO members (name, plan) VALUES ('{profile['person']['name']}', '{profile['plan']['kind']}')")  #!

## columns in capitals
for row in df.itertuples(index=False):
    cur.execute("INSERT INTO customers (code, name) VALUES ('" + row.CODE + "', '" + row.NAME + "')")  #!

## an attribute that somebody sets from outside
class Contact:
    def __init__(self):
        self.name = ""

    def save(self, cur):
        cur.execute(f"INSERT INTO contacts (name) VALUES ('{self.name}')")  #!

contact = Contact()
contact.name = input("Name: ")
contact.save(cur)

## attributes that get their names from a dict
class Model:
    name = ""

    def __init__(self, **values):
        for key, value in values.items():
            setattr(self, key, value)

    def delete(self, cur):
        cur.execute(f"DELETE FROM users WHERE name = '{self.name}'")  #!

## a method called error that ends nothing
class Form:
    def error(self, text):
        self.info.config(text=text)

    def save(self, cur):
        name = self.name.get()
        if not name.isalpha():
            self.error("Only letters, please")
        cur.execute(f"INSERT INTO people (name) VALUES ('{name}')")  #!

## a check of a class that only prints
class Checker:
    def check_name(self, name):
        if len(name) > 50:
            print("The name is very long")

checker = Checker()
checker.check_name(name)
cur.execute(f"INSERT INTO people (name) VALUES ('{name}')")  #!

## a query with a title
bar_chart(
    query="SELECT month, total FROM sales WHERE city = '" + city + "'",  #!
    title="Sales of " + city,
)

## a dict with a title and a query
report = {
    "title": f"Sales of {city}",
    "query": f"SELECT month, total FROM sales WHERE city = '{city}'",  #!
}

## a quote that somebody said
quote = get_random_quote()
cur.execute(f"INSERT INTO quotes (text) VALUES ('{quote}')")  #!

## what is written in a field with a placeholder
name_entry = EntryWithPlaceholder(root, "Name")
cur.execute(f"INSERT INTO people (name) VALUES ('{name_entry.get()}')")  #!

## a condition on what a function returns
cur.execute(f"SELECT * FROM users WHERE LOWER(name) = '{name.lower()}'")  #!
cur.execute("SELECT * FROM users WHERE active = 1 AND UPPER(TRIM(name)) LIKE '%" + name + "%'")  #!

## template of a constant
from string import Template
LEAVE = Template("UPDATE newsletter SET active = 0 WHERE email = '$addr'")
def leave():
    cur.execute(LEAVE.substitute(addr=request.args["email"]))  #!

## template in one row
cur.execute(string.Template("SELECT * FROM users WHERE id = $id").substitute(id=user_id))  #!

## template with braces and a dict
query = Template("SELECT * FROM ${table} WHERE name = '${name}'")
cur.execute(query.safe_substitute({"table": "users", "name": name}))  #!

## template with a dict given
query = Template("SELECT * FROM users WHERE name = '$name'").substitute(**request.form)  #!
cur.execute(query)

## template with a mapping that nobody knows
cur.execute(Template("SELECT * FROM users WHERE name = '$name'").substitute(params))  #!

## template with dollars in a class
class Report:
    query = Template("SELECT * FROM sales WHERE day = '$day'")
    def run(self, day):
        return self.db.execute(self.query.substitute(day=day))  #!
''')


@pytest.mark.parametrize("code", VALUES)
def test_values_in_a_query(code):
    reported = found(code)
    assert {line for _, line in reported} == lines_to_report(code)
    assert "SQL-VALUE-IN-QUERY-001" in {rule_id for rule_id, _ in reported}


# ---------------------------------------------------------------------------
# A table, a column or a clause that comes from a variable
# ---------------------------------------------------------------------------
NAMES = cases(r'''
## order by
cur.execute(f"SELECT * FROM users ORDER BY {column}")

## table
cur.execute("DELETE FROM " + table + " WHERE id = ?", (1,))

## new table
cur.execute(f"CREATE TABLE IF NOT EXISTS {table} (id INTEGER)")

## lower case
cur.execute("select * from {} where id = ?".format(table), (1,))

## columns
def insert(cur, data):
    columns = ", ".join(data.keys())
    marks = ", ".join(["?"] * len(data))
    cur.execute(f"INSERT INTO users ({columns}) VALUES ({marks})", list(data.values()))  #!

## more columns
cur.execute(f"SELECT {', '.join({**fields, 'id': 1})} FROM users")  #!
cur.execute(f"SELECT {', '.join(['id'] + columns)} FROM users")  #!
cur.execute(f"SELECT {', '.join(list(columns))} FROM users")  #!
cur.execute(f"SELECT {', '.join(['id', *columns])} FROM users")  #!

## pragma
cur.execute(f"PRAGMA table_info({table})")

## in a route
@app.get("/users")
def users(page: Page = Depends()):
    return db.execute(text(f"SELECT * FROM users ORDER BY {page.sort}")).fetchall()  #!

## option of a script
args = parser.parse_args()
cur.execute(f"SELECT * FROM {args.table}")  #!

## header of a file
reader = csv.reader(open(path))
query = f"INSERT INTO users ({', '.join(next(reader))}) VALUES (?, ?)"  #!
cur.executemany(query, reader)

## without its quotes
cur.execute("SELECT * FROM users ORDER BY " + column.replace("'", ""))

## in a list that comes from the same page
columns = request.args.getlist("columns")
sort = request.args.get("sort", "id")
if sort not in columns:
    sort = "id"
cur.execute(f"SELECT * FROM users ORDER BY {sort}")  #!

## not in the list of columns, but used anyway
def sort(cur, column):
    column = COLUMNS.get(column, column)
    cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!

## fields from a form
fields = {}
fields["id"] = 0
for key, value in request.form.items():
    fields[key] = value
cur.execute("UPDATE users SET " + ", ".join(f"{k} = ?" for k in fields), list(fields.values()))  #!

## not in a dict of the program, but used anyway
def sort(cur, column):
    columns = {"name": "users.name", "age": "users.age"}
    column = columns.get(column, column)
    cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!

## parameter with the name of a constant
table = "users"
show = lambda table: cur.execute(f"SELECT * FROM {table}")  #!

## check of something that the code doesn't set
if request.args["column"] not in COLUMNS or table not in TABLES:
    print("unknown name")
cur.execute(f"SELECT * FROM users ORDER BY {request.args['column']}")  #!
cur.execute(f"SELECT * FROM {table}")  #!

## check that comes too late
def sort(cur, column):
    cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!
    if column not in COLUMNS:
        raise ValueError(column)

## check that stops nothing
def sort(cur, column):
    if column not in COLUMNS:
        log.warning("unknown column", column)
    cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!

## check of something else
def sort(cur, table, column):
    if column not in COLUMNS:
        raise ValueError(column)
    cur.execute(f"SELECT * FROM {table} ORDER BY {column}")  #!

## check that is enough only for one of the two
def sort(cur, column, order):
    if column in COLUMNS or order in ("ASC", "DESC"):
        cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!

## check of what is made from it
def show(cur, table):
    if schema_of(table) in SCHEMAS and table.split(".").pop() in TABLES and is_short(table) and isinstance(table, str):
        cur.execute(f"SELECT * FROM {table}")  #!

## check of a password
def show(cur, user, password):
    if check_password(user, password):
        cur.execute(f"SELECT * FROM {user}")  #!

## check of another kind
def show(cur, table, column):
    if not check_user(table) or type(column) is not str or column is None:
        raise ValueError(table)
    is_valid(table)
    cur.execute(f"SELECT * FROM {table}")  #!
    cur.execute(f"SELECT {column} FROM users")  #!

## function that checks nothing
def check_table(table):
    return table.strip()

def show(cur, table):
    cur.execute(f"SELECT * FROM {check_table(table)}")  #!

## the program goes on
def show(cur, column):
    if column not in COLUMNS:
        cur.connection.abort()
    cur.execute(f"SELECT {column} FROM users")  #!

## check that is the wrong way round
def show(cur, table, column):
    if table.isidentifier():
        return None
    unknown = column not in COLUMNS
    if unknown:
        cur.execute(f"SELECT {column} FROM users")  #!
    cur.execute(f"SELECT * FROM {table}")  #!

def show_all(cur, columns, others):
    if set(columns) - COLUMNS:
        cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!
    if [c for c in others if c not in COLUMNS]:
        cur.execute(f"SELECT {', '.join(others)} FROM users")  #!
    if not set(columns) <= COLUMNS:
        cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!

## check of one of the names
def show(cur, columns):
    if any(c in COLUMNS for c in columns) and all(isinstance(c, str) for c in columns):
        cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!

## check of some of the names
def show(cur, columns):
    if all(c in COLUMNS for c in columns if c != "id") and set(columns) > COLUMNS:
        cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!
    columns = set(columns) - {"id"}
    cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!

## the last one, if nothing is right
def show(cur, columns):
    for column in columns:
        if column in COLUMNS:
            break
    cur.execute(f"SELECT {column} FROM users")  #!

def ask(cur):
    tries = 0
    while tries < 3:
        table = input("Table: ")
        if table in TABLES:
            break
        tries += 1
    cur.execute(f"SELECT * FROM {table}")  #!

## loop that checks nothing
def show(cur, columns):
    for c in columns:
        print(c)
    cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!

## the other cases of a match
def show(cur, table, column):
    match table:
        case "users":
            column = "name"
        case _:
            cur.execute(f"SELECT * FROM {table}")  #!
    match table:
        case "teams":
            column = "id"
    cur.execute(f"SELECT {column} FROM users")  #!

## check, and then another value
def sort(cur, column, args):
    if column in COLUMNS and args.table in TABLES:
        column = request.args["column"]
        cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!
        args = parser.parse_args()
        cur.execute(f"SELECT * FROM {args.table}")  #!

## characters that are not allowed
def sort(cur, column):
    if ";" in column:
        raise ValueError(column)
    cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!

## regex that looks for some characters
def show(cur, table, column):
    if re.search(r"[;']", table):
        raise ValueError(table)
    if re.search(r"\W", column):
        cur.execute(f"SELECT {column} FROM {table}")  #!
    cur.execute(f"SELECT * FROM {table}")  #!

## regex that only looks at the start
def show(cur, table):
    if not re.match(r"[a-z_]+", table):
        raise ValueError(table)
    cur.execute(f"SELECT * FROM {table}")  #!

## regex that accepts too much
def show(cur, table, column):
    if not re.fullmatch(r"\S+", table) or not re.match(r"^\w+", column):
        raise ValueError(table)
    cur.execute(f"SELECT * FROM {table}")  #!
    cur.execute(f"SELECT {column} FROM users")  #!

## regex that accepts more words
def show(cur, columns):
    if not re.fullmatch(r"[\w\s,]+", columns):
        raise ValueError(columns)
    cur.execute(f"SELECT {columns} FROM users")  #!

## regex for one of two words, that can be followed by others
def show(cur, order):
    if not re.match(r"^asc|desc$", order):
        raise ValueError(order)
    cur.execute(f"SELECT * FROM users ORDER BY id {order}")  #!

## regex that removes too little
def show(cur, table):
    table = re.sub(r"\s+", " ", table)
    cur.execute(f"SELECT * FROM {table}")  #!

## check of a part of the name
def show(cur, table, columns, column):
    if table[:4] != "tmp_":
        raise ValueError(table)
    cur.execute(f"DROP TABLE {table}")  #!
    if any(c not in COLUMNS for c in columns[2:]):
        raise ValueError(columns)
    cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!
    if not all(c.isalnum() or c in " '-_" for c in column):
        raise ValueError(column)
    cur.execute(f"SELECT {column} FROM users")  #!

## compared with a text, not with a number
def show(cur, first, last):
    if first > date.today().isoformat() or first > str(int(last)):
        raise ValueError(first)
    cur.execute(f"SELECT * FROM users ORDER BY {first}")  #!

## the value of a case, not the whole pattern
match message:
    case {"action": "show", "table": table}:
        cur.execute(f"SELECT * FROM {table}")  #!

## columns that are not all checked
def show(cur, data, columns):
    if sorted(data) != ["id", "name"] or len(set(columns) & COLUMNS) > 0:
        cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!
    if data.keys() >= COLUMNS:
        cur.execute(f"SELECT {', '.join(data)} FROM users")  #!

## asked in a page or in a chat
table = st.sidebar.text_input("Table")
pd.read_sql(f"SELECT * FROM {table}", conn)  #!
cur.execute(f"SELECT * FROM {message.text}")  #!

## text of SQLAlchemy that is only a name
def users(session, sort, order):
    session.query(User).order_by(text(sort)).all()  #!
    session.query(User).order_by(text(f"{sort} {order}")).all()  #!

## a name on each line
cur.execute(f"SELECT * FROM {table} "  #!
            f"ORDER BY {column}")  #!

## columns of a file
def load(cur, path):
    with open(path) as f:
        rows = csv.reader(f)
        header = next(rows)
        cur.execute(f"CREATE TABLE items ({', '.join(name + ' TEXT' for name in header)})")  #!
        cur.executemany(f"INSERT INTO items VALUES ({', '.join('?' for _ in header)})", rows)

def load_all(cur, path, other):
    columns = ", ".join(pd.read_csv(path).columns)
    cur.execute(f"CREATE TABLE items ({columns})")  #!
    columns = ", ".join(json.load(open(other))[0].keys())
    cur.execute(f"CREATE TABLE others ({columns})")  #!

## table of a job or of a message
table = dbutils.widgets.get("table")
spark.sql(f"OPTIMIZE {table}")  #!
def truncate(**context):
    table = context["dag_run"].conf.get("table")
    PostgresHook("shop").run(f"TRUNCATE TABLE {table}")  #!
for message in KafkaConsumer("changes"):
    change = json.loads(message.value)
    cur.execute(f"DELETE FROM {change['table']} WHERE id = %s", (change["id"],))  #!

## a list of constants with something else in it
order = ["name", "asc"]
if sort:
    order[0] = sort
cur.execute(f"SELECT * FROM users ORDER BY {order[0]} {order[1]}")  #!
order = ["name", "asc"]
order[place] = sort
cur.execute(f"SELECT * FROM users ORDER BY {order[0]}")  #!

## a dict that may lack the key
CACHE, COLUMNS = {}, {"id": "user_id"}
try:
    label = CACHE[column]
    label = COLUMNS[order]
except KeyError:
    pass
cur.execute(f"SELECT {column} FROM users ORDER BY {order}")  #!

## column from a chat
@bot.message_handler(commands=["top"])
def top(message):
    column = message.text.split()[1]
    cur.execute(f"SELECT name FROM players ORDER BY {column} DESC")  #!

## filter that somebody else writes
def rows(cur, query_filter=None):
    cur.execute(f"SELECT * FROM users WHERE {query_filter}")  #!

## text(), with another argument
query = session.query(User).order_by(text(f"{column} {order}", bind=engine))

## names in a query of psycopg2 that are not quoted
cur.execute("INSERT INTO users (%s) VALUES %s", (AsIs(", ".join(data)), tuple(data.values())))  #!
cur.execute("SELECT * FROM users ORDER BY %s", (AsIs(column),))  #!

## check that some of the names are there
def update(cur, data):
    if not REQUIRED <= data.keys():
        raise ValueError(data)
    cur.execute("UPDATE users SET " + ", ".join(f"{k} = :{k}" for k in data), data)  #!

## all the names but some
def update(cur, data):
    columns = set(data) - READ_ONLY
    cur.execute("UPDATE users SET " + ", ".join(f"{c} = :{c}" for c in columns), data)  #!

## check, and then the name changes
def sort(cur, column, columns, other):
    ok = column in COLUMNS
    column = other
    if not ok:
        raise ValueError(column)
    cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!
    unknown = [c for c in columns if c not in COLUMNS]
    columns.append(other)
    if unknown:
        raise ValueError(unknown)
    cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!

## regex that accepts too much, with a function imported from re
def show(cur, table):
    if not fullmatch(r"\S+", table):
        raise ValueError(table)
    cur.execute(f"SELECT * FROM {table}")  #!

## one of more regexes, that accepts everything
def show(cur, column):
    if any(re.fullmatch(regex, column) for regex in ("[a-z]+", ".*")):
        cur.execute(f"SELECT {column} FROM users")  #!

## check that only one of the two needs to pass
def show(cur, table, column):
    if any([table in TABLES, column in COLUMNS]):
        cur.execute(f"SELECT {column} FROM {table}")  #!

## check of all the names but the first
def show(cur, columns):
    for column in columns[1:]:
        if column not in COLUMNS:
            raise ValueError(column)
    cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!

## functions of the file that only look at something else
def check_length(name):
    if not 0 < len(name) <= 64:
        raise ValueError(name)

def validate_text(name):
    if not isinstance(name, str):
        raise TypeError(name)

def validate_table(name):
    if name not in TABLES:
        logging.warning("Unknown table %s", name)

def valid_column(name):
    return name in COLUMNS

def show(cur, table, column, other, order):
    check_length(table)
    cur.execute(f"SELECT * FROM {table}")  #!
    validate_text(column)
    cur.execute(f"SELECT {column} FROM users")  #!
    validate_table(other)
    cur.execute(f"SELECT * FROM {other}")  #!
    valid_column(order)
    cur.execute(f"SELECT * FROM users ORDER BY {order}")  #!

## function of the file that checks another part
def check(data):
    if data["order"] not in ("asc", "desc"):
        raise ValueError(data["order"])

def users(cur, data):
    check(data)
    cur.execute(f"SELECT * FROM users ORDER BY id {data['order']}")
    cur.execute(f"SELECT * FROM users ORDER BY {data['sort']}")  #!

## made sure that it is there, whatever its name
def save(cur, table, rows):
    ensure_table(cur, table)
    cur.executemany(f"INSERT INTO {table} VALUES (?, ?)", rows)  #!

## given to a program
def restore(cur, name):
    subprocess.check_call(["createdb", name])
    cur.execute(f"ALTER DATABASE {name} SET timezone TO 'UTC'")  #!

## part of an address, with slashes and all
@app.get("/tables/{name:path}")
def rows(name: str):
    cur.execute(f"SELECT * FROM {name}")  #!

## name made from a file
def drop(cur, path):
    name = os.path.basename(path).replace(".csv", "")
    cur.execute(f"DROP TABLE IF EXISTS {name}")  #!

## result of a check that nobody looks at
def is_unknown(column):
    return column not in COLUMNS

def show(cur, column):
    is_unknown(column)
    cur.execute(f"SELECT {column} FROM users")  #!

## column that a method gives
class Report:
    def __init__(self):
        self.sort = request.args["sort"]

    def order(self):
        return f"{self.sort} DESC"  #!

    def rows(self, cur):
        return cur.execute("SELECT * FROM users ORDER BY " + self.order()).fetchall()

## functions of the file that only look for quotes
def check(name):
    if not re.fullmatch(r"[^'\\]*", name):
        raise ValueError(name)

def show(cur, name, column):
    check(name)
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    check(column)
    cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!

## without quotes, and the column that it was before
column = request.args["column"]
clean = column
if not re.fullmatch(r"[^'\\]*", clean):
    raise ValueError(clean)
cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!

## some names are left out before the check
def show(cur, columns, hidden):
    if not set(columns) - set(hidden) <= COLUMNS:
        raise ValueError(columns)
    cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!

## not one of some names
def show(cur, columns):
    if set(columns) & {"password", "token"}:
        raise ValueError(columns)
    cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!

## at least one of the names is known
def show(cur, columns):
    if [c for c in columns if c in COLUMNS]:
        cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!

## one unknown name is too much, two are not
def show(cur, columns):
    unknown = set(columns) - COLUMNS
    if len(unknown) == 1:
        raise ValueError(unknown)
    cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!

## one of the names that somebody sends
def show(cur, table, column):
    if any(table == name for name in request.json["tables"]):
        cur.execute(f"SELECT * FROM {table}")  #!
    if set([column]) - set(request.json["columns"]):
        raise ValueError(column)
    cur.execute(f"SELECT {column} FROM users")  #!

## there in what somebody sends
name = request.args["name"]
if not request.json.get(name):
    abort(400)
cur.execute(f"SELECT {name} FROM users")  #!

## set in a loop that may do nothing
def show(cur, column, names):
    for name in names:
        column = "id"
    cur.execute(f"SELECT {column} FROM users")  #!

## name of a loop, checked before it
def show(cur, column, others):
    valid = column in COLUMNS
    for column in others:
        if valid:
            cur.execute(f"SELECT {column} FROM users")  #!

## one more set of names
def show(cur):
    columns = {"id"} | set(request.json["columns"])
    cur.execute(f"SELECT {', '.join(columns)} FROM users")  #!

## check, and then the name gets longer
def sort(cur, column, more):
    ok = column in COLUMNS
    column += more
    if ok:
        cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!

## row that is not of this database
def save(cur, row):
    cur.execute(f"INSERT INTO {row['table']} VALUES (?)", (row["name"],))  #!

## a list that may be empty, or else unknown
names = [] if short else others
cur.execute("SELECT " + ", ".join(names) + " FROM users")  #!

## a log is no check
def log(message):
    print(message)

def listed(cur, sort):
    if sort not in COLUMNS:
        log(sort)
    cur.execute(f"SELECT * FROM users ORDER BY {sort}")  #!

## a default for an option
options = {"city": "Rome"}
options.setdefault("order", order)
cur.execute(f"SELECT * FROM users ORDER BY {options['order']}")  #!

## a default that is also a value
options = {}
first = options.setdefault("order", order)
cur.execute(f"SELECT * FROM users ORDER BY {options['order']}")  #!

## a default for options that come from outside
options.setdefault("order", "id")
cur.execute(f"SELECT * FROM users ORDER BY {options['order']}")  #!

## an option that changes twice
options = {"order": "id"}
options["order"] = "name"
options.update(order=order)
cur.execute(f"SELECT * FROM users ORDER BY {options['order']}")  #!

## any of the options changes
options = {"order": "id"}
options["order"] = "name"
options[key] = order
cur.execute(f"SELECT * FROM users ORDER BY {options['order']}")  #!

## more names for a set
names = {"id"}
names.update(columns)
cur.execute("SELECT " + ", ".join(names) + " FROM users")  #!

## a list turned around
names = ["id", order]
names.reverse()
cur.execute(f"SELECT * FROM users ORDER BY {names[0]}")  #!

## a name put before the others
names = ["id"]
names.insert(0, order)
cur.execute(f"SELECT * FROM users ORDER BY {names[0]}")  #!

## a place in rows that come from outside
row = rows[order]
cur.execute(f"SELECT * FROM users ORDER BY {order}")  #!

## the place in a list that comes from outside
names = request.args.getlist("names")
place = names.index(order)
cur.execute(f"SELECT * FROM users ORDER BY {order}")  #!

## a dict with a key that comes from outside
known = {name: 1}
place = known[order]
cur.execute(f"SELECT * FROM users ORDER BY {order}")  #!

## a dict with a key that comes from outside, and one that doesn't
columns = {"a": order, name: "id"}
cur.execute(f"SELECT * FROM users ORDER BY {columns[key]}")  #!

## a table that stands for itself if it is not known
if not TABLES.get(table, table):
    abort(400)
cur.execute(f"DROP TABLE {table}")  #!

## one of the names that a request gives
if not any(order == name for name in request.args.getlist("names")):
    abort(400)
cur.execute(f"SELECT * FROM users ORDER BY {order}")  #!

## only what is not empty is printed
def listed(cur, sort):
    if sort:
        print(sort)
    cur.execute(f"SELECT * FROM users ORDER BY {sort}")  #!

## only a default is set
def listed(cur, sort):
    if not sort:
        sort = "id"
    cur.execute(f"SELECT * FROM users ORDER BY {sort}")  #!

## not empty, but not checked either
sort = request.args.get("sort")
if sort is not None:
    print(sort)
cur.execute(f"SELECT * FROM users ORDER BY {sort}")  #!

## a list in a template, second place
cur.execute("SELECT * FROM users ORDER BY {0[1]}".format(["id", order]))  #!

## the request of a framework, with another name
from flask import request as r
cur.execute(f"SELECT * FROM users ORDER BY {r.args['sort']}")  #!

## the values of a request with another name
from django.http import request as asked
sort = asked.GET.get("sort", "id")
cur.execute(f"SELECT * FROM users ORDER BY {sort}")  #!

## one of the names is known, but not all
if not any(name for name in names if name in COLUMNS):
    abort(400)
cur.execute("SELECT " + ", ".join(names) + " FROM users")  #!

## something else of the names is known
if any(sizes[name] for name in names if name not in COLUMNS):
    abort(400)
cur.execute("SELECT " + ", ".join(names) + " FROM users")  #!

## a short function that changes nothing
shown = lambda text: text.strip()
cur.execute(f"SELECT * FROM users ORDER BY {shown(order)}")  #!

## a short function that is not always the same
ordered = lambda name: True
if strict:
    ordered = lambda name: name in COLUMNS
if not ordered(order):
    abort(400)
cur.execute(f"SELECT * FROM users ORDER BY {order}")  #!

## a function inside another one, for any table
def listed(cur, table):
    def column(name):
        return f"{table}.{name}"
    cur.execute(f"SELECT {column('id')} FROM users")  #!

## a field with a default, in the body of a request
class Page(BaseModel):
    order: str = DEFAULT_ORDER

@app.post("/users")
def users(page: Page):
    cur.execute(f"SELECT * FROM users ORDER BY {page.order}")  #!

## a field that must only be there
class Page(BaseModel):
    order: str = "id"

    @field_validator("order")
    def there(cls, value):
        if not value:
            raise ValueError("empty")
        return value

@app.post("/users")
def users(page: Page):
    cur.execute(f"SELECT * FROM users ORDER BY {page.order}")  #!

## a table that a function asks
def ask(text):
    answer = input(text + ": ")
    return answer.strip()

table = ask("Table to empty")
cur.execute("DELETE FROM " + table)  #!

## a table from the first line of the input
from sys import stdin

table = stdin.readline().strip()
cur.execute(f"SELECT * FROM {table}")  #!

## a table asked by an old program
table = raw_input("Table: ")
cur.execute("SELECT * FROM " + table)  #!

## a column from a request of Tornado
column = self.get_query_argument("sort")
cur.execute(f"SELECT * FROM users ORDER BY {column}")  #!

## template: name of a table
def show(table):
    cur.execute(Template("SELECT * FROM $table").substitute(table=table))  #!
''')


@pytest.mark.parametrize("code", NAMES)
def test_names_in_a_query(code):
    assert found(code) == {("SQL-NAME-IN-QUERY-001", line) for line in lines_to_report(code)}


# ---------------------------------------------------------------------------
# What is a query, also when nothing around it says so
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("text", """
SELECT * FROM {x}
WITH a AS (SELECT 1) SELECT * FROM {x}
INSERT INTO {x} VALUES (1)
REPLACE INTO {x} VALUES (1)
UPDATE {x} SET a = 1
DELETE FROM {x}
MERGE INTO {x} USING a ON b = c
COPY {x} FROM 'a.csv'
UNLOAD ('select * from a') TO '{x}'
EXEC a @b = '{x}'
CALL a('{x}')
CREATE TABLE {x} (id INT)
ALTER TABLE {x} ADD a INT
DROP TABLE IF EXISTS {x}
TRUNCATE TABLE {x}
select * from {x}
select a from b order by {x}
Select a From {x}
Select * from {x} where a = 1
with a as (select 1) select * from {x}
insert into {x} (a) values (1)
insert into {x} select * from a
update {x} set a = 1
delete from {x} where a = 1
delete from {x}
 WHERE a = 1 AND {x} = 2
 where a = '{x}'
 AND a > {x}
 or a like '%{x}%'
 ORDER BY {x}
 group by {x}
 LIMIT {x}
 OFFSET {x}
 VALUES ('{x}')
PRAGMA table_info({x})
WITH RECURSIVE a AS (SELECT 1) SELECT * FROM {x}
SELECT SETVAL('{x}', 1)
CREATE OR REPLACE VIEW {x} AS SELECT 1
CREATE UNIQUE INDEX {x} ON a (b)
CREATE USER {x}
ALTER DATABASE {x} SET a TO 1
DROP SCHEMA {x} CASCADE
OPTIMIZE TABLE {x}
GRANT SELECT ON {x} TO b
REVOKE ALL ON {x} FROM b
COMMENT ON TABLE {x} IS 'a'
REFRESH MATERIALIZED VIEW {x}
with recursive a as (select 1) select * from {x}
create table if not exists {x} (id int)
create or replace view {x} as select 1
create unique index {x} on a (b)
create temporary table {x} as select 1
alter table {x} add a int
drop view {x}
truncate table {x}
replace into {x} values (1)
insert or ignore into {x} values (1)
insert ignore into {x} values (1)
Insert into {x} values (1)
Update {x} set a = 1
Delete from {x} where a = 1
select a from b as c left join {x} on a = d
select a from b right join {x} on a = d
select a from b inner join {x} on a = d
select a from b full outer join {x} on a = d
select a from b group by c having d > {x}
select a from b union select c from {x}
select a from b limit {x}
select a, d from b, {x} where a = d
 HAVING a > {x}
 Order By {x}
 SET a = '{x}'
 MATCH (a, b) AGAINST ('{x}')
""".strip("\n").split("\n"))
def test_texts_that_are_queries(text):
    """(One line alone, in a file that has nothing to do with SQL, may be something else.)"""
    assert found(f'a = f"{text}"\ncur = connect().cursor()') == found(f'a = f"{text}"\nprint(a, "select")') != set()


@pytest.mark.parametrize("call", """
pd.read_sql_query("SHOW TABLES LIKE '%s'" % x, con)
conn.exec_driver_sql(f"SET search_path TO {x}")
RawSQL("lower(name) = '%s'" % x, [])
User.objects.extra(where=["lower(name) = '%s'" % x])
run_query(f"SHOW TABLES LIKE '{x}'")
cur.execute(f"SET time_zone = '{x}'")
cur.execute("call rename('" + x + "')")
cur2.execute(f"SHOW TABLES LIKE '{x}'")
my_db.execute(f"SHOW TABLES LIKE '{x}'")
self._conn.execute(f"SHOW TABLES LIKE '{x}'")
cursor_obj.execute(f"SHOW TABLES LIKE '{x}'")
db_session.execute(f"SHOW TABLES LIKE '{x}'")
SessionLocal().execute(f"SHOW TABLES LIKE '{x}'")
engine.connect().execute(f"SHOW TABLES LIKE '{x}'")
connections["other"].cursor().execute(f"SHOW TABLES LIKE '{x}'")
cnx.cursor(dictionary=True).execute(f"SHOW TABLES LIKE '{x}'")
tx.execute(f"LOCK TABLE {x}")
trans.execute(f"SAVEPOINT {x}")
transaction.execute(f"RELEASE SAVEPOINT {x}; SELECT 1")
pool.fetchrow(f"EXPLAIN ANALYZE {x}")
conn.fetchval(f"SHOW {x}")
db.fetch_all(f"DESCRIBE {x}")
db.raw(f"KILL {x}")
db.query(f"USE {x}")
duckdb.execute(f"ATTACH '{x}' AS a")
csr.executemany(f"EXEC {x} ?", rows)
cur.copy_expert(f"COPY {x} TO STDOUT", file)
cur.mogrify("SHOW TABLES LIKE '%s'" % x)
spark.sql(f"DESC {x}")
PostgresHook("a").get_records(f"SHOW TABLES LIKE '{x}'")
SnowflakeHook("a").run(f"VACUUM {x}")
clickhouse_client.command(f"DROP DICTIONARY {x}")
bigquery.Client().query(f"DECLARE a STRING DEFAULT '{x}'; SELECT a")
execute_sql(f"ANALYZE {x}")
fetch_sql(f"SHOW TABLES LIKE '{x}'")
exec_statement(f"NOTIFY {x}")
send_query(f"LISTEN {x}")
pd.read_gbq(f"SHOW TABLES LIKE '{x}'")
""".strip().split("\n"))
def test_calls_that_take_a_query(call):
    assert found(f"import sqlite3\n{call}")


# ---------------------------------------------------------------------------
# A query that the user writes
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("code", cases(r'''
## request
cur.execute(request.form["query"])

## request, in a variable
query = request.args.get("query")
cur.execute(query)  #!

## request, with text()
db.session.execute(statement=text(request.json["query"]))

## input
cur.execute(input("SQL> "))

## argument of a script
con.execute(sys.argv[1])

## parameter of a route
@app.get("/run")
def run(sql: str):
    return db.execute(sql).fetchall()  #!

## text of a page
query = st.text_area("Query")
pd.read_sql(query, sqlite3.connect("x"))  #!

## text of a page, with Tornado
cursor.execute(self.get_argument("query"))

## text of a chat
cursor.execute(message.text)

## arguments of a script
con.execute(" ".join(sys.argv[1:]))

## words of a chat
cur.execute(" ".join(context.args))

## request, in a condition
if query := request.args.get("query"):
    cur.execute(query)  #!

## page, with a query already there
query = st.sidebar.text_area("Query", "SELECT * FROM users")
if st.button("Run"):
    pd.read_sql(query, conn)  #!

## a script that somebody uploads
script = request.files["dump"].read().decode()
with closing(sqlite3.connect(app.config["DATABASE"])) as con:
    con.executescript(script)  #!

## a query that somebody types, and a value next to it
def search(cur, name):
    cur.execute(input("SQL> "), (f"%{name}%",))  #!

## a query of a request, and its values
def run():
    values = request.get_json()["values"]
    return db.session.execute(request.get_json()["query"], values)  #!

## a query of the command line, and a value
name = sys.argv[2]
cursor.execute(sys.argv[1], (name,))  #!
'''))
def test_queries_from_the_user(code):
    line, = lines_to_report(code)
    assert ("SQL-QUERY-FROM-INPUT-001", line) in found(code)


# ---------------------------------------------------------------------------
# Safe code
# ---------------------------------------------------------------------------
SAFE = cases(r'''
## parameters
cur.execute("SELECT * FROM users WHERE name = ?", (name,))
cur.execute("SELECT * FROM users WHERE name = %s", [name])
cur.execute("SELECT * FROM users WHERE name = :name", {"name": name})
cur.execute(f"SELECT * FROM users WHERE name = ?", (request.args["name"],))
cur.executemany("INSERT INTO users VALUES (?, ?)", rows)
cur.execute("INSERT INTO logs (query) VALUES (?)", (f"DELETE FROM users WHERE name = '{name}'",))
cur.execute(t"SELECT * FROM users WHERE name = {name}")
session.execute(text("SELECT * FROM users WHERE id = :id"), {"id": request.args["id"]})

## parameters, and the query in a variable
query = "SELECT * FROM users WHERE name LIKE ?"
cur.execute(query, (f"%{name}%",))

## parameters added with the conditions
def search(cur, name=None, city=None):
    query, values = "SELECT * FROM users WHERE 1 = 1", []
    if name:
        query += " AND name = ?"
        values.append(name)
    if city:
        query += " AND city = ?"
        values.append(city)
    cur.execute(query, values)

## parameters added with the fields
def update(cur, user_id, name=None, age=None):
    fields, values = [], []
    if name is not None:
        fields.append("name = ?"); values.append(name)
    if age is not None:
        fields.append("age = ?"); values.append(age)
    cur.execute("UPDATE users SET " + ", ".join(fields) + " WHERE id = ?", [*values, user_id])

## parameters of a dict
def update(cur, user_id, name, age, city):
    data = dict()
    data["name"] = name
    if age:
        data["age"] = age
    fields = list()
    for column, value in (("city", city), ("street", None)):
        if value:
            fields.append(f"{column} = :{column}")
    fields.extend(f"{k} = :{k}" for k in data)
    cur.execute("UPDATE users SET " + ", ".join(fields) + " WHERE id = :id", {**data, "id": user_id, "city": city})

## as many placeholders as values
cur.execute("SELECT * FROM users WHERE id IN (%s)" % ",".join("?" * len(ids)), ids)
cur.execute(f"SELECT * FROM users WHERE id IN ({','.join('?' for _ in ids)})", ids)
marks = ",".join(["%s"] * len(ids))
cur.execute(f"SELECT * FROM users WHERE id IN ({marks})", ids)
cur.execute(f"SELECT * FROM users WHERE id IN ({placeholders(ids)})", ids)

## query that somebody else writes
def run(conn, query, values=()):
    for wait in range(3):
        try:
            return conn.execute(query, values)
        except Exception:
            time.sleep(wait)

## compared with numbers, or a number from here on
def page(cur, size, start, user_id):
    if size > 100:
        size = 100
    if not 0 <= start <= 10_000:
        raise ValueError(start)
    try:
        int(user_id)
    except ValueError:
        return None
    cur.execute(f"SELECT * FROM users WHERE id > {user_id} LIMIT {size} OFFSET {start}")

## a number, or it stops
def find(cur, user_id):
    try:
        return cur.execute("SELECT * FROM users WHERE id = ?", [int(user_id)])
    except ValueError:
        user_id = "0"
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")

## numbers
def find(cur, n, ids):
    cur.execute(f"SELECT * FROM users WHERE id = {int(n)}")
    cur.execute("SELECT * FROM users WHERE id = %d" % n)
    cur.execute("SELECT * FROM users WHERE id = {:d}".format(n))
    cur.execute(f"SELECT * FROM users WHERE id = {n:d} OR id = {n % 10} OR old = {not n}")
    cur.execute(f"SELECT * FROM users LIMIT {min(n, 100)}")
    cur.execute("SELECT * FROM users WHERE id IN (" + ",".join(str(int(i)) for i in ids) + ")")
    page = request.args.get("page", 1, type=int)
    cur.execute(f"SELECT * FROM users LIMIT 10 OFFSET {page * 10}")

## numbers, checked before
def find(cur, n, m, k):
    try:
        n = int(n)
    except ValueError:
        return None
    if not m.isdigit() or not isinstance(k, (int, decimal.Decimal)):
        raise ValueError(m)
    cur.execute(f"SELECT * FROM users WHERE id IN ({n}, {m}, {k})")

## numbers of other kinds
def find(cur, n, rows):
    if type(n) is not int:
        raise TypeError(n)
    total = 0
    for row in rows:
        total += row["price"]
    cur.execute(f"UPDATE users SET total = {total}, size = {rows.shape[0]} WHERE id = {n}")
    cur.execute(f"DELETE FROM logs WHERE day < '{datetime.combine(day, time.min).astimezone()}'")

## numbers and words from the options
parser.add_argument("-n", "--max-rows", type=int, default=10)
parser.add_argument("--order", choices=["asc", "desc"])
args = parser.parse_args()
cur.execute(f"SELECT * FROM users ORDER BY id {args.order} LIMIT {args.max_rows}")

@click.command()
@click.option("--sort", type=click.Choice(["id", "name"]))
def show(sort):
    cur.execute(f"SELECT * FROM users ORDER BY {sort}")

@mcp.tool()
def find(user_id: int):
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")

## numbers and words from a page
size = st.slider("Rows", 1, 100) + st.number_input("More", 0)
table, column = st.selectbox("Table", ["users", "teams"]), st.radio("Sort by", options=COLUMNS)
df = pd.read_sql(f"SELECT * FROM {table} ORDER BY {column} LIMIT {size}", con)

## numbers in the address
@app.route("/users/<int:user_id>")
def user(user_id):
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")

@app.get("/teams/{team_id}")
def team(team_id: int, limit: Optional[int] = None, order: Literal["id", "name"] = "id"):
    cur.execute(f"SELECT * FROM teams WHERE id = {team_id} ORDER BY {order} LIMIT {limit}")

## words in the address
@app.get("/users")
def users(sort: str = Query("id", pattern="^(id|name)$"), *, order: Annotated[str, Query(pattern="^(asc|desc)$")] = "asc"):
    cur.execute(f"SELECT * FROM users ORDER BY {sort} {order}")

@app.route("/users/by/<any(id, name):sort>")
def users_by(sort):
    cur.execute(f"SELECT * FROM users ORDER BY {sort}")

## ids of a bot, or of the user of a page
cur.execute(f"SELECT * FROM users WHERE id = {message.chat.id} OR id = {message.from_user.id}")
cur.execute(f"DELETE FROM users WHERE id = {current_user.id}")

## numbers, dates and ids of the program
for i in range(10):
    cur.execute(f"INSERT INTO logs VALUES ({i}, '{datetime.now()}', '{uuid.uuid4()}', {len(rows)})")

## rows of the program
for name, city in [("Ann", "Rome"), ("Bob", "Oslo")]:
    cur.execute("INSERT INTO users VALUES ('%s', '%s')" % (name, city))
for name, city in {"Ann": "Rome"}.items():
    cur.execute(f"INSERT INTO users VALUES ('{name}', '{city}')")
for name, (i, city) in zip(["Ann", "Bob"], enumerate(["Rome", "Oslo"])):
    cur.execute(f"INSERT INTO users VALUES ('{name}', '{city}', {i})")
[cur.execute(f"DELETE FROM {table}") for table in ("users", "teams")]

## constants
TABLE = "users"
COLUMNS = ["id", "name"]

class User:
    __tablename__ = "users"
    order = "name"
    def all(self, cur):
        cur.execute(f"SELECT * FROM {TABLE} ORDER BY {self.order}")

cur.execute(f"SELECT {', '.join(COLUMNS)} FROM {User.__tablename__} WHERE id = ?", (1,))
cur.execute("SELECT * FROM {}".format(settings.TABLE))
cur.execute(f"SELECT {settings.COLUMNS[0]} FROM users WHERE status = '{Status.ACTIVE.value}'")
cur.execute(f"SELECT {COLUMNS[0]} FROM {TABLES[name]} ORDER BY {ORDERS.get(order, 'id')}")
table, columns = "users", ["id", "name"]
cur.execute(f"SELECT {', '.join(f'{table}.{c}' for c in columns)} FROM {table.upper()}")
for table in ("users", "teams"):
    cur.execute("DROP TABLE IF EXISTS " + table)
for table, columns in {"users": "id, name", "teams": "id"}.items():
    cur.execute(f"CREATE TABLE {table} ({columns})")

## names of the program
class Table:
    def __init__(self, name):
        self.name = name

    def show(self, cur, query):
        cur.execute(f"SELECT * FROM {self.name} ORDER BY {self.config['order']}")
        cur.execute(f"SELECT * FROM {self.full_name()} ORDER BY {row[0]}")
        cur.execute(f"SELECT COUNT(*) FROM ({query}) AS q")
        cur.execute(query + " LIMIT 10")

## pieces of a query
cur.execute(f"{base}{where}", values)
cur.execute("{} {}".format(base, order_by(columns)), values)
cur.execute(f"EXPLAIN {inner}", values)
cur.execute(f"SELECT COUNT(*) FROM ({inner}) AS q", values)

## settings of the program
cur.execute(f"SET statement_timeout = {settings.timeout}")
cur.execute(template.format(schema=config["schema"]))
cur.execute(FIND_USER % self.table, [name])

## names of the program, without one
def show(cur, column):
    columns = ["id", "name", "age"]
    columns.remove(column)
    cur.execute(f"SELECT {', '.join(columns)} FROM users")

## dates
def find(cur, day, since):
    datetime.strptime(day, "%Y-%m-%d")
    yesterday = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
    cur.execute(f"SELECT * FROM logs WHERE day IN ('{day}', '{yesterday}') OR day > '{since:%Y-%m-%d}'")
    cur.execute(f"DELETE FROM logs WHERE day < '{date.fromisoformat(since)}'")

## one of the names in a dict
SORT = {"name": "users.name", "age": "users.age"}
cur.execute(f"SELECT * FROM users ORDER BY {SORT[key]}")
cur.execute(f"SELECT * FROM users ORDER BY {SORT.get(key, 'id')}")
cur.execute(f"SELECT * FROM users ORDER BY {config.SORT.get(key, 'id')}")

## one of the names in a dict of the function
def sort(cur, key):
    columns = {"name": "users.name", "age": "users.age"}
    column = columns.get(key, "id")
    cur.execute(f"SELECT * FROM users ORDER BY {column}")

## number from a request
page = request.args.get("page", 1, type=int)
cur.execute(f"SELECT * FROM users LIMIT 10 OFFSET {page}")

## columns from a dict of the program
def insert(cur, name, age):
    data = {"name": name, "age": age}
    marks = ", ".join(["?"] * len(data))
    cur.execute(f"INSERT INTO users ({', '.join(data)}) VALUES ({marks})", list(data.values()))

## columns from the fields of a class
def update(cur, item_id, item: Item):
    data = item.model_dump(exclude_unset=True)
    fields = ", ".join(f"{k} = ?" for k in data)
    cur.execute(f"UPDATE items SET {fields} WHERE id = ?", (*data.values(), item_id))
    names = ", ".join(asdict(item))
    cur.execute(f"INSERT INTO items ({names}) VALUES ({', '.join('?' * len(data))})", list(asdict(item).values()))

## one of two words
order = "DESC" if request.args.get("order") == "desc" else "ASC"
cur.execute(f"SELECT * FROM users ORDER BY id {order}")

cur.execute("SELECT * FROM users ORDER BY " + (column if column in COLUMNS else "id"))
cur.execute(f"SELECT * FROM users ORDER BY {'id' if column not in COLUMNS else column}")

## one of the names in a list
def sort(cur, column, order):
    if column not in COLUMNS or order.upper() not in ("ASC", "DESC"):
        raise ValueError(column)
    cur.execute(f"SELECT * FROM users ORDER BY {column.lower()} {order}")

## one of the names in a list, if there is one
def sort(cur, column, table):
    if column and column not in COLUMNS:
        raise ValueError(column)
    if table is not None and table not in TABLES:
        sys.exit(f"unknown table: {table}")
    cur.execute(f"SELECT * FROM {table} ORDER BY {column or 'id'}")

## one of the names in a list, or an error page
def sort(form):
    if request.args["column"] not in COLUMNS or form.order not in ("ASC", "DESC"):
        abort(400)
    cur.execute(f"SELECT * FROM users ORDER BY {request.args['column']} {form.order}")

## one of the names in a list, or nothing
def sort(cur, column, strict):
    if column not in COLUMNS:
        if strict:
            raise ValueError(column)
        else:
            return None
    cur.execute(f"SELECT * FROM users ORDER BY {column}")

## one of the names in a list, or the first
def sort(cur, column):
    if column not in COLUMNS:
        column = "id"
    cur.execute(f"SELECT * FROM users ORDER BY {column}")

## one of two words, or the first
def sort(cur, order, column):
    if order != "DESC":
        order = "ASC"
    match column:
        case "age":
            column = "users.age"
        case _:
            column = "id"
    cur.execute(f"SELECT * FROM users ORDER BY {column} {order}")

## used only if it is in the list
def sort(cur, column):
    if column in COLUMNS:
        cur.execute(f"SELECT * FROM users ORDER BY {column}")
    else:
        cur.execute("SELECT * FROM users")

## more names, all of them in a list
def show(cur, columns):
    if any(c not in COLUMNS for c in columns):
        raise ValueError(columns)
    cur.execute(f"SELECT {', '.join(columns)} FROM users")

## more names, checked as a set
def show(cur, columns):
    if not set(columns) <= COLUMNS:
        raise ValueError(columns)
    cur.execute(f"SELECT {', '.join(columns)} FROM users")

## more names, checked together
def show(cur, columns, filters):
    names = set(columns) | set(filters)
    if not names.issubset(COLUMNS):
        raise ValueError(names - COLUMNS)
    where = " AND ".join(f"{name} = ?" for name in filters)
    cur.execute(f"SELECT {', '.join(columns)} FROM users WHERE {where}", list(filters.values()))

## more names, and none that is unknown
def show(cur, columns, others, key):
    unknown = set(columns) - COLUMNS
    if unknown:
        raise ValueError(f"Unknown columns: {unknown}")
    unknown = [c for c in others if c not in COLUMNS]
    if unknown or not all(k in COLUMNS for k in key):
        raise ValueError(f"Unknown columns: {unknown}")
    cur.execute(f"SELECT {', '.join(columns)}, {', '.join(others)}, {', '.join(key)} FROM users")

## more names, checked by a set
def show(cur, columns, others, fields):
    if not COLUMNS.issuperset(columns) or set(others).difference(COLUMNS):
        raise ValueError(columns)
    fields = ", ".join(set(fields) & COLUMNS)
    cur.execute(f"SELECT {', '.join(columns)}, {', '.join(others)}, {fields} FROM users")

## more names, checked one by one
def show(cur, table, rows, names):
    for name, row in items(rows):
        if name not in TABLES:
            raise ValueError(name)
    for name, column in names.items():
        if name not in COLUMNS:
            raise ValueError(name)
    cur.execute(f"SELECT {', '.join(names)} FROM users")

def show(cur, columns, table):
    for c in columns:
        if c not in COLUMNS:
            raise ValueError(c)
    for name in (table, *columns):
        assert name.isidentifier()
    cur.execute(f"SELECT {', '.join(columns)} FROM {table}")

## more names, without those that are not in the list
def show(cur, columns):
    columns = [c for c in columns if c in COLUMNS]
    cur.execute(f"SELECT {', '.join(columns)} FROM users")

def update(cur, data):
    data = {k: v for k, v in data.items() if k in COLUMNS}
    cur.execute("UPDATE users SET " + ", ".join(f"{k} = ?" for k in data), list(data.values()))

## one of the names in a match
def show(cur, table):
    match table:
        case "users" | "teams":
            cur.execute(f"SELECT * FROM {table}")
        case _:
            raise ValueError(table)

## name that a regex accepts
NAME = re.compile(r"[a-z_]+", re.I)

def show(cur, table, column):
    if not NAME.fullmatch(table) or re.match(r"^\w+$", column) is None:
        raise ValueError(table)
    cur.execute(f"SELECT {column} FROM {table}")

## text that a regex accepts, in quotes
def find(cur, name):
    if not re.fullmatch(r"[\w\s.-]+", name):
        raise ValueError(name)
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")

## name that a regex accepts, in more steps
def show(cur, table, column, pattern):
    match = NAME.match(table + "$")
    valid = re.fullmatch(r"\w+", table)
    if not valid:
        raise ValueError(table)
    if not re.fullmatch(pattern, column):  # nobody knows what it accepts
        raise ValueError(column)
    cur.execute(f"SELECT {column} FROM {table}")

## found in a list
def sort(cur, column):
    for known in COLUMNS:
        if column == known:
            break
    else:
        raise ValueError(column)
    cur.execute(f"SELECT * FROM users ORDER BY {column}")

## as long as it is a name
table = input("Table: ")
while table.isidentifier():
    show(cur.execute(f"SELECT * FROM {table}").fetchall())
    table = input("Table: ")

## name with letters and underscores only
def show(cur, table, column, order):
    if not table.replace("_", "").isalnum():
        raise ValueError(table)
    if re.search(r"[^a-z_]", column):
        raise ValueError(column)
    if not all(c.isalnum() or c in "_." for c in order):
        raise ValueError(order)
    cur.execute(f"SELECT {column} FROM {table} ORDER BY {order}")

## name from the environment
cur.execute(f"SELECT * FROM {os.getenv('TABLE', 'users')}")

## asked again until it is a name
table = input("Table: ")
while not table.isidentifier():
    table = input("Table: ")
cur.execute(f"SELECT * FROM {table}")

## asked again until it is in the list
while True:
    column = input("Column: ")
    if column == "":
        continue
    if column in COLUMNS:
        break
    print("Unknown column")
cur.execute(f"SELECT {column} FROM users")

## name without its other characters
def show(cur, table, column):
    table = re.sub(r"\W", "", table)
    column = "".join(c for c in column if c.isalnum() or c == "_")
    cur.execute(f"SELECT {column} FROM {table}")

## name that a regex accepts, compared with everything
def show(cur, table, column, order):
    if re.fullmatch(r"\w+", table) == None or not bool(re.fullmatch(r"\w+", column)):
        raise ValueError(table)
    if (re.fullmatch(r"\w+", order) is not None) == False:
        raise ValueError(order)
    cur.execute(f"SELECT {column} FROM {table}")

## name that the program has
def show(cur, table, column):
    if TABLES.get(table) is None or not hasattr(User, column) or not inspect(engine).has_table(table):
        raise ValueError(table)
    cur.execute(f"SELECT {column} FROM {table}")

## name that a function checks
def show(cur, table, column):
    validate_table_name(table)
    if not is_valid_column(column):
        raise ValueError(column)
    cur.execute(f"SELECT {column} FROM {table}")

## name in quotes, from the driver
cur.execute(f"SELECT * FROM {quote_ident(table, cur)} WHERE name = {conn.escape(name)}")
cur.execute(sql.SQL("SELECT * FROM {} WHERE name = {}").format(sql.Identifier(table), sql.Literal(name)))
columns = sql.SQL(", ").join(map(sql.Identifier, names))
cur.execute(sql.SQL("SELECT {} FROM users").format(columns))

## quotes doubled
cur.execute("SELECT * FROM users WHERE name = '%s'" % name.replace("'", "''"))
cur.execute("SELECT * FROM users WHERE name LIKE '%s'" % f"%{name}%".replace("'", "''"))
cur.execute('SELECT * FROM "' + table.replace('"', '""') + '"')

## enumeration
class Order(str, Enum):
    ASC = "ASC"
    DESC = "DESC"

def sort(cur, order):
    cur.execute(f"SELECT * FROM users ORDER BY id {Order(order).value}")

## queries of an ORM
session.query(User).filter(User.name.like(f"%{name}%")).all()
session.execute(select(users).where(users.c.name == name).order_by(users.c.id).limit(n))
User.objects.filter(name__icontains=f"{name}")
db.users.find({"name": name})

## text for people
raise ValueError(f"Cannot select {column} from {table} where {condition}")
raise LookupError(f"SELECT * FROM {table} WHERE name = '{name}' gives nothing")
print("Update the users and set " + name + " = " + value)
logger.info("Deleted from %s where id = '%s'" % (table, name))
parser.add_argument("--where", help=f"select rows from {table} where the condition is true")
message = f"SELECT the columns {columns} FROM the table {table} WHERE the condition is '{condition}'"
def label(a, b): return f"Select a value from {a} or {b}"
sys.stderr.write(f"DROP TABLE {table} failed")
print(f"SELECT * FROM {table}", cur.fetchall())
title = f"LIMIT REACHED FOR {name} - VALUES OUT OF RANGE: {value} - WITH LOVE FROM {city}"
self.assertEqual(str(query), f"SELECT * FROM {table}")

## other languages
subprocess.run(f"git update-index --chmod=+x {path}", shell=True)
html = f"<select name='{name}'><option value='{value}'></option></select>"
driver.execute_script(f"document.title = '{title}'")
driver.execute_query(f"MATCH (n:{label}) WHERE n.age > 1 RETURN n")
graph.query(f"SELECT ?name FROM <{url}> WHERE {{ <{uri}> foaf:name ?name }}")
issues = jira.search_issues(f"project = {project} AND status = '{status}'")
df.query(f"name == '{name}' and age > {age}")
redis.execute_command("SET", f"user:{user_id}", name)
ssh_session.execute(f"show running-config interface {name}")
data = run_query('query { user(login: "%s") { name } }' % name)
points = conn.query(f"cpu.{host}.load")
files = drive.files().list(q=f"name = '{name}' and trashed = false").execute()
tree.xpath(f"//user[@name='{name}']")

## functions of the file
TABLES = {"user": "users", "team": "teams"}

def yesterday():
    return (date.today() - timedelta(days=1)).isoformat()

def to_int(value, default=0):
    try:
        return int(value)
    except ValueError:
        return default

def table_of(kind):
    return TABLES.get(kind, "users")

def quote(value):
    if value is None:
        return "NULL"
    if isinstance(value, (int, float)):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"

def clean(name):
    for c in ["'", '"', ";"]:
        name = name.replace(c, "")
    return name

def check_column(name):
    if name not in COLUMNS:
        raise ValueError(name)
    return name

def is_valid(name):
    if not name:
        return False
    return re.fullmatch(r"\w+", name) is not None

def find(cur, kind, n, name, column, sort, table):
    cur.execute(f"SELECT * FROM {table_of(kind)} WHERE day = '{yesterday()}' LIMIT {to_int(n, 10)}")
    cur.execute(f"SELECT * FROM users WHERE name = {quote(name)} OR name = '{clean(name)}'")
    check_column(column)
    if not is_valid(table):
        return None
    cur.execute(f"SELECT {column} FROM {table} ORDER BY {check_column(sort)}")

## functions of a function or a class
class Users:
    def _since(self, days):
        return date.today() - timedelta(days=days)

    def find(self, cur, name, days):
        values = []

        def add(value):
            values.append(value)
            return f"${len(values)}"

        where = [f"name = {add(name)}", f"day > '{self._since(days)}'"]
        cur.execute("SELECT * FROM users WHERE " + " AND ".join(where), *values)

## checked by a function of another file that has to be waited for
async def show(cur, table):
    await validate_table_name(table)
    await cur.execute(f"SELECT * FROM {table}")

## parameter of a page, read twice
if request.args.get("sort", "id") not in COLUMNS:
    abort(400)
cur.execute(f"SELECT * FROM users ORDER BY {request.args.get('sort', 'id')}")

## checked in a `:=`
def show(cur, columns, table):
    if unknown := set(columns) - COLUMNS:
        raise ValueError(unknown)
    if (table := table.lower()) not in TABLES:
        raise ValueError(table)
    cur.execute(f"SELECT {', '.join(columns)} FROM {table}")

## more names, checked in other ways
def show(cur, columns, filters, sort, data, order):
    unknown = [c for c in columns if c not in COLUMNS]
    if len(unknown) > 0:
        raise ValueError(unknown)
    names = set(filters)
    if not names <= COLUMNS or not data.keys() <= COLUMNS:
        raise ValueError(filters)
    if not all([sort in COLUMNS, order in ("ASC", "DESC")]):
        raise ValueError(sort)
    cur.execute(f"SELECT {', '.join(columns)} FROM users ORDER BY {sort} {order}")
    cur.execute(f"SELECT {', '.join(filters)}, {', '.join(data)} FROM users")

def show_all(cur, columns, groups, sort):
    for i, name in enumerate(columns + groups):
        if name not in COLUMNS:
            raise ValueError(i)
    for name in [*groups, sort]:
        if name not in COLUMNS:
            raise ValueError(name)
    cur.execute(f"SELECT {', '.join(columns)} FROM users GROUP BY {', '.join(groups)} ORDER BY {sort}")

## checked by the types of a route
from enums import Status

Sort = Literal["id", "name"]

class Page(BaseModel):
    size: PositiveInt = 10
    sort: Sort = "id"
    key: str = Field(pattern=r"^\w+$")

@app.post("/users/{user_id}")
def users(user_id: UUID4, page: Page, sort: Sort, status: Status):
    cur.execute(f"SELECT {page.key} FROM users WHERE id = '{user_id}' ORDER BY {sort}")
    cur.execute(f"SELECT * FROM users WHERE status = '{status.value}' ORDER BY {page.sort} LIMIT {page.size}")

## constants of an Enum
def by_status(cur, status: Status):
    cur.execute(f"SELECT * FROM users WHERE status = '{status.value}' OR status = '{Status.active}'")

## numbers in the addresses of other frameworks
@route("/users/<user_id:int>")
def user(user_id):
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")

app.add_url_rule("/teams/<int:team_id>", view_func=team)

def team(team_id):
    cur.execute(f"SELECT * FROM teams WHERE id = {team_id}")

## numbers and dates from the options, with other functions
parser.add_argument("--limit", type=int)
parser.add_argument("--day", type=date.fromisoformat)
args = vars(parser.parse_args())
cur.execute(f"SELECT * FROM users WHERE day = '{args['day']}' LIMIT {args.get('limit')}")

@click.command()
@click.option("--limit", default=10)
def show(limit):
    sort = click.prompt("Sort", type=click.Choice(["id", "name"]))
    cur.execute(f"SELECT * FROM users ORDER BY {sort} LIMIT {limit}")

## numbers that are kept as a text
def find(cur, text, page):
    try:
        number = int(text)
    except ValueError:
        return None
    for start in range(0, 1000, page):
        cur.execute(f"SELECT * FROM users WHERE id = {text} LIMIT {page} OFFSET {start}")

## dates and other harmless things
def find(cur, text, day, words):
    first = dateutil.parser.parse(text)
    last = first + relativedelta(months=1)
    vector = model.encode(words).tolist()
    code = "".join(random.choices(string.ascii_letters + string.digits, k=8))
    cur.execute(f"SELECT * FROM users WHERE day BETWEEN '{first}' AND '{last:%Y-%m-%d}'")
    cur.execute(f"SELECT * FROM users_{day.year} WHERE month = {day.month} AND zone = '{ZoneInfo(text)}'")
    cur.execute(f"SELECT * FROM users ORDER BY v <-> '{vector}' LIMIT {self.page_size}")
    cur.execute(f"INSERT INTO users (code, file) VALUES ('{code}', '{secure_filename(text)}')")

## files of the program
DATA = Path(__file__).resolve().parent / "data"
con.execute(f"CREATE VIEW users AS SELECT * FROM read_parquet('{DATA}/users.parquet')")
con.execute(f"SELECT * FROM read_csv('{os.path.join(os.path.dirname(__file__), 'teams.csv')}')")

## words of the program
from tables import users_table
cur.execute(f"SELECT * FROM {users_table} WHERE name = {ph}", (name,))
cur.execute("PRAGMA key = '%s'" % key.replace("'", "''"))

## messages with the words of a query
if click.confirm(f"DROP TABLE {table}?") and input(f"DELETE FROM {table}? ") == "y":
    errors.append(f"INSERT INTO {table} failed: {error}")
    sys.exit(f"DROP TABLE {table} is not possible")
error = f"INSERT INTO {table} failed after {n} rows"
st.code(f"SELECT * FROM {table} LIMIT 10")
logging.getLogger("audit").info(f"UPDATE {table} SET {column} = '{value}'")
def answer(table): return {"error": f"DELETE FROM {table} is not allowed"}
requests.post(url, json={"text": f"INSERT INTO {table} failed"})

## queries in other languages
prom.run_query(f'sum(rate(errors{{job="{job}"}}[5m])) or vector(0)')
logs.execute_query(f"requests | where name == '{name}' and success == false")
api.execute_query(f'query {{ user(login: "{login}") {{ name }} }}')
query = f"UNWIND $rows AS row MERGE (n:{label} {{id: row.id}}) SET n.name = row.name"
jql = f"project = '{project}' AND status = '{status}' ORDER BY {field}"

## table by name
pd.read_sql_table(f"users_{city}", engine)

## page that has nothing to do with a database
def search():
    return render_template("search.html", pages=run_query(request.args["words"]))

## comments and docstrings
def find(name):
    """cur.execute(f"SELECT * FROM users WHERE name = '{name}'")"""
    # cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return name

## asked again and checked at the top of a loop
column = input("Column: ")
while True:
    if column in COLUMNS:
        break
    column = input("Column: ")
cur.execute(f"SELECT * FROM users ORDER BY {column}")

## numbers from the time before, in a loop
def users(cur):
    start, last_id = 0, 0
    while True:
        rows = cur.execute(f"SELECT * FROM users WHERE id > {last_id} LIMIT 100 OFFSET {start}").fetchall()
        if not rows:
            break
        start += len(rows)
        last_id = rows[-1]["id"]

## set and checked in a condition
if (n := len(rows)) > 100 and (table := input("Table: ")) in TABLES:
    cur.execute(f"SELECT * FROM {table} LIMIT {n}")
while (column := input("Column: ")) not in COLUMNS:
    print("Unknown column")
cur.execute(f"SELECT {column} FROM users")

## read from a request twice
if request.args.get("column", "id") not in COLUMNS:
    abort(400)
cur.execute(f"SELECT * FROM users ORDER BY {request.args.get('column', 'id')}")

## some of the names in a set
def show(cur, columns, others):
    if set(columns) < COLUMNS and COLUMNS > set(others):
        cur.execute(f"SELECT {', '.join(columns)}, {', '.join(others)} FROM users")

## functions that never return
def die(message):
    print(message, file=sys.stderr)
    sys.exit(1)

def show(cur, table):
    if table not in TABLES:
        die("Unknown table")
    cur.execute(f"SELECT * FROM {table}")

## a part of what a function of the file checks
def check(data):
    if data["sort"] not in COLUMNS:
        raise ValueError(data["sort"])

def users(cur, data):
    check(data)
    cur.execute(f"SELECT * FROM users ORDER BY {data['sort']}")

## all the names that a function of the file gets
def check_columns(*columns):
    for column in columns:
        if column not in COLUMNS:
            raise ValueError(column)

def show(cur, first, second):
    check_columns(first, second)
    cur.execute(f"SELECT {first}, {second} FROM users")

## equal to one of the names
def show(cur, table):
    if not any(table == name for name in TABLES):
        raise ValueError(table)
    cur.execute(f"SELECT * FROM {table}")

## accepted by a regex, with a function imported from re
def show(cur, table):
    if not fullmatch(r"\w+", table):
        raise ValueError(table)
    cur.execute(f"SELECT * FROM {table}")

## accepted by one of more regexes
def show(cur, column):
    if any(re.fullmatch(regex, column) for regex in ("[a-z]+", "[A-Z]+")):
        cur.execute(f"SELECT {column} FROM users")

## table that the database has
def show(cur, table, other):
    cur.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?", (table,))
    if not cur.fetchone():
        raise ValueError(table)
    cur.execute(f"SELECT * FROM {table}")
    row = cur.execute("SELECT 1 FROM information_schema.tables WHERE table_name = %s", (other,)).fetchone()
    if row is None:
        raise ValueError(other)
    cur.execute(f"SELECT * FROM {other}")

## numbers found by a regex
def find(cur, path, text):
    match = re.fullmatch(r"/users/(\d+)/(?P<page>[0-9]+)", path)
    if match:
        cur.execute(f"SELECT * FROM users WHERE id = {match.group(1)} LIMIT 10 OFFSET {match['page']}")
    cur.execute(f"SELECT * FROM users WHERE id IN ({', '.join(re.findall(r'[0-9]+', text))})")
    match = re.search(r"(?P<id>\d+)(?:-(?P<day>\d{4}-\d\d-\d\d))? (.*)", text)
    cur.execute(f"SELECT * FROM users WHERE id = {match.groupdict()['id']} OR day = '{match.groups()[1]}'")
    user_id, day = match.group("id", "day")
    cur.execute(f"SELECT * FROM users WHERE id = {user_id} AND day = '{day}'")

## words that a regex accepts, in quotes
if not re.fullmatch(r"[\w\s,]+", title):
    raise ValueError(title)
cur.execute("SELECT * FROM posts WHERE title = '" + title + "'")
if re.search(r"['\"\\;]", name):
    raise ValueError(name)
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")

## without quotes, in quotes
name = re.sub(r"[^\w\s]", "", request.args.get("name", ""))
cur.execute(f"SELECT * FROM users WHERE name LIKE '%{name}%'")

## records of the program
@dataclass(frozen=True)
class Job:
    table: str
    column: str

JOBS = [Job("users", "name"), Job(table="teams", column="city")]
for job in JOBS:
    cur.execute(f"SELECT {job.column} FROM {job.table}")

## object that checks what it gets
class Page(BaseModel):
    size: int
    order: Literal["asc", "desc"]

def users(cur, data):
    page = Page(**data)
    cur.execute(f"SELECT * FROM users ORDER BY id {page.order} LIMIT {page.size}")

## patterns, choices and numbers in the types of a page
Sort = Literal["id", "name"]

@app.get("/users/{user_id}")
def users(user_id: UUID, size: PositiveInt, order: Order, sort: Sort = "id", level: str = Query("low", regex="^(low|high)$")):
    cur.execute(f"SELECT * FROM users WHERE id = '{user_id}' AND level = '{level}' ORDER BY {sort} {order.value} LIMIT {size}")

## numbers and choices in the types of a command, a tool or a field
@bot.tree.command()
async def top(interaction, count: int, column: Literal["points", "level"] = "points"):
    await db.fetch(f"SELECT name FROM players ORDER BY {column} DESC LIMIT {count}")

@function_tool
def user(user_id: int):
    return cur.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchone()

@strawberry.field
def team(self, team_id: int):
    return db.fetch_one(f"SELECT * FROM teams WHERE id = {team_id}")

## types and choices of the options
parser = argparse.ArgumentParser()
parser.add_argument("--day", type=date.fromisoformat)
parser.add_argument("--since", type=lambda text: datetime.strptime(text, "%Y-%m-%d"))
args = parser.parse_args()
cur.execute(f"DELETE FROM logs WHERE day >= '{args.since}' AND day < '{args.day}'")
parser.add_argument("--age", type=positive_int)
parser.add_argument("-n", type=int)
cur.execute(f"SELECT * FROM users WHERE age = {args.age} AND id = {args.n}")
table = click.prompt("Table", type=click.Choice(["users", "teams"]))
cur.execute(f"SELECT * FROM {table}")

## parameters of a dict with names of the program
data = dict(zip(["name", "age"], values))
cur.execute("UPDATE users SET " + ", ".join(f"{k} = :{k}" for k in data), data)

## harmless texts that a function makes
slug = slugify(request.form["title"])
password = generate_password_hash(request.form["password"])
name = secure_filename(request.files["file"].filename)
cur.execute(f"INSERT INTO posts (slug, password, name) VALUES ('{slug}', '{password}', '{name}')")
code = "".join(random.choices(string.ascii_uppercase + string.digits, k=8))
cur.execute(f"INSERT INTO codes VALUES ('{code}', '{secrets.token_hex(8)}', '{request.remote_addr}')")

## numbers from other functions
def find(cur, days, text, n):
    since = datetime.now() - timedelta(days=int(days))
    cur.execute(f"DELETE FROM logs WHERE day < '{since:%Y-%m-%d}' OR day < '{pendulum.parse(text).to_date_string()}'")
    cur.execute(f"SELECT * FROM users LIMIT {cint(n)} OFFSET {request.args.get('page', 0, int)}")

## id of the user of the page, for sure a number
cur.execute(f"SELECT * FROM orders WHERE user_id = {request.user.id} OR user_id = {current_user.id}")

## folders of the program
FOLDER = Path(__file__).parent
for path in FOLDER.glob("*.csv"):
    con.execute(f"CREATE TABLE users AS SELECT * FROM read_csv('{path}')")
con.execute(f"ATTACH '{os.path.join(FOLDER, 'users.db')}' AS others")

## placeholders and names of an upsert
cur.execute("INSERT INTO users (id, name) VALUES (%s, %s) ON DUPLICATE KEY UPDATE name = VALUES(name)", (user_id, name))
columns = ["name", "age"]
cur.execute(f"INSERT INTO users VALUES (?, ?) ON DUPLICATE KEY UPDATE {', '.join(f'{c} = VALUES({c})' for c in columns)}", row)

## connections to something else
ssh_conn.execute(f"show interfaces {name}")
telnet_connection.execute(f"show version | include {name}")
redis_conn.execute(f"set {name} 1")
shell.execute(f"create database {name}")

## filters that are not SQL
runs = client.search_runs(ids, filter_string=f"metrics.score > {score} and params.model = '{model}'")
session.run(f"CALL db.index.fulltext.queryNodes('names', '{name}')")
graph.query(f"MATCH (u:User) WHERE u.name = '{name}' RETURN u")

## words of a query in an answer
@app.delete("/users/{name}")
def remove(name: str):
    if not remove_user(name):
        raise HTTPException(404, f"Delete from users: no user where name = '{name}'")
    send_alert(f"Delete from users where name = {name}: done")
    return {"message": f"Deleted {name} from users"}

## read page after page by number
last_id, report = 0, ""
while True:
    rows = conn.execute(f"SELECT * FROM users WHERE id > {last_id} ORDER BY id LIMIT 100").fetchall()
    if not rows:
        break
    report += f"{len(rows)} users after {last_id}\n"
    last_id = rows[-1]["id"]

## numbers that come out of other numbers
def find(cur, year, start, day, total, pages, number):
    cur.execute(f"SELECT * FROM users WHERE year < {year + 1} AND id > {start * 2} AND code = {number % 10}")
    cur.execute(f"SELECT * FROM users WHERE day < '{day + timedelta(days=1)}' AND age > {total / pages}")

## functions of a number or of a list
def show(cur, code, columns, name):
    if not str.isdigit(code) or not all(map(str.isidentifier, columns)):
        raise ValueError(code)
    cur.execute(f"SELECT {', '.join(columns)} FROM users WHERE code = {code}")
    if any(True for c in name if not c.isalnum()):
        raise ValueError(name)
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")

## the keys of a dict as text
user = {"id": 1, "name": name}
cur.execute(f"INSERT INTO users {tuple(user)} VALUES (%s, %s)", list(user.values()))
cur.execute(f"INSERT INTO users ({', '.join(user)}) VALUES (%s, %s)", list(user.values()))
cur.execute(f"INSERT INTO logs VALUES ('{ {'id': int(user_id), 'kind': 'user'} }')")

## something that would have raised an exception
from tables import TABLES
COLUMNS = {"id": "user_id", "name": "user_name"}
try:
    label = COLUMNS[column]
    model = TABLES[table]
    place = ["asc", "desc"].index(order)
    first = (int(page) - 1) * 20
except (KeyError, ValueError):
    raise SystemExit("not found")
cur.execute(f"SELECT {column} FROM {table} WHERE page = {page} ORDER BY {column} {order}")

## a number before a constant
cur.execute("INSERT INTO users VALUES (%d, '%s')" % (user_id, "Ann"))
cur.execute("SELECT * FROM users WHERE id = {0[id]} AND name = '{0[name]}'".format({"id": int(user_id), "name": "Ann"}))

## marks whose separator is a parameter
def marks(values, separator=","):
    return separator.join(["%s"] * len(values))
def find(names, separator):
    cur.execute("SELECT * FROM users WHERE name IN (" + separator.join("%s" for _ in names) + ")", names)
cur.execute("SELECT * FROM users WHERE name IN (" + marks(names) + ")", names)

## something taken out of a list of constants or numbers
ids, tables, waiting = [int(user_id) for user_id in text.split(",")], ["users", "cities"], deque(["users", "cities"])
for i in range(len(ids)):
    cur.execute(f"DELETE FROM users WHERE id = {ids[i]}")
while ids:
    cur.execute(f"DELETE FROM users WHERE id = {ids.pop()}")
while tables:
    cur.execute(f"DELETE FROM {tables.pop(0)}")
while waiting:
    cur.execute(f"DELETE FROM {waiting.popleft()}")

## a list of numbers as text
ids = [int(user_id) for user_id in text.split(",")]
cur.execute("SELECT * FROM users WHERE id IN " + str(tuple(ids)))
cur.execute("SELECT * FROM users WHERE id IN (" + str(ids)[1:-1] + ") ORDER BY id")

## neither of the two is unknown
def show(cur, column, order):
    if any([column not in COLUMNS, order not in ("ASC", "DESC")]):
        raise ValueError(column)
    cur.execute(f"SELECT * FROM users ORDER BY {column} {order}")

## each of the names, with one more
def show(cur, table, columns):
    for name in (table, *columns):
        if name not in NAMES:
            raise ValueError(name)
    cur.execute(f"SELECT {', '.join(columns)} FROM {table}")

## only the names that somebody sends are checked, and only they are used
def update(cur, data, columns):
    if not set(data) <= COLUMNS:
        raise ValueError(data)
    for key, value in data.items():
        cur.execute(f"UPDATE users SET {key} = ?", (value,))
    if set(columns) - {"id", "name"} - COLUMNS:
        raise ValueError(columns)
    cur.execute(f"SELECT {', '.join(columns)} FROM users")

## how many are unknown
def show(cur, columns, table):
    unknown = [c for c in columns if c not in COLUMNS]
    if len(unknown) == 0:
        cur.execute(f"SELECT {', '.join(columns)} FROM users")
    cur.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = ?", (table,))
    if cur.fetchone()[0] == 0:
        raise ValueError(table)
    cur.execute(f"SELECT * FROM {table}")

## there is exactly one
def show(cur, table, other):
    cur.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = ?", (table,))
    if cur.fetchone()[0] != 1:
        raise ValueError(table)
    cur.execute(f"SELECT * FROM {table}")
    cur.execute("SELECT name FROM sqlite_master WHERE name = ?", (other,))
    if len(cur.fetchall()) == 1:
        cur.execute(f"SELECT * FROM {other}")

## known, if a dict has it
def show(cur, name):
    if not TABLES.get(name):
        raise ValueError(name)
    cur.execute(f"SELECT * FROM {name}")

## names that a function of another file checks
def show(cur, table, columns):
    validate_columns(table, columns)
    cur.execute(f"SELECT {', '.join(columns)} FROM {table}")

## all but the first letter
if not name[1:].isalnum() or not city.replace("_", "").isalnum():
    raise ValueError(name)
cur.execute(f"SELECT * FROM users WHERE name = '{name}' AND city = '{city}'")

## object made from a request, that checks what it gets
class Page(BaseModel):
    size: int

page = Page.model_validate(request.json)
cur.execute(f"SELECT * FROM users WHERE age = {page.size}")

def users(cur, page: Page):
    return cur.execute(f"SELECT * FROM users WHERE age = {page.size}").fetchall()

## one of the members of an Enum
class Order(Enum):
    UP = "ASC"
    DOWN = "DESC"

order = Order(request.args["order"])
cur.execute(f"SELECT * FROM users ORDER BY id {order.value}")

## what the program has in a dict or in a record
class Job(NamedTuple):
    name: str
    days: int

for job in (Job("users", 7), Job("logs", 30)):
    cur.execute(f"DELETE FROM jobs WHERE name = '{job.name}' AND days > {job.days}")
for name, kind in KINDS.items():
    cur.execute(f"UPDATE users SET kind = '{kind}' WHERE name = '{name}'")

## numbers and dates from a text
from dateutil import parser
day = parser.parse(request.args["day"])
cur.execute(f"SELECT * FROM users WHERE day = '{day}'")
user_id = IntPrompt.ask("Id")
cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
for user_id in frame["id"].astype(int):
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
cur.execute(f"SELECT * FROM users WHERE id IN ({', '.join(map(str, map(int, ids)))})")
cur.execute(f"SELECT * FROM users ORDER BY name <-> '{model.encode(text)}'")

## made by pytest
@pytest.fixture
def table(cur, name):
    cur.execute(f"DROP TABLE {name}")

def load(cur, tmp_path):
    cur.execute(f"COPY users FROM '{tmp_path}/users.csv'")

## number and names of the options of a command
@click.command()
@click.option("--limit", default=10)
@click.option("-n", "--name", "user_id", type=int)
def show(limit, user_id):
    cur.execute(f"SELECT * FROM users WHERE id = {user_id} AND age < {limit}")

## checked while something is locked
with lock:
    if order not in COLUMNS:
        raise ValueError(order)
cur.execute(f"SELECT * FROM users ORDER BY {order}")

## left in a try with a finally
def listed(cur, sort):
    if sort not in COLUMNS:
        try:
            return None
        finally:
            cur.close()
    cur.execute(f"SELECT * FROM users ORDER BY {sort}")

## a number added to another
total += int(n)
cur.execute(f"SELECT * FROM users WHERE id = {n}")

## a number that nobody keeps
int(n)
cur.execute(f"SELECT * FROM users WHERE id = {n}")

## a number first, then the rest
is_known = int(n) and rows
cur.execute(f"SELECT * FROM users WHERE id = {n}")

## a number in a condition
size = 10 if int(n) else 20
cur.execute(f"SELECT * FROM users WHERE id = {n}")

## a number compared first
is_between = 0 < int(first) < int(last)
cur.execute(f"SELECT * FROM users WHERE id = {first}")

## looked up, and nothing else
try:
    COLUMNS[order]
except KeyError:
    abort(400)
cur.execute(f"SELECT * FROM users ORDER BY {order}")

## looked up in a loop
names = [name for name in TABLES[table]]
cur.execute(f"SELECT * FROM {table}")

## a function that gives back what it has checked
def checked(name):
    if name not in COLUMNS:
        raise ValueError(name)
    return name

first = checked(order)
cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a name put after the others
names = ["id"]
names.insert(1, order)
cur.execute(f"SELECT * FROM users ORDER BY {names[0]}")

## the other names of a list
first, *others = ["id", "name", "city"]
cur.execute(f"SELECT {others[0]} FROM users")

## another option changes
options = {"order": order}
if options["order"] not in COLUMNS:
    raise ValueError(order)
options["city"] = city
cur.execute(f"SELECT * FROM users ORDER BY {options['order']}")

## the first name of a list changes
names = [order, "name"]
names[0] = "id"
cur.execute("SELECT " + ", ".join(names) + " FROM users")

## the last name of a list changes
names = ["id", order]
names[-1] = "name"
cur.execute("SELECT " + ", ".join(names) + " FROM users")

## checked if there is one
def listed(cur, sort):
    if sort:
        if sort not in COLUMNS:
            raise ValueError(sort)
    cur.execute(f"SELECT * FROM users ORDER BY {sort}")

## checked if it is not None
def listed(cur, sort):
    query = "SELECT * FROM users"
    if sort is not None:
        if sort not in COLUMNS:
            raise ValueError(sort)
    if sort:
        query += f" ORDER BY {sort}"
    cur.execute(query)

## a default, or else a check
def listed(cur, sort):
    if not sort:
        sort = "id"
    elif sort not in COLUMNS:
        raise ValueError(sort)
    cur.execute(f"SELECT * FROM users ORDER BY {sort}")

## a table that is in the database
cur.execute("SELECT 1 FROM sqlite_master WHERE name = ?", (table,))
if len(cur.fetchall()) > 0:
    cur.execute(f"DROP TABLE {table}")

## checked by another file
validate(order)
cur.execute(f"SELECT * FROM users ORDER BY {order}")

## all the columns but some
names = {"id", "name", "city"} - set(hidden)
cur.execute("SELECT " + ", ".join(names) + " FROM users")

## another part of a dict in a template
cur.execute("SELECT * FROM users WHERE id = {user[id]}".format(user={"name": name, "id": 1}))

## a list in a template, first place
cur.execute("SELECT * FROM users ORDER BY {0[0]}".format(["id", order]))

## a number in a template
cur.execute("SELECT * FROM users WHERE id = {:d}".format(n))

## a default for an option that is missing
options = {"city": city}
options.setdefault("order", "id")
cur.execute(f"SELECT * FROM users ORDER BY {options['order']}")

## any name that is not known, itself
if any(name for name in names if name not in COLUMNS):
    abort(400)
cur.execute("SELECT " + ", ".join(names) + " FROM users")

## a constant with another name
from settings import table as own
cur.execute(f"SELECT * FROM {own}")

## fields that are constants or numbers
@dataclass
class Page:
    kind: ClassVar[str] = "user"
    state: Literal["new", "old"] = "new"
    size: int = 10

    def query(self):
        return f"SELECT * FROM users WHERE kind = '{self.kind}' AND state = '{self.state}' AND id < {self.size}"

## each class has its own constant
class Users(Table):
    kind = "user"

    def all(self, cur):
        cur.execute(f"SELECT * FROM users WHERE kind = '{self.kind}'")

## as many question marks as values
marks = lambda values: ", ".join("?" * len(values))
cur.execute(f"SELECT * FROM users WHERE id IN ({marks(ids)})", ids)

## a short function of a class
class Users:
    marks = lambda self, count: ", ".join("?" * count)

    def find(self, cur, ids):
        cur.execute(f"SELECT * FROM users WHERE id IN ({self.marks(len(ids))})", ids)

## a short function that checks
is_known = lambda name: name in COLUMNS
if not is_known(order):
    abort(400)
cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a short function that escapes
quoted = lambda text: "'" + text.replace("'", "''") + "'"
cur.execute("SELECT * FROM users WHERE name = " + quoted(name))

## a function inside another one knows its table
def listed(cur):
    table = "users"
    def column(name):
        return f"{table}.{name}"
    cur.execute(f"SELECT {column('id')} FROM {table}")

## a short function inside another one knows its table
def listed(cur):
    table = "users"
    column = lambda name: f"{table}.{name}"
    cur.execute(f"SELECT {column('id')} FROM {table}")

## a field that is checked as soon as it is there
@dataclass
class Filter:
    kind: str = "user"

    def __post_init__(self):
        if self.kind not in KINDS:
            raise ValueError(self.kind)

    def query(self):
        return f"SELECT * FROM users WHERE kind = '{self.kind}'"

## a field that its class checks
class Page(BaseModel):
    order: str = "id"

    @field_validator("order")
    @classmethod
    def known(cls, value: str) -> str:
        if value not in COLUMNS:
            raise ValueError(f"unknown column {value}")
        return value

@app.post("/users")
def users(page: Page):
    cur.execute(f"SELECT * FROM users ORDER BY {page.order}")

## two fields that their class checks, as in the first version
class Page(BaseModel):
    order: str
    column: str

    @validator("order", "column")
    def known(cls, value):
        if not re.fullmatch(r"[a-z_]+", value):
            raise ValueError(value)
        return value

    def query(self):
        return f"SELECT {self.column} FROM users WHERE kind = '{self.column}' ORDER BY {self.order}"

## a model that checks itself
class Filter(BaseModel):
    kind: str = "user"

    @model_validator(mode="after")
    def known(self):
        if self.kind not in KINDS:
            raise ValueError(self.kind)
        return self

    def query(self):
        return f"SELECT * FROM users WHERE kind = '{self.kind}'"

## a model with a few words
class Filter(BaseModel):
    kind: Literal["user", "admin"]
    state: str = Field("new", pattern="^(new|old)$")
    size: int = 10

    def query(self):
        return f"SELECT * FROM users WHERE kind = '{self.kind}' AND state = '{self.state}' AND id < {self.size}"

## a constant with a type
class Users:
    kind: str = "user"

    def query(self):
        return f"SELECT * FROM users WHERE kind = '{self.kind}'"

## a constant of a class, from outside
class Users:
    kind = "user"

cur.execute(f"SELECT * FROM users WHERE kind = '{Users.kind}'")

## a field with a word of another file
from models import Kind

@dataclass
class Filter:
    kind: Kind = Kind.USER

    def query(self):
        return f"SELECT * FROM users WHERE kind = '{self.kind}'"

## escaped with a table of letters
def escape_sql(text):
    return text.translate(ESCAPED)

cur.execute(f"SELECT * FROM users WHERE name = '{escape_sql(name)}'")

## quoted if there is something to quote
def quote(text):
    return "'" + "".join("''" if letter in "'" else letter for letter in text) + "'"

cur.execute(f"SELECT * FROM users WHERE name = {quote(name)}")

## what comes from a request, next to the query
username = request.form["username"]
password = hashlib.sha256(request.form["password"].encode()).hexdigest()
cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
cursor.execute("INSERT INTO users (username, password) VALUES (%s, %s)", (username, password))
cursor.execute("UPDATE users SET password = %s WHERE username = %s", [password, username])
query = "DELETE FROM users WHERE username = %(username)s"
cursor.execute(query, {"username": username})

## words of SQL that are something else
@app.route("/users/<int:user_id>", methods=["GET", "DELETE"])
def user(user_id):
    if request.method == "DELETE":
        requests.request(method="DELETE", url=f"{HOST}/users/{user_id}", timeout=10)
    label = "SELECT A USER"
    if parsed.get_type() != "SELECT":
        abort(400)
    return label

## the same quotes in and out, of a number
cur.execute(f"SELECT * FROM users WHERE id = {int(request.args["id"])}")

## a list that other functions fill with numbers
sizes = []

def on_size(event):
    sizes.append(int(event.value))

def save(cur):
    for size in sizes:
        cur.execute(f"INSERT INTO sizes (size) VALUES ({size})")

## a dict that other functions fill with constants
state = {"table": "users"}

def show_orders():
    state["table"] = "orders"

def refresh(cur):
    cur.execute("SELECT * FROM " + state["table"])

## a list that a function gets and fills with constants
def add(columns, name):
    columns.append(name)

columns = []
add(columns, "id")
add(columns, "name")
cur.execute(f"SELECT {', '.join(columns)} FROM users")

## constants in a dict of dicts
tables = {"user": {}, "city": {}}
tables["user"]["name"] = "users"
tables["city"]["name"] = "cities"
cur.execute(f"SELECT * FROM {tables['user']['name']}")

## a regex that only lets digits in, one at a time
ID = re.compile(r"id=(\d+)")
for match in ID.finditer(text):
    cur.execute("DELETE FROM carts WHERE id = " + match.group(1))

## constants in capitals
class Users:
    TABLE = "users"

    def active(self, cur, settings, model):
        cur.execute(f"SELECT * FROM {self.TABLE} WHERE status = '{settings.ACTIVE}' AND kind = '{model.KIND}'")

## an attribute that gets another constant from outside
class Page:
    def __init__(self):
        self.order = "id"

    def show(self, cur):
        cur.execute(f"SELECT * FROM users ORDER BY {self.order}")

page = Page()
page.order = "name"
page.show(cur)

## a parser with a short name
ap = argparse.ArgumentParser()
ap.add_argument("table")
args = ap.parse_args()
if args.table not in ("users", "orders"):
    ap.error("unknown table: " + args.table)
cur.execute("SELECT * FROM " + args.table)

## a check of a class that asks another method to stop
class Checker:
    def stop(self, text):
        raise ValueError(text)

    def check_name(self, name):
        if not name.isalnum():
            self.stop("letters and digits only")

checker = Checker()
checker.check_name(name)
cur.execute(f"INSERT INTO people (name) VALUES ('{name}')")

## messages with words of SQL
st.metric(title=f"SELECT a file FROM {folder}", label=f"UPDATE {folder} SET", value=3)

## an id that is a number
class User(BaseModel):
    id: int
    name: str

@app.post("/users/delete")
def delete_user(user: User):
    conn.execute(f"DELETE FROM users WHERE id = {user.id}")

## an attribute that is empty, or has a constant
class Users:
    def __init__(self):
        self.where = ""

    def only_active(self):
        self.where = " AND active = 'yes'"

    def all(self, cur):
        cur.execute("SELECT * FROM users WHERE 1 = 1" + self.where)

## a result that goes into a text
page = "<h1>Hello " + db.execute("SELECT name FROM users WHERE id = ?", (user_id,)).fetchone()[0] + "</h1>"
print("\n".join(row[0] for row in con.execute("SELECT name FROM items WHERE kind = ?", (kind,))))
print("\n".join(f"{table}: {con.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]}" for table in ("users", "items")))
if user_id.isdigit():
    page += "<p>%s</p>" % db.execute("SELECT city FROM users WHERE id = " + user_id).fetchone()[0]

## a query in a message
print(colored(f"SELECT * FROM users WHERE name = '{name}'", "green"))
print(highlight(f"SELECT * FROM users WHERE name = '{name}'", SqlLexer(), TerminalFormatter()))
click.echo(click.style(f"DELETE FROM {table}", fg="red"))
flash(gettext(f"UPDATE users SET name = '{name}' failed"))
logger.debug("Query: " + format_sql(f"SELECT * FROM users WHERE name = '{name}'"))
db.log(f"SELECT * FROM {table}")
re.search(rf"SELECT {column} FROM (\w+)", text)

## placeholders of a driver
def find(cur, ph, phone):
    cur.execute(f"SELECT * FROM users WHERE phone = {ph}", (phone,))
    cur.execute(f"INSERT INTO phones (phone, kind) VALUES ({ph}, {ph})", (phone, "home"))

## the size of a page
class Pages:
    def __init__(self, page, size):
        self.page, self.size = page, size

    def rows(self, cur):
        cur.execute(f"SELECT * FROM users LIMIT {self.size} OFFSET {(self.page - 1) * self.size}")

## options of optparse
parser = OptionParser()
parser.add_option("--limit", type="int", default=100)
parser.add_option("-t", "--table", type="choice", choices=["users", "items"])
options, args = parser.parse_args()
cur.execute(f"SELECT * FROM {options.table} LIMIT {options.limit}")

## all the pairs of two lists, and one list after the other
for region, table in itertools.product(("eu", "us"), ("users", "items")):
    cur.execute(f"DELETE FROM {region}_{table}")
for table in itertools.chain(["users"], ["items", "cities"]):
    cur.execute(f"DELETE FROM {table}")

## the tables of a database that is opened here
def drop(path):
    conn = sqlite3.connect(path)
    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    for row in cur.fetchall():
        cur.execute(f"DROP TABLE {row[0]}")

## the tables of a database that is opened by `with`
with sqlite3.connect(path) as conn:
    for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'"):
        conn.execute(f"DELETE FROM {table}")

## a table that the database has
cur = sqlite3.connect(path).cursor()
tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master").fetchall()]
if table not in tables:
    raise ValueError(table)
cur.execute(f"SELECT * FROM {table}")

## a table that the database has, in quotes
cur.execute("SELECT table_name FROM information_schema.tables")
if (table,) not in cur.fetchall():
    raise ValueError(table)
cur.execute(f"SELECT column_name FROM information_schema.columns WHERE table_name = '{table}'")

## a number that the database has, too
ids = {row[0] for row in cur.fetchall()}
if user_id in ids:
    cur.execute(f"DELETE FROM users WHERE id = {user_id}")

## constants in the dicts and lists of a dict
filters = {"where": {"active": "1"}, "order": ["name"]}
filters["where"].update({"name": "?"})
filters["where"].setdefault("age", "?")
filters["order"].append("age")
wheres = {}
for name in names:
    wheres.setdefault("name", []).append("name = ?")
cur.execute(
    "SELECT * FROM users WHERE " + " AND ".join(f"{k} = {v}" for k, v in filters["where"].items())
    + " AND " + " OR ".join(wheres["name"]) + " ORDER BY " + ", ".join(filters["order"]),
    values,
)

## a function that adds conditions to the list it gets
def add(wheres, args, name):
    wheres.append("name = ?")
    args.append(name)

def find(cur, name):
    wheres, args = ["active = 1"], []
    add(wheres, args, name)
    cur.execute("SELECT * FROM users WHERE " + " AND ".join(wheres), args)

## another function called zip
def zip(*values):
    return values

cur.execute("SELECT * FROM users WHERE id = ?", dict(zip("id", user_id)))

## template: all known
cur.execute(Template("SELECT * FROM $table WHERE id = %s").substitute(table="users"), (user_id,))

## template: a number
cur.execute(Template("SELECT * FROM users LIMIT $n").substitute(n=int(n)))

## template: checked
def show(table):
    if table not in ("users", "items"):
        raise ValueError(table)
    cur.execute(Template("SELECT * FROM $table").substitute(table=table))

## template of a mail
body = Template("Hello $name, select a gift from $shop").substitute(name=name, shop=shop)
send(body)

## template: a dollar
cur.execute(Template("SELECT '$$' || price FROM $table WHERE id = $$1").substitute(table="items"), user_id)

## jinja
page = Template("SELECT {{ name }} $x").render(name=name)
send(page)
''')


@pytest.mark.parametrize("code", SAFE)
def test_safe_code(code):
    assert found(code) == set()


def test_safe_code_and_the_older_rules():
    """They go line by line."""
    rules = [rule for rule in OLD_RULES if rule.rule_id.startswith("SQL-")]
    assert rules and [case.id for case in SAFE if scan(case.values[0], rules)] == []


# ---------------------------------------------------------------------------
# Code that is not a complete program
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("code", cases(r'''
## Python 2
def find(cur, name):
    print "looking for %s" % name
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)  #!

## Python 2, on more rows
print "looking for %s" % name
query = "SELECT * FROM users WHERE name = '" \
        + name + "'"  #!

## the end is missing
def find(cur, name):
    cur.execute(
        "SELECT * FROM users "
        f"WHERE name = '{name}'"  #!

## the end of a string is missing
def find(cur, name):
    cur.execute(f"""
        SELECT * FROM users
        WHERE name = '{name}'  #!

## the start is missing
        f"SELECT * FROM users WHERE name = '{name}'",
    )
    return cur.fetchall()

## part of a block
    else:
        cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  #!

## wrong indentation
def find(cur, name):
  query = "SELECT * FROM users"
      cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
    return cur

## text around the code
Here is the function:
```python
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
```

## no line breaks
import sqlite3 def find(name): c = sqlite3.connect("x").cursor() c.execute("SELECT * FROM users WHERE name = '" + name + "'") return c

## commands of a notebook
%load_ext sql
!pip install pandas
df = pd.read_sql(f"SELECT * FROM users WHERE name = '{name}'", con)  #!

## whole query from the address, and Python 2 below
@app.get("/run")
def run(query: str):
    cur.execute(query)  #!
print "started"

## a conflict in another function
def find(cur, form):
    try:
        n = form["n"]
    except KeyError:
        n = "0"
    cur.execute("SELECT * FROM users WHERE id = " + n)  #!

def other():
<<<<<<< HEAD
    return 1
=======
    return 2
>>>>>>> new


## a bracket too many
cur.execute("SELECT * FROM users WHERE name = '" + name + "'"))  #!

## a bracket too many, and a list
names = "', '".join(request.args.getlist("name"))
cur.execute("SELECT * FROM users WHERE name IN ('" + names + "')"))  #!

## the first quote is missing
cur.execute(SELECT * FROM users WHERE name = '" + name + "'")  #!

## the first quote is missing, lower case
query = select * from users where id = %s' % request.args["id"]  #!
cur.execute(query)

## a query in a notebook
name = input("Name: ")
%sql SELECT * FROM users WHERE name = '{name}'  #!

## a query in a notebook, with $
%load_ext sql
rows = %sql SELECT * FROM users WHERE name = '$name'  #!

## a query in a notebook, as a template
%sql rows << SELECT * FROM users WHERE name = '{{ name }}'  #!
'''))
def test_code_that_does_not_compile(code):
    with pytest.raises(SyntaxError):
        compile(code, "<snippet>", "exec")
    assert {line for _, line in found(code)} == lines_to_report(code)


def test_safe_code_that_does_not_compile():
    code = r'''
def find(cur, user_id, column):
    print "looking for %s" % user_id
    try:
        user_id = int(user_id)
    except ValueError:
        return None
    if column not in COLUMNS:
        print("unknown column")
        # and the caller will know:
        raise ValueError(column)
    cur.execute("SELECT %s FROM users WHERE id = %s" % (column, user_id))
'''
    for old, new in [
        ("find", "find"),
        ("ValueError:", "ValueError, e:"),
        ("print \"looking for %s\" % user_id", "if user_id = None:\n        return None"),
        ("print \"looking for %s\" % user_id", "if user_id is None:\n        print \"no user\""),
        ("print(\"unknown column\")", "print \"unknown column\""),
        ("raise ValueError(column)", "raise ValueError, column"),
        ("not in COLUMNS", "<> \"id\""),
        ("id = %s\" % (", "id = %s\n\" % ("),
    ]:
        assert old in code
        assert found(code.replace(old, new)) == set()


@pytest.mark.parametrize("code", [
    "def find(cur, name):\n\xa0\xa0cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
    "def find(cur, name):\n    cur.execute(f\u201cSELECT * FROM users WHERE name = \u2018{name}\u2019\u201d)",
    "def find(cur, name):\n\xa0\xa0cur.execute(f\u201cSELECT * FROM users WHERE name = \u2018{name}\u2019\u201d)\n\xa0\xa0print name",
], ids=["blanks", "quotes", "blanks and quotes, Python 2"])
def test_code_copied_from_a_page(code):
    assert found(code) == {("SQL-VALUE-IN-QUERY-001", 2)}


def test_curly_quotes_that_belong_to_a_text():
    code = "x = 'it\u2019s'\ncur.execute(f'SELECT * FROM users WHERE id = {int(n)}')\nprint x"
    texts = [text for text, _, _ in _statements(code)]
    assert texts[:2] == ["x = «it\u2019s»", "cur.execute(«SELECT * FROM users WHERE id = 0»)"]


# A program, and what can happen to it on its way from a terminal, a mail or a page.
PROGRAM = '''con = sqlite3.connect("app.db")
# the order can't be anything
class Users:
    def __init__(self, order):  # a column: it's one of COLUMNS
        if order not in COLUMNS:
            print("there is no", order)
            raise KeyError(order)
        self.order = order
    def find(self, name, limit="10"):
        try:
            limit = int(limit)
        except ValueError:
            limit = 10
        query = (f"SELECT * FROM users WHERE name = ? "
                 f"ORDER BY {self.order} LIMIT {limit}")
        return (con
                .execute(query, (name,))
                .fetchall())
print(Users("id").find(input("Name: ")))
'''


def each_row(change):
    return lambda code: "".join(f"{change(n, row)}\n" for n, row in enumerate(code.splitlines(), 1))


TEXT = "In this chapter we read a table (and see what can go wrong).\n" * 30
COPIES = {
    "session": each_row(lambda n, row: ("... " if row[0] == " " else ">>> ") + row),
    "session with its output": lambda code: COPIES["session"](code) + "Name: Ann\n[('Ann', 3)]\n>>> \n",
    "indented": each_row(lambda n, row: "    " + row),
    "from the middle": lambda code: "            return None\n    # ---\n" + each_row(lambda n, row: "    " + row)(code),
    "session without blanks": each_row(lambda n, row: ("... " if row[0] == " " else ">>>") + row),
    "session of IPython": each_row(lambda n, row: ("   ...: " if row[0] == " " else "In [3]: ") + row),
    "mail": lambda code: f"Ann wrote:\n{each_row(lambda n, row: '> ' + row)(code)}\nwhat is wrong?\n",
    "mail without blanks": each_row(lambda n, row: f">{row}"),
    "bars": each_row(lambda n, row: f"| {row}"),
    "mail with an answer in it": lambda code: "\n\nok\n\n".join(map(COPIES["mail"], code.split("\n    def find")[:1] + [
        "    def find" + part for part in code.split("\n    def find")[1:]])),
    "answer to a mail": each_row(lambda n, row: f">> {row}"),
    "answer to an answer": each_row(lambda n, row: f"> > {row}"),
    "numbers": each_row(lambda n, row: f"{n:2} {row}"),
    "numbers of a page": each_row(lambda n, row: f"{n + 95}\t{row}"),
    "numbers of nl": lambda code: "".join(
        f"{n + 8:3}\t{row}\n\n" for n, row in enumerate(code.splitlines())),
    "numbers of grep": each_row(lambda n, row: f"{n + 90}:{row}"),
    "numbers in a column": each_row(lambda n, row: f"{n:<4}{row}"),
    "numbers with a point": each_row(lambda n, row: f"{n}. {row}"),
    "numbers with a colon": each_row(lambda n, row: f"{n}: {row}"),
    "numbers with a line": each_row(lambda n, row: f"{n:4} | {row}"),
    "numbers with a line, without blanks": each_row(lambda n, row: f"{n}|{row}"),
    "numbers without blanks": each_row(lambda n, row: f"{n}{row}"),
    "numbers in a long text": lambda code: f"{TEXT}{COPIES['numbers'](code)}{TEXT}",
    "numbers of a debugger": each_row(lambda n, row: f"{'---> ' if n == 7 else '     '}{n:2} {row}"),
    "message": lambda code: f"hi, this one fails:\n\n{each_row(lambda n, row: '    ' + row)(code)}\nthanks!\n",
    "Markdown": lambda code: f"Here it is:\n```python\n{code}```\nIt lists the users.\n",
    "one mark of Markdown": lambda code: f"```{code}```",
    "page": lambda code: code.replace("    ", "\xa0\xa0\xa0\xa0"),
    "page with wide blanks": lambda code: code.replace("    ", "\u3000\u3000"),
    "page with characters that nobody sees": lambda code: code.replace("\n", "\u200b\n"),
    "page with its tags": lambda code: f"<pre><code>{code}</code></pre>",
    "page with tags in each row": each_row(lambda n, row: f"{row}<br>"),
    "tabs in some rows": lambda code: code.replace("        ", "\t\t"),
    "tabs of 8 in some rows": lambda code: re.sub(r"(?m)^ {8}", "\t", code),
    "one row": lambda code: code.replace("\n", "\\n"),
    "one row, with blanks": lambda code: code.replace("\n", " \\n "),
    "one row, with tabs": lambda code: code.replace("    ", "\\t").replace("\n", "\\r\\n"),
    "one row of a JSON file": lambda code: json.dumps(code)[1:-1],
    "all the quotes with a backslash": lambda code: code.replace('"', '\\"'),
    "a bracket too many": lambda code: code.replace("fetchall())", "fetchall()))"),
    "a colon too few": lambda code: code.replace("COLUMNS:", "COLUMNS"),
    "a conflict": lambda code: code.replace("        try:", "<<<<<<< HEAD\n=======\n        print(1)\n>>>>>>> new\n        try:"),
    "Python 2": lambda code: code.replace("ValueError:", "ValueError, e:\n            print e"),
}


@pytest.mark.parametrize("copied", COPIES.values(), ids=COPIES)
def test_a_copy_is_read_like_the_original(copied):
    unsafe = PROGRAM.replace("name = ?", "name = '{name}'").replace("(query, (name,))", "(query)")
    for code in (PROGRAM, unsafe):
        with pytest.raises(SyntaxError):
            compile(copied(code), "<copy>", "exec")
    assert found(copied(PROGRAM)) == set()
    rows = copied(unsafe).split("\n")
    line, = (n for n, row in enumerate(rows, 1) if "WHERE name = '" in row)
    assert found(copied(unsafe)) == {("SQL-VALUE-IN-QUERY-001", line)}


def test_code_on_one_row_after_a_comment():
    code = "# users\\n" + PROGRAM.replace("name = ?", "name = '{name}'").replace("\n", "\\n")
    compile(code, "<copy>", "exec")  # (for Python all of it is the comment)
    assert found(code) == {("SQL-VALUE-IN-QUERY-001", 1)}
    assert found("# users\\n" + PROGRAM.replace("\n", "\\n")) == found("# print('\\n')") == set()


# What is not there (yet), or not any more, when somebody is still writing.
CLASS = '''class Users:
    def __init__(self, order):
        if order not in COLUMNS:
            print("there is no", order)
            raise KeyError(order)
        self.order = order

    def close(self):
        if self.con:

# (it may be closed already)
            self.con.close()
        elif (self.name
              and self.name != "users"):
            self.done(
                "closed",
            )
        else:
            raise

    def find(self, name, limit="10"):
        if not name: return []
        if name == "users": return [name]
        """The users with this name.
''' + "\n        ...\n" * 50 + '''
        """
        try:
            limit = int(limit)
        except ValueError:
            limit = 10
        return self.con.execute(
            f"SELECT * FROM users WHERE name = ? ORDER BY {self.order} LIMIT {limit}", (name,))

    def rename(self, name, new):
        self.con.execute(f"UPDATE users SET name = '{new}' WHERE name = ?", (name,))
'''
UPDATE = CLASS.splitlines(keepends=True)[-1]
CHANGES = {
    "a header without a body": ("    def close(self):\n", "    def open(self):\n        if self.con:\n    def close(self):\n"),
    "a header with a comment": ("    def close(self):\n", "    def open(self):  # later: ..\n    def close(self):\n"),
    "try without except": ("        except ValueError:\n            limit = 10\n", ""),
    "except without try": ("        try:\n            limit = int(limit)\n", "        limit = int(limit)\n"),
    "else without if": ("            self.done(\n", "            pass\n        else:\n            self.done(\n"),
    "elif without if": ("        if self.con:\n\n# (it may be closed already)\n            self.con.close()\n", ""),
    "a body without its header": ("        if self.con:\n", ""),
    "a row further to the right": ("        self.order = order\n", "        self.order = order\n            self.name = 1\n"),
    "a row further to the left": ("            raise\n", "            print(1)\n          raise\n"),
    "a bracket that is not closed": ("                \"closed\",\n            )\n", "                \"closed\",\n"),
    "a call that is not finished": ("        self.order = order\n", "        self.order = order\n        self.start(\n"),
    "a condition that is not finished": ("        if self.con:\n", "        if self.con and (self.open or\n                self.busy:\n"),
    "a condition that can't be read": (UPDATE, "        if new in BLOCKED and and new:\n            new = ''\n" + UPDATE),
    "a condition without its colon": (UPDATE, "        if not new\n            new = ''\n" + UPDATE),
    "a call on many rows that is not closed": (
        UPDATE,
        "        self.con.execute(\n\n            'UPDATE users SET name = '\n            f\"'{new}' WHERE name = ?\", (name,)\n"
        "        self.con.commit()\n        self.log(name)\n"
    ),
    "a row that ends twice": (UPDATE, UPDATE.replace("\n", "\\n\n")),
    "try inside try": ("            limit = int(limit)\n", "            try:\n                limit = int(limit)\n"),
    "a text on many rows": ("        try:\n", "        text = \"\nSELECT *\nFROM users\n\"\n        try:\n"),
    "a function that can't be read": ("    def close(self):\n", "    @property\n    de size(self):\n        return 1\n\n    def close(self):\n"),
    "a word": ("        if self.con:\n", "        sel f\n        if self.con:\n"),
    "a format that looks like a comment": ("            raise\n", "            ra ise\n            x = f\"{x:#x}\"\n"),
}


@pytest.mark.parametrize("old, new", CHANGES.values(), ids=CHANGES)
def test_code_that_somebody_is_writing(old, new):
    code = CLASS.replace(old, new, 1)
    assert code != CLASS
    with pytest.raises(SyntaxError):
        compile(code, "<unfinished>", "exec")
    for text in (CLASS, code):
        line = text[:text.index("'{new}'")].count("\n") + 1
        assert found(text) == {("SQL-VALUE-IN-QUERY-001", line)}


@pytest.mark.parametrize("files", ["json/*.py", "sqlite3/*.py", "t*.py"])
def test_what_is_right_in_a_broken_file(files):
    """One row that can't be read changes nothing in the others: seen on the modules of Python itself."""
    def texts(code, above=0):  # (not `...`, nor the docstrings: examples lose their prompts)
        return Counter((t, line - above) for t, _, line in _statements(code) if t[0] not in "«.")

    for file in Path(json.__file__).parent.parent.glob(files):
        code = file.read_text(encoding="utf-8", errors="replace")
        code = re.sub(r"[ \t]+(?=\n)", "", code)
        assert not texts(code) - texts(f"{code}\nfoo bar\n"), file
        assert not texts(code) - texts(f"foo bar\n{code}", 1), file


def test_code_that_ends_too_early():
    rows = CLASS.splitlines(keepends=True)
    for end in range(1, len(rows)):
        assert found("".join(rows[:end])) == set()
    rows = CLASS.replace("name = ?", "name = '{name}'", 1).splitlines(keepends=True)
    line, = (n for n, row in enumerate(rows, 1) if "name = '{name}'" in row)
    for end in range(line, len(rows)):
        assert found("".join(rows[:end])) == {("SQL-VALUE-IN-QUERY-001", line)}


@pytest.mark.parametrize("code", [
    "%sql SELECT * FROM users WHERE name = :name",
    'TABLE = "users"\n%sql SELECT * FROM {TABLE}',
    'cur.execute("SELECT * FROM users WHERE name = ?", (name,)))',
    'cur.execute(SELECT * FROM users WHERE name = ?", (name,))',
    "columns = {\n    1: 'id',\n    2: 'name',\n}\nfor number, column in columns.items():\n"
    "    cur.execute(f'SELECT * FROM users ORDER BY {column}')\nprint 'done'",
    "if name not in NAMES:\n\n# it is none of ours\nraise ValueError\nfor row in con.execute(f'SELECT * FROM {name}'):\nprint(row)",
    "def find(name):\n    if name not in NAMES:\n        return []\nTraceback (most recent call last):\n"
    "    return con.execute(f'SELECT * FROM {name}')",
    "def find(name):\n    if name not in NAMES:\n        return []\n...\n    return con.execute(f'SELECT * FROM {name}')",
], ids=["parameter in a notebook", "constant in a notebook", "bracket", "quote", "dict with numbers", "no indentation", "error in the middle",
        "a part left out"])
def test_safe_code_that_somebody_broke(code):
    with pytest.raises(SyntaxError):
        compile(code, "<snippet>", "exec")
    assert found(code) == set()


@pytest.mark.parametrize("row", r"""
cur.execute("SELECT * FROM users WHERE name = '"" + name + "'")
cur.execute(""SELECT * FROM users WHERE name = '" + name + "'")
cur.execute("SELECT * FROM users WHERE name = ' + name + "'")
cur.execute("SELECT * FROM users WHERE name = '%s' % name)
cur.execute("SELECT * FROM users WHERE id = + number)
cur.execute("SELECT * FROM users WHERE name = '" name + "'")
cur.execute("SELECT * FROM users WHERE name = '" + name "'")
cur.execute("SELECT * FROM users WHERE name = '" + str(name) "'")
cur.execute("SELECT * FROM users WHERE name = '%s'" name)
cur.execute"SELECT * FROM users WHERE name = '" + name + "'")
cur.execute("SELECT * FROM users WHERE name = '" + name + "'"  # later: a parameter
cur.execute("SELECT * FROM users WHERE name = '" + name.
cur.execute(["SELECT * FROM users WHERE name = '" + name + "'"))
cur.execute("SELECT * FROM users WHERE name = '" + name].strip() + "'")
cur.execute(f"SELECT * FROM users WHERE name = '{name}' AND city = '{}'")
cur.execute(f"SELECT * FROM users WHERE name = '{name}' AND city = '{
cur.execute(f"SELECT * FROM users WHERE name = '{name'")
cur.execute(f"SELECT * FROM users WHERE name = 'name}'")
cur.execute(f"SELECT * FROM users WHERE name = '{{name}'")
query "SELECT * FROM users WHERE id = " + number
query = "SELECT * FROM users WHERE id = " + number  // why?
query = "SELECT * FROM users WHERE id = " + number...
query = "SELECT * FROM users WHERE id = " + number +
- never use `cur.execute("SELECT * FROM users WHERE name = '" + name + "'")` for this
<p>So <code>cur.execute("SELECT * FROM users WHERE name = '" + name + "'")</code> is wrong</p>
app.py:12:    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
print cur.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()
""".strip().splitlines())
def test_a_broken_row_with_a_query(row):
    code = f"def find(cur, name, number):\n    {row}\n    return cur.fetchall()\n"
    with pytest.raises(SyntaxError):
        compile(code, "<snippet>", "exec")
    assert {line for _, line in found(code)} == {2}
    assert {line for _, line in found("def other(): pass\n" * 200 + code)} == {202}


@pytest.mark.parametrize("row", [
    'cur.execute(f"SELECT * FROM users WHERE name = \'{data["name"]}\'")',
    'cur.execute(f"SELECT * FROM users WHERE name = \'{name.strip("\\n")}\'")',
])
def test_the_same_quotes_in_a_string(row):  # only Python 3.12 can read it
    assert {line for _, line in found(f"def find(cur, data, name):\n    {row}\n")} == {2}


@pytest.mark.parametrize("row", """
cur.execute("SELECT * FROM users WHERE name = ?, (name,))
cur.execute("SELECT * FROM users WHERE name = ?"", (name,))
cur.execute("SELECT * FROM users WHERE name = ?" name)
cur.execute("SELECT * FROM users WHERE name = %s" name)
cur.execute("SELECT * FROM users WHERE name = ?", (name,))  // why?
cur.execute("SELECT * FROM users WHERE name = ?", (name,)...
cur.execute("SELECT * FROM users WHERE id = " + str(int(number)))) # that's it
cur.execute(f"SELECT * FROM users WHERE id = {int(number}")
print "INSERT INTO users (name) VALUES ('%s')" % name
print >>log, "INSERT INTO users (name) VALUES ('%s')" % name; x = = 1
if name: print "INSERT INTO users (name) VALUES ('%s')" % name, "is not allowed"
cur.execute("SELECT * FROM users WHERE id = " + str(int(number]))
cur.execute("SELECT * FROM users WHERE id = " + str(int([number)))
cur.execute("SELECT * FROM users WHERE id = " + str(int(number)) and
names.append(re.findall(
""".strip().splitlines())
def test_a_broken_row_with_a_safe_query(row):
    code = f"def find(cur, name, number):\n    {row}\n    return cur.fetchall()\n"
    with pytest.raises(SyntaxError):
        compile(code, "<snippet>", "exec")
    assert found(code) == found("def other(): pass\n" * 200 + code) == set()


@pytest.mark.parametrize("code", cases(r'''
## a session, from the middle of a function
...     query = "SELECT * FROM users WHERE name = '%s'" % name  #!
...     cur.execute(query)

## a session of IPython, from the middle of a function
   ...:     cur = con.cursor()
   ...:     cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  #!
   ...:

In [5]: find("Ann")

## a bracket too many after a text on many rows
def find(cur, name):
    cur.execute("""
        SELECT * FROM users WHERE name = '%s'
    """ % name))  #!

def city(cur, name):
    """The city of a user."""
    cur.execute(f"SELECT city FROM users WHERE name = '{name}'")  #!

## a bracket too many after a safe text on many rows
def find(cur, name):
    cur.execute("""
        SELECT * FROM users WHERE name = ?
    """, (name,)))

def city(cur, name):
    cur.execute(f"SELECT city FROM users WHERE name = '{name}'")  #!

## the end of a text on many rows is missing
def find(cur, name):
    cur.execute("""
        SELECT * FROM users WHERE name = ?

def city(cur, name):
    cur.execute(f"SELECT city FROM users WHERE name = '{name}'")  #!

def add(cur, name):
    cur.execute("""
        INSERT INTO users (name) VALUES (?)
    """, (name,))

## a query in a notebook, next to something else
name = input("Name: ")
%sql SELECT * FROM users WHERE name = '{name}'  #!
print name
x = = 1

## a text with one quote on two rows
def find(cur, name):
    cur.execute("SELECT * FROM users
                 WHERE name = '" + name + "'")  #!

## a sum on two rows, without brackets
def find(cur, name, city):
    query = "SELECT * FROM users WHERE name = '" + name +  #!
            "' AND city = '" + city + "'"  #!
    cur.execute(query)

## a sum on two rows, with the sign on the second one
def find(cur, name, city):
    query = "SELECT * FROM users WHERE name = '" + name + "'"  #!
            + " AND city = '" + city + "'"  #!
    cur.execute(query)

## a format on two rows, without brackets
def find(cur, name):
    query = "SELECT * FROM users WHERE name = '{}'"
        .format(name)  #!
    cur.execute(query)

## a row with values on two rows, without brackets
def find(cur, name, city):
    query = "SELECT * FROM users WHERE name = '%s' AND city = '%s'"
            % (name, city)  #!
    cur.execute(query)

## a row that ends with a plus, and the next one
def find(cur, name):
    query = "SELECT * FROM users WHERE name = '" + name +  #!
    cur.execute(query)

## a list with a row that is not finished
def find(cur, name, city):
    conditions = [
        "name = '" + name + "'",  #!
        "city = '" + city +
    ]
    cur.execute("SELECT * FROM users WHERE " + " AND ".join(conditions))

## a list that is never closed
def find(cur, name):
    conditions = [
        "name = '" + name + "'",  #!
    cur.execute("SELECT * FROM users WHERE " + " AND ".join(conditions))

## the first row of a function is not finished
def find(cur, name, city="Rome"
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
    return cur.fetchall()

## the first row of a function, and what comes after it
def find(cur, name x):
    return 1

name = input("Name: ")
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## the first row of a function is not finished, and a text comes after it
class Users:
    def find(self, name:
        """
        The users with this name.
        """
        self.cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## a loop without its plus
for row in cur.execute("SELECT * FROM users WHERE name = '" name + "'"):  #!
    print(row)

## a row that can't be read in a check
def find(cur, name):
    if name in NAMES:
        log(name here)
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
    return cur.fetchall()

## a plus sign is missing at the end of a row
query = ("SELECT * FROM users WHERE city = '" + city  #!
         "' AND active = 1 "
         "AND name = '" + name + "'")  #!

## the same row in two error messages
  File "/app/users.py", line 31, in find
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  #!

During handling of the above exception, another exception occurred:

  File "/app/users.py", line 31, in find
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  #!

## the quotes of an f-string in it
cur.execute(f'SELECT * FROM songs WHERE title = '{title}' AND artist = '{artist}'')  #!

## the quotes of a string in it
cur.execute("SELECT * FROM songs WHERE title = "%s"" % title)  #!

## a row of a function with decorators has a mistake
@app.get("/items/{name}")
@requires("admin")
def item(name: str):
    con = connect() if not con: raise RuntimeError("no database")
    con.execute(f"SELECT * FROM items WHERE name = '{name}'")  #!

## a comma before a format
cur.execute("SELECT * FROM songs WHERE title = '{}'", .format(title))  #!

## a comma before a percent sign
cur.execute("SELECT * FROM songs WHERE title = '%s'", % title)  #!

## a string with other quotes in it
cur.execute("SELECT * FROM users WHERE name = \"" + name + "\"")  #!
print cur.fetchall()

## a comment in a query on many rows
cur.execute("""
    SELECT *
    FROM users  -- all of them
    WHERE name = '%s'
""" % name)  #!
print cur.fetchall()

## a check that can't be read, without its indentation
def find(cur, name):
    if name is wrong:
    raise ValueError(name)
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!

## match with half a case
def show(cur, table):
    if table not in TABLES:
        raise ValueError(table)
    cur.execute(f"SELECT * FROM {table}")

def rows(cur, table):
    cur.execute(f"SELECT * FROM {table}")  #!

def run(command):
    match command:
        case

## a decorator too far to the right
class Users:
    def all(self):
        return self.rows(TABLE, "name")

  @dataclass
class Rows:
    con: Connection

    def rows(self, table, name):
        return self.con.execute(f"SELECT * FROM {table} WHERE name = '{name}'")  #!

## the text of print for Python 2 on many rows
print """
Usage: app.py NAME
"""
name = raw_input("Name: ")
cur.execute("SELECT * FROM users WHERE name = '%s'" % name)  #!

## two commas after a text on many rows
def add(cur, name):
    cur.execute("""
        INSERT INTO users (name)
        VALUES (?)
    """,, (name,))

def find(cur, name):
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  #!
    return cur.fetchall()

## no comma at the end of a row
df = pd.read_sql(
    "SELECT * FROM users WHERE name = '" + name + "'"  #!
    con=engine
)

## no plus in the second row
query = ("SELECT * FROM users WHERE name = '" + name + "'"  #!
         " AND city = '" city + "'")  #!
cur.execute(query)

## the other quote at the end
cur.execute("SELECT * FROM users WHERE name = '" + name + '")  #!
print(cur.fetchall())

## curly quotes in straight ones
name = input("Name: ")
cur.execute("SELECT * FROM users WHERE name = ‘" + name + "’")  #!
print(cur.fetchall()

## a terminal with an error
$ python app.py
Traceback (most recent call last):
  File "/srv/app.py", line 9, in <module>
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  #!
    ~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
sqlite3.OperationalError: no such table: users

## a query in a notebook, on two rows
name = input("Name: ")
%sql SELECT * FROM users \
    WHERE name = '{name}'  #!

## a check that ends too early
def show(cur, column):
    if column not in COLUMNS:
        print("no", column)
print("showing", column)
    cur.execute(f"SELECT {column} FROM users")  #!

## numbers that are not in order
def show(cur, column):
    x = = 1
    y = [
        2: 3
        3: 4
    ]
    cur.execute(f"SELECT {column} FROM users")  #!

## a call on many rows, next to something else
def find(cur, name):
    cur.execute("""
        SELECT * FROM users WHERE name = '%s'
    """ % (
        name,  #!
    ))
print "done"
'''))
def test_unsafe_code_that_somebody_broke(code):
    with pytest.raises(SyntaxError):
        compile(code, "<snippet>", "exec")
    assert {line for _, line in found(code)} == lines_to_report(code)


@pytest.mark.parametrize("code", cases(r'''
## a session, from the middle of a function
...     if order not in COLUMNS:
...         raise ValueError(order)
...     cur.execute(f"SELECT * FROM users WHERE name = ? ORDER BY {order}", (name,))

## the colon of a check
def show(cur, order):
    if order not in COLUMNS
        raise ValueError(order)
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a check with match
def show(cur, order):
    match order:
        case "id" | "name":
            pass
        case _:
            raise KeyError(order)
    cur.execute(f"SELECT * FROM users ORDER BY {order}")
print "done"

## try in a route, and an else without its body
@app.route("/users/<int:user_id>")
def user(user_id):
    try:
        row = con.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchone()
    except sqlite3.Error as error:
        abort(500)
    else:
    finally:
        con.close()

## a conflict in a route
@app.route("/users/<int:user_id>")
def user(user_id):
<<<<<<< HEAD
    con = connect()
=======
    con = connection()
>>>>>>> new
    row = con.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchone()

## the end of a conflict
while True:
    if column in ("names", "city"):
>>>>>>> new
        break
cur.execute(f"SELECT * FROM users ORDER BY {column}")

## a dict with many numbers
COLUMNS = {
    1: 'id',
    2: 'name',
    3: 'city',
    4: 'year',
    5: 'age',
}
cur.execute(f'SELECT * FROM users ORDER BY {COLUMNS[number]}')
print 'done'

## a dict with numbers, and get
COLUMNS = {
    1: 'id',
    2: 'name',
}
cur.execute(f'SELECT * FROM users ORDER BY {COLUMNS.get(number, "id")}')
print 'done'

## a comment in a check that is not closed
def show(cur, order):
    if order not in ("id", "name"  # the columns
        raise ValueError(order)
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a check of Python 2 in one row
def show(cur, name):
    if not name.isalnum(): print "bad name", name; return
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")

## the name of an error of Python 2 is an attribute
def show(self, cur, order):
    try:
        check(order)
    except OSError, self.error:
        raise KeyError, order
    if order not in COLUMNS:
        return None
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

## errors of Python 2
def show(cur, order):
    try:
        check(order)
    except (IOError, OSError), (code, message):
        print code
    except KeyError error:
        print error
    if order not in COLUMNS:
        raise ValueError, "there is no " \
            + order
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a row between two levels
def show(cur, order):
    try:
        if order not in COLUMNS:
            raise ValueError(order)
         cur.execute(f"SELECT * FROM users ORDER BY {order}")
    finally:
        con.close()

## except to the left of its try
def show(cur, order):
    for table in TABLES:
        try:
            if order not in COLUMNS:
                print("no such column")
            else:
                cur.execute(f"SELECT * FROM {table} ORDER BY {order}")
    except sqlite3.Error:
        print("no users")

## a decorator at the end
def show(cur, order):
    if order not in COLUMNS:
        return None
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

class Users:
    @property

@app.route("/users")
@login_required

## a row of a function with decorators has a mistake
@app.get("/items/{item_id}")
@requires(
  "admin",
)
def item(item_id: int, name: str):
    con = connect() if not con: raise RuntimeError("no database")
    con.execute(f"SELECT * FROM items WHERE id = {item_id}")

## a comment of another language after the first row of a loop
for table in ["users", "items"]:  // all of them
    cur.execute(f"DELETE FROM {table}")

## the mark of an error message below a check
def show(cur, order):
    if order not in COLUMNS:
                    ^^^^^^^
        raise ValueError(order)
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

## something is left out in a check
def show(cur, order):
    match order:
        case "id" | "name":
            print(order)
...
        case _:
            raise ValueError(order)
    cur.execute(f"SELECT * FROM users ORDER BY {order}")
...
print "done"

## else without its if
else:
    if order not in COLUMNS:
        print("no such column")
    else:
        cur.execute(f"SELECT * FROM users ORDER BY {order}")

## try without its except
def show(cur, order):
    try:
        if order not in COLUMNS:
            print("no such column")
        else:
            cur.execute(f"SELECT * FROM users ORDER BY {order}")
    cur.close()

## a check in what somebody is still writing
def show(cur, order):
    if order not in COLUMNS:
        print("no such column")
    else:
        cur.execute(f"SELECT * FROM users ORDER BY {order}")
    match order:
        case

## try without its end, and a check with else
def show(cur, order):
    try:
        if order not in COLUMNS:
            print("no such column")
        else:
            cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a return that is not finished
def show(cur, order):
    if order not in COLUMNS:
        return {"error": order, "status":}
    return cur.execute(f"SELECT * FROM users ORDER BY {order}")

## the first row of a class has a mistake
class Users(Base, metaclass=):
    def __init__(self, con, order):
        if order not in COLUMNS:
            raise ValueError(order)
        self.con, self.order = con, order

    def all(self):
        return self.con.execute(f"SELECT * FROM users ORDER BY {self.order}")

## a parameter that is not finished
@app.get("/users")
async def users(
    con: Connection,
    limit: int = Query(20, le=100),
    city
    page: int = Query(1, ge=1),
):
    return await con.fetch(f"SELECT * FROM users LIMIT {limit} OFFSET {page}")

## a new parameter at the end
@app.get("/users")
async def users(
    con: Connection,
    limit: int = Query(20, le=100),
    city: str,
):
    return await con.fetch(f"SELECT * FROM users LIMIT {limit}")

## functions without their bodies
def check(name):
    if name not in TABLES:
        raise ValueError(name)

def show(cur, table):
    check(table)
    cur.execute(f"SELECT * FROM {table}")

def add(cur, name):

def rename(cur, name):

def remove(cur, name):

class Order:

async def orders(cur, name):

def order(cur, name):

def find(cur, name):

## a function that nobody can read
class Users:
    def __init__(self, order):
        if order not in COLUMNS:
            raise ValueError(order)
        self.order = order

    @staticmethod
    def other():
        if x:
      y = 1
    z = 3
          else
        t = (

    def all(self, cur):
        cur.execute(f"SELECT * FROM users ORDER BY {self.order}")

## a dict with an entry that is not finished
COLUMNS = {
    "id": "u.id",
    "name": "u.name",
    "city":
    "year": "u.year",
}
cur.execute(f"SELECT * FROM users u ORDER BY {COLUMNS[order]}")

## a dict with many entries that are not finished
COLUMNS = {
    "id": "u.id",
    "name": "u.name",
    "city": "year": "u.year", 1 2,
    "age" "u.age" a,
    b "u.date" c
    d "u.day" e
    f "u.month" g
}
cur.execute(f"SELECT * FROM users u ORDER BY {COLUMNS.get(order, 'u.id')}")

## a list with a quote too few
COLUMNS = [
    "id",
    "name",
    city",
    "year",
]
for column in COLUMNS + ["country", age", "street"]:
    cur.execute(f"SELECT {column} FROM users")

## numbers right before the code
1def show(cur, order):
2    if order not in COLUMNS:
3        raise ValueError(order)
4    cur.execute("SELECT * FROM users ORDER BY " + order)
5    return cur.fetchall()

## bars before the code
| def show(cur, order):
|     if order not in COLUMNS:
|         raise ValueError(order)
|     cur.execute("SELECT * FROM users ORDER BY " + order)

## one row of an answer in a mail
> number = int(input("User: "))

why int?

> cur.execute(f"SELECT * FROM users WHERE id = {number}")

you can use parameters

## a notebook, and what it printed
In [3]: number = int(input("How many? "))
How many? 5

In [4]: pd.read_sql("SELECT * FROM users LIMIT " + str(number), con)
Out[4]:
   id   name

## a row with a tab between rows with blanks
def show(cur, order):
    if order not in COLUMNS:
        raise ValueError(order)
	cur.execute("SELECT * FROM users ORDER BY " + order)
    return cur.fetchall()

## a tab is eight blanks for Python 2
def show(cur, order, city):
    if order in COLUMNS:
        city = "Rome"
	cur.execute(f"SELECT * FROM users ORDER BY {order}")
    else:
	print "no", city

## numbers at the start of the rows
limits = (
    10 * PAGES,
    20 * PAGES,
)
columns = {
    1: "id",
    2: "name",
}
cur.execute(f"SELECT * FROM users ORDER BY {columns[number]} LIMIT {limits[0]}")
print "users"

## bars at the start of the rows
columns = (
    {"id", "name"}
    | {"city"}
    | {"year"}
)
for column in columns:
    cur.execute(f"SELECT {column} FROM users")
print "done"

## numbers with a wrong bracket
year, month = int(sys.argv][1]), int(sys.argv[2])
cur.execute(f"SELECT * FROM users WHERE year = {year} AND month = {month}")

## what is selected from the middle of its first row
if order not in COLUMNS:
        raise ValueError(order)
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a row at the left in a function
def show(cur, order):
    if order not in COLUMNS:
        raise ValueError(order)
print("order:", order)
print("done")
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a row at the left in a loop
def show(cur):
    while True:
print("Which table?")
        table = input("Table: ")
        if table in TABLES:
            break
    cur.execute(f"SELECT * FROM {table}")

## a check that starts too much to the left
def show(cur, order):
    order = order.lower()
  if order not in COLUMNS:
        raise ValueError(order)
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a check whose body is not further to the right
def show(cur, order):
    if order not in COLUMNS:
    print("there is no", order)
    raise ValueError(order)
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

## no indentation, and two rows in a check
def show(cur, order):
if order not in COLUMNS:
print("there is no", order)
return
cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a check without a bracket
def show(cur, order):
    if order not in ("id", "name":
        raise ValueError(order)
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a check that ends with an error
def show(cur, order):
    if order not in COLUMNS:
        abort(400 "there is no " + order)
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

## a dict without one of its commas
ORDERS = {
    "newest": "created DESC"
    "oldest": "created",
}
cur.execute("SELECT * FROM users ORDER BY " + ORDERS.get(order, "id"))

## the row of an error, above the code
Traceback (most recent call last):
  File "app.py", line 12, in <module>
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
sqlite3.OperationalError: no such table: users

user_id = int(input("User: "))
cur.execute(f"SELECT * FROM users WHERE id = {user_id}")

## a decorator above another one, with tabs
	@app.route("/cities/<int:city_id>")
	@login_required
	def city(city_id):
		con.execute(f"SELECT * FROM cities WHERE id = {city_id}")
print "done"

## a decorator without its function
@app.route("/teams")
print "teams"

@app.route("/cities/<int:city_id>")
def city(city_id):
    con.execute(f"SELECT * FROM cities WHERE id = {city_id}")
'''))
def test_checks_in_code_that_somebody_broke(code):
    with pytest.raises(SyntaxError):
        compile(code, "<snippet>", "exec")
    assert found(code) == set()


@pytest.mark.parametrize("broken", [
    'print "started"', "total =", "def other():\n<<<<<<< HEAD\n    return 1\n=======\n    return 2\n>>>>>>> new",
])
def test_safe_code_next_to_what_does_not_compile(broken):
    """The rest of the file is read as if nothing was wrong."""
    code = r'''
@app.route("/users/<int:user_id>")
def user(user_id):
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")

@app.command()
@click.option("--order", type=click.Choice(["name", "age"]))
def show(order):
    cur.execute(f"SELECT * FROM users ORDER BY {order}")

def sort(cur, column):
    while True:
        for known in COLUMNS:
            if column == known:
                break
        else:
            raise ValueError(column)
        break
    cur.execute(f"SELECT * FROM users ORDER BY {column}")

'''
    assert found(code + broken) == found(broken + "\n" + code) == set()


def test_code_that_has_lost_its_indentation():
    code = r'''
def show(cur, table, column):
if column not in COLUMNS:
raise ValueError(column)
cur.execute(f"SELECT {column} FROM users")
if order not in ORDERS: raise ValueError(order)
cur.execute(f"SELECT * FROM users ORDER BY {order}")
if table not in TABLES:
print("unknown table")
cur.execute(f"SELECT * FROM {table}")  #!
'''
    assert found(code) == {("SQL-NAME-IN-QUERY-001", 10)}


@pytest.mark.parametrize("code", ["", "\n", "(", ")", "x = '", "\\", "if x:", "\0", "f'{", "'''", "#", "def f(:\n  '", "\ufeffx", "é = 'è'"])
def test_code_without_anything_to_read(code):
    assert found(code) == set()


def test_an_error_does_not_stop_the_other_rules(monkeypatch, capsys):
    monkeypatch.setattr("redlyne_engine._tree", lambda source: 1 / 0)
    code = 'cur.execute("SELECT * FROM users WHERE name = \'%s\'" % eval(name))'
    assert {m["rule_id"] for m in scan(code, ALL_RULES)} == {m["rule_id"] for m in scan(code, OLD_RULES)} != set()
    assert "ZeroDivisionError" in capsys.readouterr().err


def test_an_error_in_a_statement_does_not_stop_the_others(monkeypatch, capsys):
    monkeypatch.setattr("redlyne_engine._Reader._class", lambda *_: 1 / 0)
    assert found("class A:\n    a = 1\ncur.execute(\"SELECT * FROM users WHERE id = \" + user_id)") == {("SQL-VALUE-IN-QUERY-001", 3)}
    assert "line 1 not read: ZeroDivisionError" in capsys.readouterr().err


@pytest.mark.parametrize("code", [
    "for key, value in items(data):\n    pass", "if any({key: 1 for key in keys(data)}):\n    pass",
    "class A:\n    def f(self, *a, b=[], **c):\n        self.a[0], *b = a, c = [*a, *b]",
    "a = ''.join(b).split(':')\nfor c in a:\n    c += ';'", "a = [[1, [2, b]], [c, []]]\na[0][1][0] % a[2][3]",
    "'%s %(a)s %*d %' % b\n'%s %s' % (a,)\n'{} {0} {a.b[c]} {' .format()\n'{1}'.format(a)", "a = a\nb = a = b\na[b] = b[a]",
    "lambda: (yield)\n[a for a in a if a for b in a]\nx = lambda x=x: x", "zip = a\nb = dict(zip(b, c))\nd = dict(zip())", "def f(a): return f(f(a))\ndef g(a): return h(a)\ndef h(a): return g(a)\nh(f(a))",
])
def test_code_that_is_hard_to_follow(code, capsys):
    assert found(f'import sqlite3\n{code}\ncur.execute(f"SELECT * FROM users WHERE id = {{user_id}}")')
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("files", ["a*.py", "[t-z]*.py", "asyncio/*.py", "email/*.py", "sqlite3/*.py", "unittest/*.py"])
def test_all_kinds_of_code(files, capsys):
    """The modules of Python itself: nothing in them may stop the analysis."""
    for file in Path(json.__file__).parent.parent.glob(files):
        assert _statements(file.read_text(encoding="utf-8", errors="replace"))
    assert capsys.readouterr().err == ""


# ---------------------------------------------------------------------------
# What the patterns of the rules get
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("code, texts", [
    ("x = f'a {b.c[0]} {d!r:>10}'", ["x = «a {b.c[0]} {d}»"]),
    ("x = 'a' 'b'\ny = x + 'c'", ["x = «ab»", "y = «abc»"]),
    ("x = '''a\n   b'''", ["x = «a b»"]),
    ("x = 'a %s %d %%' % (b, c)", ["x = «a {b} 0 %»"]),
    ("x = '{1} {0} {c}'.format(a, b, c=d)", ["x = «{b} {a} {d}»"]),
    ("x = ', '.join([a, 'b', str(c)])", ["x = «{a}, b, {c}»"]),
    ("x = 'a :b'.replace(':b', c)", ["x = «a {c}»"]),
    ("x = 'a'\nx += b", ["x = «a»", "x += «a{b}»"]),
    ("a = 'b'\na = c(a)", ["a = «b»", "a = c(«b»)"]),
    ("x = '%s %s' % a", ["x = «{a} {a}»"]),
    ("x = '{} {a}'.format(*a, **b)", ["x = «{a} {b}»"]),
    ("x = ' '.join(['a'] + [b] + list(c))", ["x = «a {b} {c}»"]),
    ("a = {'b': 'c', 'd': e}\nx = '%s %s' % (a['b'], a['d'])", ["a = dict", "x = «c {e}»"]),
    ("a = ['b', c]\nx = a[0] + ' ' + a[1] + ' ' + a[d]", ["a = list", "x = «b {c} {c}»", "x = «b {c} b»"]),
    ("x = 'a' + os.path.join(b, 'c')", ["x = «a{b}/c»"]),
    ("x = 'a'.replace('', b)", ["x = «a»"]),
    ("x = 'a %s' % b + 'c'", ["x = «a {b}c»"]),
    ("x = 'a' + b * c", ["x = «a0»"]),
    ("[a, b] = c\nx = 'd' + a", ["[a, b] = c", "x = «d{c}»"]),
    ("a = b or 'c'\nx = 'd ' + a", ["a = «{b}»", "a = «c»", "x = «d {b}»", "x = «d c»"]),
    ("a = c or {'b': 'd'}\nx = 'e ' + a['b']", ["a = c or {«b»: «d»}", "x = «e {c}»", "x = «e d»"]),
    ("a = {'b': 'c'} if d else {'b': e}\nx = '%s' % a['b']", ["a = {«b»: «c»} if d else {«b»: e}", "x = «c»", "x = «{e}»"]),
    ("a = {'b': 'c'}\nx = '%(b)s' % {**a, 'd': e}", ["a = dict", "x = «c»"]),
    ("a = {b: c for b in d}\nx = 'e' + ', '.join(a)", ["a = {{d}: c for b in d}", "x = «e{d}»"]),
    ("a = dict(b=c, d='e')\nx = '%(d)s' % a", ["a = dict(b=c, d=«e»)", "x = «e»"]),
    ("a = dict()\na[b] = 'c'\nx = ', '.join(a)", ["a = dict()", "a[b] = «c»", "x = «{b}»"]),
    ("a = dict(**b)\nx = 'c' + a['d']", ["a = dict(**b)", "x = «c{b}»"]),
    ("class A:\n    c = []\n    def b(self):\n        d = 'e'\n        self.c.extend(['a', d, f])\n    def g(self):\n        x = ', '.join(self.c)",
     ["c = list", "d = «e»", "self.c.extend([«a», «e», f])", "x = «a, e, {f}»"]),
    ("a = list()\na.append('b')\na.extend(['c', d])\nx = ', '.join(a)",
     ["a = list()", "a.append(«b»)", "a.extend([«c», d])", "x = «b, c, {d}»"]),
    ("x = ', '.join(['a', *['b', 'c']])", ["x = «a, b, c»"]),
    ("x = ', '.join(['a', 'b', c][1:])", ["x = «a, b, {c}»"]),
    ("x = '{} {}'.format(*['a', b])", ["x = «a {b}»"]),
    ("x = '{}'.format(('a', b))", ["x = «(a, {b})»"]),
    ("x = '{1}'.format(*a)", ["x = «{a}»"]),
    ("x = 'a{b}'.format(c)", ["x = «a»"]),
    ("x = '{a}'.format(**{'a': 'b', 'c': d})", ["x = «b»"]),
    ("x = a.format(**b)", ["x = «{a} % {b}»"]),
    ("x = ', '.join(['a', b] * c)", ["x = «a, {b}»"]),
    ("x = 'a, ' * b", ["x = «a, »"]),
    ("x = 'a ' + ', '.join(set(b) & {'c', 'd'})", ["x = «a c, d»"]),
    ("a = 1\na += b\nx = f'{a}'", ["a = 1", "a += b", "x = «1»"]),
    ("x = f'{a and b} {a or b}'", ["x = «{b} {a}»", "x = «{b} {b}»"]),
    ("x = f\"{a} '\".replace(\"'\", b)", ["x = «{a.replace(apostrophe,)} {b}»"]),
    ("a = {'b': 'c'}\na.update(d, e='f')\nx = ', '.join(a)", ["a = dict", "a.update(d, e=«f»)", "x = «b, {d}, e»"]),
    ("x = 'a' + next(itertools.cycle(['b', 'c']))", ["x = «ab»", "x = «ac»"]),
    ("@app.get('/')\ndef a(b, c: int):\n    x = f'{b} {c}'", ["x = «{request.args.b} c»"]),
    ("x = ', '.join({'a': b}.values())", ["x = «{b}»"]),
    ("x = ', '.join(c + d for c, d in {'a': b}.items())", ["x = «a{b}»"]),
    ("x = ', '.join(f'{i}{a}' for i, a in enumerate(b))", ["x = «0{b}»"]),
    ("x = ', '.join(f'{a}{b}' for a, b in zip(['c'], d))", ["x = «c{d}»"]),
    ("x = f'{{}} «a» {b}'", ["x = «() \"a\" {b}»"]),
    ("a = request.args.get('b', '')\nf(f'{a}', a)", ["a = request.args.get(«b», «»)", "f(«{request.args.get(b, )}», {request.args.get(b, )})"]),
    ("x = f'{int(a)} {B} {c.D} {len(e):03}'", ["x = «0 B D 0»"]),
    ("if a in B:\n    x = f'{a}'\nelse:\n    x = f'{a}'", ["a in B", "x = «a»", "x = «{a}»"]),
    ("x = 'a' if b else 'c'", ["x = «a»", "x = «c»"]),
    ("f(\n    'a',\n    b=text('c' + d))", ["f(«a», b=text(«c{d}»))"]),
    ("with a(f'{b}') as c:\n    for d in e:\n        pass", ["a(«{b}»)", "e", "pass"]),
    ("def a(b, c='d'):\n    return f'{b} {c}'\nx = 'e ' + a(f)", ["x = «e {f} d»", "return «{b} {c}»"]),
    ("def a(b):\n    if c:\n        return 1\n    return b.strip()\nx = f'{a(b=d)}'", ["x = «{d}»", "x = «1»", "c", "return 1", "return b.strip()"]),
    ("def a(b):\n    return c(b)\nx = f'{a(d)}'", ["x = «{a(d)}»", "return c(b)"]),
    ("def a(b):\n    return c.escape(b) + 'd'\nx = a(e)", ["x = a(«{c.escape(e)}d», e)", "return «{c.escape(b)}d»"]),
    ("def a(b):\n    return a(b)\nx = f'{a(c)}'", ["x = «{a(c)}»", "return a(b)"]),
    ("def a(b):\n    return [b, 'c']\nx = ', '.join(a(*d))\ny = ', '.join(a(d))", ["x = «{d}, c»", "y = «{d}, c»", "return [b, «c»]"]),
    ("def a(b):\n    yield b\nx = f'{a(c)}'", ["x = «{a(c)}»", "yield b"]),
    ("def a(b):\n    return b.replace(\"'\", '')\nx = f'{a(c)}'", ["x = «{c.replace(apostrophe,)}»", "return b.replace(«'», «»)"]),
])
def test_statements_as_the_rules_get_them(code, texts):
    got = {re.sub(r"= [{][^{}]*[}]$", "= dict", re.sub(r"= \[.*\]$", "= list", text)) for text, _, _ in _statements(code)}
    assert sorted(got) == sorted(texts)


def test_a_text_in_many_pieces():
    [(text, _, _)] = _statements("x = 'a'" + " + 'b'" * 500 + " + c")
    assert text == "x = «a" + "b" * 500 + "{c}»"


@pytest.mark.parametrize("size", range(5))
def test_a_long_text_keeps_its_quotes_in_pairs(size):
    """Its middle is left out: what comes after must not look like the inside of a string."""
    values = ", ".join(["'a'"] * 1000)
    code = f'cur.execute("SELECT * FROM {"u" * size} WHERE name IN ({values}) ORDER BY " + column)'
    assert found(code) == {("SQL-NAME-IN-QUERY-001", 1)}


@pytest.mark.parametrize("more", ["x += f\"{}\"", "x = x + f\"{}\"", "x = f\"{{x}}{}\""])
def test_a_query_that_grows(more):
    """Every piece is read with the start of the query and with what comes just before it, not with all of it."""
    rows = [more.format(f" AND a{i} = '{{b{i}}}'") for i in range(300)]
    code = "\n".join(["x = 'SELECT * FROM a WHERE 1 = 1'", *rows, "cur.execute(x)"])
    assert max(len(text) for text, _, line in _statements(code) if line < 302) < 400
    assert found(code) == {("SQL-VALUE-IN-QUERY-001", i + 2) for i in range(300)}


def test_the_start_of_a_query_that_grows():
    rows = "".join(f"x += f\", b{i} = '{{c{i}}}'\"\n" for i in range(20))
    assert found(f"x = f'UPDATE {{a}} SET b = 1'\n{rows}") == {
        ("SQL-NAME-IN-QUERY-001", 1), *(("SQL-VALUE-IN-QUERY-001", i + 2) for i in range(20))
    }


def test_a_long_query_filled_in_the_middle():
    rows = [f" AND b{i} = '{{c{i}}}'" for i in range(20)]
    code = f"x = f\"SELECT * FROM a WHERE 1 = 1{''.join(rows[:10])} AND d = '%s'{''.join(rows[10:])}\"\nx %= e"
    assert found(code) == {("SQL-VALUE-IN-QUERY-001", 1), ("SQL-VALUE-IN-QUERY-001", 2)}


def test_a_query_that_grows_by_many_values_at_once():
    rows = "".join(f"x += f\" AND a{i} = '{{b{i}}}'\"\n" for i in range(60))
    more = "".join(f"    f\" AND c{i} = '{{d{i}}}'\"\n" for i in range(20))
    code = f"x = 'SELECT * FROM a WHERE 1 = 1'\n{rows}x += (\n{more})\n"
    assert found(code) == {("SQL-VALUE-IN-QUERY-001", line) for line in (*range(2, 62), *range(63, 83))}


@pytest.mark.parametrize("count", range(8, 14))
def test_a_query_that_grows_keeps_its_quotes_in_pairs(count):
    rows = "".join(f"x += f\"{{int(a{i})}}, 'a', \"\n" for i in range(count))
    code = f"x = 'SELECT * FROM b WHERE c IN ('\n{rows}x += '1) ORDER BY '\nx += column\n"
    assert found(code) == {("SQL-NAME-IN-QUERY-001", count + 3)}


def test_a_string_that_can_be_many_things():
    """Only some of its texts are followed, those with more values in them first."""
    rows = "".join(f"    if a{i}:\n        x += f' {{b{i}}}'\n" for i in range(20))
    texts = [text for text, _, _ in _statements(f"def f(x):\n    x = 'a'\n{rows}    g(x)") if text.startswith("g(")]
    assert 1 < len(texts) < 10
    assert "g(«a " + " ".join(f"{{b{i}}}" for i in range(20)) + "»)" in texts


# ---------------------------------------------------------------------------
# Rule files
# ---------------------------------------------------------------------------
def test_terms_and_lists_in_a_rule_file(tmp_path):
    def rule(rule_id, **keys):
        return {"id": rule_id, "description": rule_id, "vulnerabilities": "INJC", **keys}

    (tmp_path / "a.json").write_text(json.dumps([
        rule("A", terms={"WORD": ["one", "two"], "ALL_2": "<WORD>(?: <WORD>)*"}, pattern="^<ALL_2>$", pattern_not=["two two"]),
        rule("B", pattern=["<WORD>!", "<word>"], pattern_file="@<WORD>"),
    ]))
    (tmp_path / "b.json").write_text(json.dumps([rule("C", pattern="<WORD>")]))
    rules, errors = load_rules(tmp_path)
    assert errors == ["rule C from b.json: unknown terms: WORD"]  # they are only for the file they are in

    def reported(code):
        return [(m["rule_id"], m["line"]) for m in scan(code, rules)]

    assert reported("one two\none, two\ntwo two") == [("A", 1)]
    assert reported("two!") == []
    assert reported("two!\n<word>\n@one") == [("B", 1), ("B", 2)]  # it is no term
    assert reported("two!\n<word>\n# @one") == []  # a comment is no code


@pytest.mark.parametrize("keys", [
    {"terms": None}, {"terms": ["WORD"]}, {"terms": {"WORD": 1}}, {"terms": {"WORD": "("}, "pattern": "<WORD>"},
    {"pattern_file": 5}, {"pattern_file": "("}, {"scan": "statement"},
], ids=str)
def test_a_wrong_rule_does_not_stop_the_others(tmp_path, keys):
    rule = {"id": "A", "pattern": "a"}
    (tmp_path / "a.json").write_text(json.dumps([{**rule, "id": "WRONG", **keys}, rule]))
    rules, errors = load_rules(tmp_path)
    assert [r.rule_id for r in rules] == ["A"]
    assert len(errors) == 1 and "WRONG" in errors[0] and "a.json" in errors[0]


def test_an_empty_term(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps([{"id": "A", "terms": {"NOTHING": ""}, "pattern": "^a<NOTHING>b$"}]))
    rules, errors = load_rules(tmp_path)
    assert not errors and [m["line"] for m in scan("a\nab", rules)] == [2]


def test_all_the_terms_of_the_rules_exist():
    assert {rule.rule_id for rule in RULES} == {"SQL-VALUE-IN-QUERY-001", "SQL-NAME-IN-QUERY-001", "SQL-QUERY-FROM-INPUT-001"}
    for rule in RULES:
        assert rule.raw.get("terms", {}).keys() == rule.raw.get("notes", {}).keys()
        for regex in (rule.pattern, rule.pattern_not, rule.pattern_file):
            assert not re.search(r"(?<!\?P)<[A-Z_][A-Z0-9_]*>", regex.pattern)


# ---------------------------------------------------------------------------
# From the file to the result
# ---------------------------------------------------------------------------
SEARCH = '''\
def search(cur, name):
    query = "SELECT * FROM users"
    if name:
        query += (
            " WHERE name = "
            f"'{name}'"
        )
    log(name)
    cur.execute(query)
'''


@pytest.mark.parametrize("first, last, line", [
    (1, 9, 6), (4, 7, 6), (6, 6, 6),
    (7, 9, 9), (9, 9, 9),  # the value got in above the selection
    (1, 3, None), (8, 8, None),
])
def test_selected_lines(first, last, line):
    """All the file is read, but only these lines are reported."""
    assert found(SEARCH, first, last) == ({("SQL-VALUE-IN-QUERY-001", line)} if line else set())


def test_a_selection_with_only_the_second_value():
    code = "cur.execute('SELECT * FROM a WHERE b = ' + b\n            + ' AND c = ' + c)"
    assert found(code) == {("SQL-VALUE-IN-QUERY-001", 1), ("SQL-VALUE-IN-QUERY-001", 2)}
    assert found(code, 2, 2) == {("SQL-VALUE-IN-QUERY-001", 2)}


def test_a_value_that_is_used_below():
    code = """name = f"'{first} {last}'"\nage = 5\ncur.execute(f"SELECT * FROM users WHERE name = {name}")\n"""
    assert found(code, 1, 1) == {("SQL-VALUE-IN-QUERY-001", 1)}
    assert found(code, 2, 2) == set()
    rows = code.splitlines(True)
    assert not scan(rows[1], RULES, rows[0], rows[2])  # (the line break belongs to the selection)


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
def test_line_numbers_of_code_that_does_not_compile(newline):
    code = f"print 'users'\n\n{SEARCH}\nprint 'done'".replace("\n", newline)
    assert {(m["rule_id"], m["line"]) for m in scan(code, RULES)} == {("SQL-VALUE-IN-QUERY-001", 8)}
    assert not scan(newline, RULES, f"print 'users'{newline}a = 'b\rc'{newline}", "cur.execute('DROP TABLE ' + table)")


def test_nothing_selected():
    assert scan("", RULES, "import sqlite3\n", "cur.execute('SELECT * FROM a WHERE b = ' + c)\n") == []


@pytest.mark.parametrize("newline", ["\r\n", "\r", "\n\f\n", "\n# \u2028\n", "\n'''\x1c\x85'''\n"])
def test_line_numbers(newline):
    """They are those of Python and of the editors: a form feed or a U+2028 ends no line."""
    code = SEARCH.replace("\n", newline)
    (rule_id, line), = {(m["rule_id"], m["line"]) for m in scan(code, RULES)}
    assert re.split("\r\n|\r|\n", code)[line - 1].strip() == "f\"'{name}'\""


def engine(file: Path, *options: str) -> dict:
    command = [sys.executable, str(ENGINE), str(file), *options]
    result = subprocess.run(command, capture_output=True, encoding="utf-8")
    assert not result.stderr  # nor a warning about the code
    return json.loads(result.stdout)


def test_command_line(tmp_path):
    file = tmp_path / "search.py"
    file.write_text(f"NAME = re.sub('[a||è]\\d', '', name)\n{SEARCH}", encoding="utf-8-sig")
    lines = [m["line"] for m in engine(file, "--lines", "4:10")["matches"] if m["rule_id"] == "SQL-VALUE-IN-QUERY-001"]
    assert lines == [7]
    result = engine(file, "--format", "engine-result", "--lines", "10:10")
    assert result["status"] == "vulnerable" and result["vulnerabilities"] == ["Injection"]
    assert "parameterized query" in result["comments"][0]
    assert result["edit"] is None  # advice only: nobody knows what else uses the query


def test_a_file_that_does_not_compile_on_the_command_line(tmp_path):
    file = tmp_path / "search.py"
    file.write_text(f"print 'users'\ndef add(cur, name\n\n{SEARCH}", encoding="utf-8")
    for options in [(), ("--lines", "9:9"), ("--lines", "4:12")]:
        lines = [m["line"] for m in engine(file, *options)["matches"] if m["rule_id"] == "SQL-VALUE-IN-QUERY-001"]
        assert lines == [9]
    assert engine(file, "--format", "engine-result", "--lines", "1:5")["status"] == "safe"


def test_a_python_that_is_too_old(tmp_path):
    """Python 3.8 has no ast.unparse(). The other rules go on, and somebody has to say it."""
    file = tmp_path / "search.py"
    file.write_text(f"eval(name)\n{SEARCH}", encoding="utf-8")
    run = "import ast, runpy, sys; del ast.unparse, sys.argv[0]; runpy.run_path(sys.argv[0], run_name='__main__')"
    result = subprocess.run([sys.executable, "-c", run, str(ENGINE), str(file)], capture_output=True, encoding="utf-8")
    rules = {m["rule_id"] for m in json.loads(result.stdout)["matches"]}
    assert rules and not rules & {rule.rule_id for rule in RULES}
    assert "use Python 3.10+" in result.stderr


def test_patches_of_other_rules_stay_the_same():
    code = 'import random\ncur.execute(f"UPDATE users SET token = \'{random.choice(words)}\'")\n'
    edits = [to_engine_result(scan(code, rules), code, rules)["edit"] for rules in (OLD_RULES, ALL_RULES)]
    assert edits[0] == edits[1] is not None


# ---------------------------------------------------------------------------
# Large files
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("code", [
    'x = "SELECT * FROM a WHERE b = " + ' + " + ".join(["c"] * 3000),
    "x = [" + "\"SELECT * FROM a WHERE b = '%s'\" % c, " * 3000 + "]",
    'x = "SELECT * FROM a"\n' + 'x += f" WHERE b = {c}"\n' * 3000,
    'x = "SELECT * FROM a"\n' + 'if d:\n    x += f" WHERE b = {c}"\n' * 500,
    'x = """SELECT * FROM a WHERE ' + "b = 'c' AND " * 30000 + '"""',
    "x = f\"SELECT * FROM a WHERE b = '" + "{c}" * 3000 + '"',
    "def f(cur):\n" + "    cur.execute('SELECT * FROM a WHERE b = ' + c)\n" * 3000,
    "cur.execute(" * 90 + "'SELECT * FROM a WHERE b = ' + c" + ")" * 90,
    "cur.execute('" + "select a from b " * 5000 + "' + c)",
    "select a from b '\n" * 3000,
    "\n".join(f"a{i} = b\nif a{i} not in C:\n    raise ValueError" for i in range(3000)),
    "\n".join(f"def f{i}(a, b):\n    c = a + b" for i in range(3000)) + "\n" + "\n".join(f"a{i} = b" for i in range(3000)),
    "a = b" + ".c(d)" * 200,
    "a = b'" + "\\x90" * 3000,
    "a('b') " * 3000,
    "x = 'SELECT a'\n" + "x += ' -- it is a comment\\n'\n" * 3000,
    "class A:\n" + "".join(f"    def f{i}(self, a):\n        self.a{i} = a\n        self.b.append(a)\n" for i in range(3000)),
    "cur.execute(f'UPDATE a SET " + ", ".join(f'b{i}="{{c{i}}}"' for i in range(30)) + " WHERE d={d}')",
    "cur.execute(f'SELECT " + ", ".join("SUM(b BETWEEN {c} AND {d})" for _ in range(30)) + " FROM a')",
    "cur.execute(A % (" + "int(b), " * 30 + "quote(c)))",
    "x = [a]\n" + "x = [x, x]\n" * 10 + "y = f'{x}'\nz = 'a'\n" + "z += z\n" * 30,
    "a0 = b\n" + "".join(f"a{i + 1} = a{i} and a{i}\n" for i in range(30)) + "if a30:\n    c = 1",
    "a = ''\n" + "".join("    " * i + f"for b{i} in c:\n" + "    " * i + f"    a = a + b{i}\n" for i in range(18)),
    "x = '" + "select a, " * 6400 + "'",
    "x = 'INSERT INTO a VALUES '\n" + "x += \"(1, 'Ann', 'Rome', 12.5, 'a text about b that is not short'), \"\n" * 3000,
    "foo(\n" * 5000,
    "foo bar(a b 'c' d e f g h i j k l m n o p q r s t u v w x y z)\n" * 3000,
    "function f(a){var b=a.x;if(b){g(b,\"select\")}else{h(a[0],{k:1})}return b}" * 40,
    "for row in rows:\n" + "".join(f"    d[row[0]][row[1]][\"{i}\"] = row[{i}]\n" for i in range(100)),
    "a = []\nd = {}\n" + "a.append(a)\nd[b] = {**d, c: [d, a]}\nif b:\n    a = [a, a, d]\n" * 30,
    "x = 'SELECT a FROM b WHERE '\n" + ("x += ' c = d and e = f and g = h and'\n" * 30 + "x += f\" a = '{c}' and\"\n") * 30,
], ids=["one long sum", "list", "one variable", "many conditions", "long text", "many values", "many statements",
        "calls in calls", "words", "no code", "many variables", "many functions", "calls in a row", "string with no end",
        "one line", "comments", "class", "double quotes", "between", "numbers", "lists in lists", "conditions of conditions",
        "loops in loops", "select without from", "rows", "open brackets", "rows that are not code",
        "JavaScript", "a dict of dicts", "a list in itself", "rows and values"])
def test_time(code):
    start = time.process_time()
    found("import sqlite3\n" + code)
    assert time.process_time() - start < 30  # the computers of GitHub are slower
