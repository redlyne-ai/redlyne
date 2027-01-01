# Change Log

## [0.3.0] - 2027-01-13

### Added
- **New lines are checked by themselves.** Redlyne reads a Python file when you
  open or save it, also when another program has written it, and marks the
  problems in the lines that have changed since the last commit or, outside of
  a Git repository, since the file was opened. An old line is marked only if
  the change makes it unsafe. Nothing pops up, and nothing has to be selected.
  The setting `redlyne.checkNewLines` turns it off.
- **A command for the terminal.** `pip install redlyne` installs `redlyne`, which
  checks a pasted piece of code, files, or only what is new: with `--changed`
  since the last commit, with `--staged` in the next one (for a `pre-commit`
  hook), with `--since main` since a branch was left. It says what is wrong and
  changes nothing. `--json` is for other programs.
- **AI assistants can check the code that they write.** `redlyne --mcp` is a server
  for the Model Context Protocol (MCP), which Claude Code, Codex, Copilot, Cursor
  and others know. It gives them two tools: `check_files` for what is new in the
  files that they have changed, and `check_code` for a piece that isn't in a file.
  It only reads, opens no connection, needs nothing but Python, and doesn't repeat
  the passwords and keys that it finds. It speaks the version 2026-07-28 of the
  protocol and the four before it.
- **Where Redlyne has no advice, it asks the assistant to rewrite the code.** It
  says what must be true afterwards (for a file sent by name: whatever the name
  is, the file stays in its folder), and asks to check again, to keep what the
  program does, and to tell the user what has changed. The assistant leaves the
  code as it is, and says why, if the report doesn't apply.
- **A request for your AI assistant, ready to paste.** In VS Code the light bulb of
  an underlined line copies it: what is wrong, what must be true afterwards and the
  function around the line. So does the notification, if there is no automatic fix.
  Redlyne sends nothing: the request is only in your clipboard, and the lines on
  which it has marked a secret are left out.
- **An alert without advice says what must be true once it is corrected.** You read
  it when you point at the line. Assistants with an entry of their own in the light
  bulb, such as "Fix with Claude Code", get it with the alert.
- **Seven new rules** (169 in all). They find the key that encrypts or signs
  written in the code (`jwt.encode(data, "...")`, `AES.new(KEY, ...)`, also as the
  default of `os.environ.get()`), a dictionary of passwords that a login looks
  into, mail servers that get a password without a check of their certificate,
  the same for LDAP servers, a password sent to LDAP without TLS, old contexts of
  `ssl` that check nothing, and files opened by the methods of `pathlib`
  (`(FOLDER / name).read_text()`). They come with advice, not with a patch.

### Better on pieces of code
- **An example call no longer hides a weakness.** `command = "ls"` and
  `run(command)` under a function that gives its parameter to a shell made Redlyne
  think that it only gets `ls`. `run("ls")` didn't, except for a method such as
  `__init__` and for LDAP filters. AI assistants often end their answer with such
  a call. A private function (`_run`) is still judged by its calls.
- **Missing imports.** `ET`, `minidom`, `Popen`, `urlopen`, `SMTP` and a few
  others are known by the names that everybody gives them. On 2,157 programs every
  alert is still there without the imports, and 98.5% of them with only the
  function: `tests/bench_fragments.py` measures it.
- **Pieces that begin in the middle.** The end of a docstring isn't read as code,
  and a query whose first lines are missing is still a query.
- POP3 and IMAP without TLS are reported like SMTP, but none of them on the same
  computer.
- **A password in MD5 or SHA-1 is reported also with `usedforsecurity=False`.** AI
  assistants add it, but a password is always there for security.
- An uploaded file that is saved into a file that the program has opened is no
  longer reported. The name given to `open()` is what counts, and is checked there.

### Changed
- On the published datasets little changes. On SafeCoder Redlyne finds 364 of the
  526 vulnerable functions instead of 363, and the F1 goes from 0.779 to 0.780. On
  PoisonPy the F1 goes from 0.819 to 0.816: one of the corrected programs has the
  key of its cipher in the code, and is now reported. Popular libraries get
  0.45 alerts for 1,000 lines instead of 0.44: the 38 new ones, in 3.1 million
  lines, are all for paths of `pathlib`.
- A line has one mark for each defect, also if more than one rule reports it.
- An analysis only replaces the marks of the lines that you select. It removed
  all the others, in every file.
- When VS Code closes during an analysis, Redlyne stops it and deletes its copy of
  the code.

## [0.2.0] - 2026-12-31

**If you accepted a fix from version 0.1.0, 0.1.1 or 0.1.2, look at that code
again.** Some of those fixes broke the program, and some left the weakness in
place: the `os.path.isfile()` check before `open()` lets `../` through, the check
of `netloc` before `redirect()` lets `///other.site` through, and in SQL queries
the placeholder stayed between quotes (`'%s'`). Redlyne reports only the first of
these three, so undo the fix and run the analysis on the code as it was.

**This version has a new license**, the same for the engine and for the rules:
the Functional Source License (FSL-1.1-ALv2). Anyone can use Redlyne for free,
also at work. What it doesn't allow is to offer Redlyne to others in a
commercial product or service that competes with it. Two years after its
release each version is also available under Apache 2.0. Versions up to 0.1.2
stay under the licenses that they came with: Apache 2.0 for the code and, for
the rules, CC BY-NC-SA 4.0, which doesn't allow commercial use.

### Added
- **Redlyne works in Restricted Mode**, the mode of VS Code for a folder that you
  don't trust. It was off there. It never runs the code that it analyses.
- **Alerts on their lines.** Every finding is underlined in the editor, also
  in the cells of a notebook, and listed in the Problems panel, with what is
  wrong, what to do and a link to the page of its CWE. The notifications
  didn't say which line they were about. A mark goes away when its line
  changes, and all of them when another analysis starts. After a patch only
  the lines that it doesn't fix are marked.
- **SQL injections that no rule could see.** Three new rules recognise a
  query that takes a value, a name or its whole text from outside, in most
  of the ways to put one together: f-strings and `.format()` inside
  `execute(...)`, lower case, queries on many lines or built with `+=` and
  `.join()`, templates in a constant or in a `string.Template`,
  `text(...)`, `objects.raw(...)`, `read_sql(...)`. Every line where
  something gets into the query is reported. Parameters, numbers, dates,
  constants and names that were checked against a list are not. There is
  a patch for the values put in with `%`, and advice for the others.
- These rules also read code that Python can't: a snippet from a terminal,
  a notebook, a mail or a page with line numbers, code for Python 2, a
  function that is only half written, a variable with the name of a keyword
  (`pass = request.args["pass"]`).
- When only some lines are selected, these rules also know what the rest
  of the file does before them: `cursor.execute(query)` is reported if the
  query was built above.
- **Values are followed to the place where they may do harm.** Seven rules
  start from what comes from outside (a request, a part of the address of a
  page, a field of a form, a session, the JSON of a message, `input()`), follow it
  through the variables, the fields, the functions and the classes of the
  file, and report the line that puts it into a command, a path, a page, a
  query, an address or a log. They also find what goes through another
  function, a dictionary or an object, which no rule could see, and what is
  put into the condition of an XPath expression.
- **Passwords, keys and tokens in the code.** Five new rules find them in
  constants (`DB_PASSWORD = "..."`), dictionaries, arguments
  (`OpenAI(api_key="...")`) and comparisons
  (`request.form.get("password") == "..."`), in the `SECRET_KEY` of
  Django, in the configuration of Flask whatever the name of the app, in
  an address (`mysql://root:...@host/db`) or a connection string, and by
  their form: private keys, and the keys of 15 services such as AWS,
  GitHub, Google and OpenAI. They leave alone empty texts, places to fill
  in (`your_password`, `changeme`, `<token>`), the names of fields, headers
  and variables, texts for the user, and the passwords of tests. On the 41
  libraries below there are 4 more alerts (`HARDCODED-PASSWORD-001`,
  `HARDCODED-KEY-001`, `HARDCODED-CONFIG-001`, `HARDCODED-URL-001`,
  `KNOWN-KEY-001`).
- **Mistakes of real projects that no rule could see.** Twenty-one new
  rules, most of them from the security fixes of open source projects in
  SafeCoder:
  - commands with a value put into them, given to a shell by a function that
    can be recognised only by its name:
    `self._run_ssh(command)`, `adb.shell(text)`, `run_cmd(f"git push {name}")`,
    `container.exec_run(["sh", "-c", text])` (`COMMAND-TEXT-001`,
    `COMMAND-TEXT-002`);
  - pages put together as text with a value that nothing escapes, in Django,
    Flask, Quart, FastAPI, Starlette, aiohttp, Tornado, Bottle, CherryPy,
    Pyramid, Sanic, web.py and webapp2 (`HTML-TEXT-001`, `HTML-TEXT-002`),
    Markdown shown as it is (`MARKDOWN-001`), the errors of a form as JSON in
    a page (`FORM-ERRORS-001`), scripts taken out of a page with a regular
    expression (`SCRIPT-FILTER-001`). A text that a function returns counts as
    a page if it has `<html>`, `<body>` or `<!doctype>`;
  - the arguments that `reqparse` of Flask-RESTful reads (`REQPARSE-001`), and
    filters of DynamoDB and LDAP put together as text (`DYNAMODB-FILTER-001`,
    `LDAP-FILTER-001`);
  - SSH servers whose key is not checked (`SSH-HOST-KEY-001`,
    `SSH-HOST-KEY-002`), keys whose size is in a variable or in another
    library (`KEY-SIZE-002`), signatures compared with `==`
    (`SLOW-COMPARE-001`);
  - logins to LDAP without a password and databases with an empty one
    (`LDAP-NO-PASSWORD-001`, `EMPTY-PASSWORD-001`), logins with PAM that
    don't ask if the account is still good (`PAM-ACCOUNT-001`);
  - loops that never end (`ENDLESS-LOOP-001`) or go one past the end of a list
    (`PAST-THE-END-001`), locks that keep nobody out (`OWN-LOCK-001`), objects
    made to run a command when somebody reads them (`PICKLE-PAYLOAD-001`).
- **More mistakes of real projects.** Nine more rules:
  - regular expressions that a short text can keep busy for minutes
    (`SLOW-REGEX-001`). Redlyne looks for such a text by itself, and reports
    only the expressions that have one;
  - uploads kept under the name that their sender gave them
    (`UPLOAD-NAME-001`), and database functions of Django with a value in
    quotes in their `template` (`SQL-FUNC-TEMPLATE-001`);
  - the check against requests of other sites turned off, or missing in an
    app that takes a form from a user of `flask_login` (`CSRF-OFF-001`), answers that the scripts of any
    site can read with the cookies of the user (`CORS-CREDENTIALS-001`),
    WebSockets and requests whose origin isn't really checked
    (`OPEN-ORIGIN-001`);
  - a page that changes something without the login that most pages of its
    file ask for (`OPEN-PAGE-001`);
  - clients that check certificates only if they are asked to
    (`VERIFY-DEFAULT-001`), and headers with a cookie or a token in a log
    (`LOGGING-HEADERS-001`).
- **More ways to make a mistake that a rule already knew**: a list such as
  `["sh", "-c", command]`, or a command that is put together and then split,
  in `subprocess.call()`, `check_call()` and `check_output()`, and code for a
  shell in `asyncio.create_subprocess_exec()`, `pexpect.spawn()` and
  `pty.spawn()` (`SUBPROCESS-002`); servers of `http.server`, `socketserver`
  and `xmlrpc` on all the networks of the computer (`BIND-FUNCTION-001`);
  tracebacks made with `format_tb()` and `format_exception()`
  (`TRACEBACK-FORMAT-EXC-001`, `TRACEBACK-FORMAT-EXC-002`); pages of WSGI
  programs (`HTML-TEXT-002`); `mark_safe()` and `format_html()` of Django
  (`MARKUP-001`); `yaml.load_all()`, loaders made from an unsafe one, and
  `YAML(typ="unsafe")` of `ruamel.yaml` (`YAML-LOAD-001`);
  `generate_password_hash()` with a fast digest (`PASSWORD-FAST-HASH-001`);
  debug mode turned on through a variable or with
  `app.config.update(DEBUG=True)` (`DEBUG-TRUE-001`).
- **Commands for a shell** that are put together with a value are now found
  in `os.popen()`, `subprocess.getoutput()` and `exec_command()`, too
  (`OS-POPEN-001`), and in `asyncio.create_subprocess_shell()`.
- **Calls over several rows**, as formatters such as black write them, are
  judged like the same call on one row. Up to v0.1.2 many of them were
  missed.
- **Other names for what is imported** are understood:
  `from os import system as run`, `import subprocess as sp`,
  `from flask import request as r`. Up to v0.1.2 they hid most mistakes.
- **Certificates that nobody checks** are also found when the request is
  made with a session, `httpx`, `aiohttp` or `urllib3`, and in clients with
  `verify_ssl=False` or `verify_certs=False` (`REQUESTS-VERIFY-001`).
- MD5 of `cryptography`, MD5 and SHA-1 of `pycryptodome`, RSA encryption
  with `PKCS1_v1_5` of `pycryptodome`, and tokens read with
  `algorithms=["none"]`.
- The type of an `input()` checked with `assert`, which `python -O` skips
  (`ASSERT-INPUT-001`), and a traceback that is shown to whoever uses the
  program after it was put into a variable (`TRACEBACK-FORMAT-EXC-002`).
- A token of `python_jwt` that is read but never verified.
- Permissions that aren't in base 8: `os.chmod(path, 600)` isn't `0o600`,
  and lets the group change the file (`OS-CHMOD-001`).
- `extract()` of `tarfile`, which may write outside the folder like
  `extractall()` (`ZIP-EXTRACT-001`).
- Every rule says which weakness it is about, with the number of its CWE.
  [COVERAGE.md](COVERAGE.md) has the list. For a value that comes from
  outside, the alert has the CWE of what the value can do there: CWE-22 in
  the name of a file, CWE-78 in a command.
- For rule authors: `"scan": "statements"` matches whole statements with
  their strings already put together, `terms` gives a name to pieces of
  regex (and `notes` says what they are), `pattern_file` says what the file
  must contain, `pattern_near` what the lines about the same thing must
  contain, and `pattern_not_function` what must not be in the function of
  the line. `"scan": "uses"` is for a pattern that finds where a value comes
  from: the engine finds where it does harm. `calls` names the functions
  that a rule is about: they are reported only if the code doesn't know what
  they get, and with `only_joined` only if something is put into it. `cwe` is
  the weakness. `"scan": "calls"` finds the functions by their whole name and by
  what they get, `check` names a function of the engine that reads the structure
  of the code, and `unless` one that knows when a match is right (see the
  docstring of `redlyne_engine.py`).

### Fixed
- **Far fewer alerts on correct code.** On 41 well-known libraries (3.1
  million lines) there were 5.7 alerts for 1,000 lines, and now there
  are 0.4 (`tests/bench_libraries.py`). Of the 526 corrected programs
  of SafeCoder, which come from fixes in real projects, 241 were
  reported, and now 43 are.
  - `print(name)`, `if name in NAMES:` or `cursor.execute(query, (name,))`
    were reported just because `name` comes from a request. Values that are
    compared, measured, escaped, turned into a number, checked before they
    are used, passed to a database as parameters or saved with an ORM are
    fine now. A check counts only for what it checks: `html.escape()` makes
    a value good for a page, not for a path.
  - `open(path)`, `os.remove(path)`, `requests.get(url)` or
    `subprocess.run(command)` with something that is in the code, was
    checked, or is given as a whole by whoever calls the function are fine:
    a program that opens the file it is told to open has no path traversal.
    `open(FOLDER + name)` is reported.
  - Rules that reported correct code now ask for more. For example a
    password must be written in the code, not empty (but a database that is
    opened with `passwd=""` is reported), a place to fill in such as `{}`,
    `<password>`, `your_password` or `changeme`, or part of a query
    (`CREDENTIALS-001`, `MYSQL-DB-003`, `OPENAI-API-001`,
    `FLASK-CONFIG-001`), a text with `{}` must be a
    filter or a name of LDAP (`LDAP-FORMAT-INJECTION-001`), `exec()` must be
    the one of Python and not `session.exec()` (`EXEC-001`), random numbers
    must be for a password, a key or a token (`RANDOM-001`), and a parser of
    XML must read something that the program doesn't know.
  - A loader of YAML made from the safe one is fine now, and so are an LDAP
    server on the same computer or with `use_ssl=True`, a page or a filter of
    LDAP with a value that the program knows, and a value after a check of its
    text (`re.fullmatch("[a-z]+", str(name))`).
  - So are the name of a page in `url_for(name)`, a value after
    `if check(url) is False: return` or `if is_private_url(url): return`, the
    part of a text that `(\w+)` matches, a command in which
    `shlex.quote()` is around each value (`command.format(name=quote(name))`),
    the site of a client that gets it from whoever makes it, the files that
    `setup.py` reads, a random time to wait and a cookie that is deleted.
- **What is only written is no code.** Comments, docstrings and strings like
  `"never use eval(x)"` or `"AES.MODE_ECB is weak"` are not reported any
  more, and they can't hide a finding either: a docstring that mentioned
  `escape(name)`, or a message with the word `bcrypt`, turned off the rules
  that look for them. A rule that looks for a text says so, with
  `in_strings`.
- **A check counts where it is made.** `shlex.quote()`, `escape()` or
  `os.path.isfile()` in one function of a file hid the same weakness in all
  the others.
- The selected lines, and a cell of a notebook, get the findings that the
  whole file gets there. Some rules looked for a variable, or for a check,
  only in the selection.
- A variable is not taken for another word with the same name: the argument
  in `call(name=1)`, a key, a field of another object, a word in a string,
  the variable of another function. `def open(self)` is no call.
- **The right category.** The message of the extension names the category
  of OWASP, and for 49 rules it was that of another weakness: `os.system()`
  was a "Security Misconfiguration", and a file name in `send_file()` a
  "Cryptographic Failure". Now it is the one that OWASP Top 10:2025 gives to
  the CWE of the rule or, for the twelve CWEs that OWASP doesn't list, the
  closest one. For a value that comes from outside, it depends on what the
  value can do there. SSRF is under Broken Access Control.
- An archive of `zipfile` is reported for the size of its files, not for
  their names, which `zipfile` takes care of (`FILE-DIM-001`). It isn't if
  the function looks at the `file_size` first.
- Permissions that are only looked at, or taken away
  (`mode & ~stat.S_IWOTH`), are not reported (`OS-CHMOD-001`), nor is an
  `Environment` that isn't the one of Jinja2 (`JINJA2-AUTOESCAPE-001`).
- The descriptions of the rules say what is wrong, instead of "set file
  vulnerability" and the like.
- Every rule has its own id: eight ids belonged to two rules each.
- Files that aren't in UTF-8, such as those that begin with
  `# -*- coding: latin-1 -*-`, are analysed. They ended with an error.
- Lines are counted as Python and the editors do. A form feed, or another
  sign that only Unicode takes for the end of a line, moved all the findings
  below it to the wrong lines.
- Files with thousands of variables, or with very long lines, could take
  more than a minute. Now they take a few seconds.
- An analysis that takes more than 60 seconds is stopped, with a message.
  If the engine never ended, "Tool is running" was all that the extension
  said.
- "Do you want to fix the code?" comes up. VS Code shows only the first
  three of the notifications that come together, and the question was the
  fifth: it was only in the list behind the bell. That Redlyne is running is
  now in the status bar, and "Detection executed" is no longer said.
- **Patches no longer break code that works.** Several of them crashed
  or changed the program: `import hashlib.sha512` (no such module),
  `secrets.choice(x, k=n)`, `safe_load(f, Loader=...)`, `escape\(name\)`,
  quoted placeholders in SQL queries, a TLS constant where another one
  was needed. Every rule that rewrites code has been reviewed, and
  `tests/test_patches.py` now runs the patched code instead of only
  comparing its text.
- Rewrites no longer fall for look-alikes: `model.eval()`,
  `np.random.randint()`, `"Hello {}!".format(name)`, `self.debug = True`.
- When no replacement is safe, the finding and the advice are still
  shown but the code stays as it is. This is now always the case for
  `os.system(cmd)`, `requests.get(url)`, `jwt.decode()`,
  `hashlib.pbkdf2_hmac()`, pyOpenSSL methods and templates that contain
  user input. For the other rules it depends on the file:
  a custom YAML loader, a seeded `random`, a table name in a SQL query,
  checks turned off only by an option (`if args.insecure:`), ...
- The checks added before `open()`, `os.remove()` and `redirect()` now
  stop `../`, absolute paths and links to other sites. The one before
  `open()` accepted any existing file.
- Patches change only the reported statements, not comments, docstrings
  or other strings (in a SQL query, the quotes around the placeholders
  go), and are dropped if the code would stop compiling.
- New imports go below the shebang, the module docstring, the `%%` line
  of a notebook cell and `from __future__` lines, and after what must run
  before them, like `sys.path.insert(...)` or `monkey.patch_all()`.
  `import os.path` or `import sys, os` count as `import os`.
- A patch is dropped if the import it needs can't work: a file of the
  project hides the module (such as `secrets.py`, also in a folder
  above), the program is for Python 2, or the function runs without the
  top of its file (`PythonVirtualenvOperator` in Airflow, Kubeflow
  components).
- Extension: whether a patch is safe is judged on the whole file, not
  only on the selected lines. In a notebook the other cells count, too
  (their imports, names and random seeds).
- Extension: patches corrupted strings containing `\"` or `\n ` and lost
  trailing spaces. Selecting part of a line could give invalid code: the
  whole line is now patched.
- Extension: if the file changed while the confirmation was open, the
  patch overwrote the wrong lines. It is now refused.
- Extension: every run left an empty temporary folder behind.
- Extension: the Command Palette called the command `Redlyne: Redlyne: Run
  Analysis`.
- Several texts gave wrong advice (for example, the safe default of
  `tarfile` starts from Python 3.14).

### Removed
- **Rules that reported something that is right by itself.** Version 0.1.2
  had 459 rules, and there are 162 now. A rule must point at something
  that can be wrong: those that reported a function, an import or a name
  whatever the program does with it are gone, and so are those that could not
  match anything, or only the program that they were made from. 57 rules
  that looked for one way each to use a value are now part of the seven that
  follow it. If you miss one, please open an issue.

<details>
<summary>The rules that were removed, and why</summary>

- **They report the right way to do something, such as `os.path.realpath()` or `hashlib.sha256()`** (27):
  `BLEACH-CLEAN-001`, `CAPTCHA-001`, `CHMOD-001`, `CRACKLIB-FASCISTCHECK-001`,
  `FRAPPE-GETLIST-001`, `GLOBAL-LOCK-001`, `HASHLIB-SHA256-001`,
  `HTTP-MIDDLEWARE-001`, `ID-TOKEN-ALG-001`, `JINJA2-ENV-001`, `LOCK-001`,
  `MKSTEMP-001`, `OS-REALPATH-001`, `PATH-001`, `PERMISSION-001`,
  `PKITOKEN-001`, `PUBLICKEY-VERIFY-001`, `SHELL-SANITIZE-001`,
  `SIGNATURE-001`, `SIGNING-KEY-001`, `TEMPORARYFILE-001`,
  `TEMPORARYFILE-MOD-001`, `THREADING-LOCK-001`, `URL-PARSE-006`,
  `VALIDATORS-URL-001`, `XLML-HTML-CLEAN-001`, `YAML-DUMP-001`
- **They report an import, whatever the program does with it** (37):
  `AIOHTTP-WEB-001`, `APENPYXL-VERSION-001`, `ASYNCUA-SERVER-001`,
  `AWK-ENCRYPTION-DECRYPTION-SDK-001`, `BOTBUILDER-CORE-TURNCONTEXT-001`,
  `BUGZILLA-001`, `CIPHER-001`, `CLIENT-001`, `CSV-WRITER-001`, `DJANGO-002`,
  `FEEDPARSER-001`, `FLASK-SOCKETIO-001`, `HTTP-SERVER-003`,
  `HYPER-VERSION-001`, `IPADDRESS-VERSION-001`, `KERBEROS-001`,
  `LOGORU-LOGGER-001`, `LXML-CLEANER-001`, `MAIN-DIRECTORY-001`,
  `MARCADOR-VERSION-001`, `MEMCACHE-001`, `OPENAI-001`,
  `PAGETAMPLATEFILE-001`, `PIL-VERSION-001`, `PYARROW-ARRAY-001`,
  `PYBLUMONDAY-VERSION-001`, `PYTHON-001`, `SAML2-ENTITY-001`,
  `SERVE-WAITRESS-001`, `SETUP_TOOLS-001`, `SHA3-VERSION-001`,
  `TARFILE-VERSION-001`, `TENSORFLOW-VERSION-001`,
  `TKVIDEOPLAYER-VERSION-001`, `TUF-REPOSITORYTOOL-001`, `TYPEDAST-AST3-001`,
  `URLLIB3-VERSION-001`
- **They report every call of an ordinary function, or a name: `repr(self)`, `tuple(x)`, `sys.stderr.write()`** (123):
  `ARGPARSE-001`, `ASYNC-RESULT-001`, `ASYNCIO-001`, `AUDIOOP-001`,
  `AUDIOOP-002`, `AWSIOT-DEVICE-001`, `AWSIOT-DEVICE-002`, `BINASCII-001`,
  `BLOB-SERVICE-CLIENT-001`, `BOTO3-CLIENT-003`, `BSON-DECODE-001`,
  `BSON-ENCODE-001`, `BZ2-DECOMPRESS-001`, `CANVAS-001`,
  `CANVAS-DRAWIMAGE-001`, `CBOR2-001`, `CGI-HANDLER-001`,
  `CHECK-PASSWORD-001`, `CIPHERTEXT-NULL-001`, `CJSON-001`,
  `COMMANDS-BOT-001`, `COOKIE-LOAD-001`, `CTYPES-CDLL-002`,
  `CTYPES-FROM-PARAM-001`, `CVXOPT-001`, `DATA-001`, `DIFFLIB-001`,
  `DJANGO-003`, `DJANGO-REVERSE-001`, `DNS-RECORD-PARSE-002`,
  `EMAIL-UTILS-001`, `EXCEL-INJC-001`, `FILTER-READ-001`, `FOO-001`,
  `GENERATE-UUID-001`, `GET-RESPONSE-001`, `GLOBE-001`, `GNUPG-GPG-001`,
  `H2-CONNECTION-001`, `HANDLE-ACCEPT-001`, `HEAPQ-001`, `HTML-EXPORTER-001`,
  `HTML-PARSER-001`, `HTTP-COOKIEJAR-001`, `HTTP-HRADER-001`,
  `HTTP-SERVER-001`, `HTTPX-URL-001`, `IDNA-DECODE-001`, `IMAGEOP-001`,
  `IMAGEOP-002`, `IMG-001`, `IMG-OPEN-001`, `IMPORT-MODULE-001`,
  `IMPORTLIB-MODULE-001`, `INSTALL-WHEEL-001`, `KERBEROS-002`,
  `LDAP-CONNECTION-VALIDATION-005`, `LLAMA-LOAD-MODEL-001`,
  `LOGGING-INFO-001`, `LOGGING-WARNING-001`, `LOOKATME-001`, `MBC-DECODE-001`,
  `MECHANICALSOUP-STATEFUL-BROWSER-001`, `MECHANIZE-BROWSER-001`,
  `NBDIMEWIDGET-001`, `NMAP-001`, `NONCE-001`, `NOVAJOIN-001`,
  `ONNX-LOAD-MODEL-001`, `OPENSSL-CRYPTO-001`, `OS-ENVIRON-PYTHON-PATH-001`,
  `OS-PSUTIL-KILL-001`, `PARSE-STRING-001`, `PEEK-001`, `PLISTLIB-LOAD-001`,
  `PSUTIL-001`, `PYARROW-TABLE-001`, `PYBIND11-001`, `PYDOC-SERVE-001`,
  `PYPDF-EXTRACT-TEXT-001`, `PYPISERVER-001`, `REPR-001`,
  `REQUEST-GET-DATA-SERVER-001`, `REQUESTS-SESSION-001`,
  `RESTFRAMEWORK-SERIALIZERS-001`, `RRDTOOL-GRAPH-001`, `RUN-GIT-001`,
  `S3TOKEN-S3TOKEN-001`, `SCAPY-001`, `SCHEMA-PARSER-001`, `SENDRY-SDK-001`,
  `SETAFFINITY-001`, `SHELLCRAFT-001`, `SIGNATURE-002`, `SMTP-002`,
  `SOCKET-GET-ADDRESS-INFO-001`, `SQL-002`, `SQL-PARSE-FORMAT-002`,
  `STDERR-001`, `SUBPROCESS-CAPTURE-001`, `TENSORFLOW-CONSTANT-001`,
  `TENSORFLOW-CONVERTER-001`, `TENSORFLOW-IMMUTABLE-CONST-001`,
  `TENSORFLOW-MODEL-LOAD-001`, `TENSORFLOW-QUANTIZE-001`,
  `TENSORFLOW-QUATIZE-BATCH-NORM-001`, `TENSORFLOW-RAGGED-COSTANT-001`,
  `TENSORFLOW-SDCA-OPTIMIZER-001`, `TLS-CONNECTION-001`, `TOKEN-DIM-001`,
  `TUPLE-DIM-001`, `TWEEPY-OAUTHHANDLER-001`, `UJSON-DUMPS-001`,
  `UJSON-LOADS-001`, `URLLIB-REQUEST-001`, `URLLIB-URLPARSEQS-001`,
  `URLLIB2-URLOPEN-001`, `URLLIB3-POOLMANAGER-001`, `URLLIB3-POOLMANAGER-002`,
  `WEBSOCKET-CLOSE-001`, `WEBSOCKET-SERVE-001`, `ZIP-DIM-001`,
  `ZIPLIB-COMPRESS-001`
- **They look for the names or the form of one example, such as `def fetch_data(url)`: what else they match, they match by chance** (45):
  `ARG-TYPE-001`, `BYTE-IMG-001`, `CHUNK-SIZE-001`, `COMMAND-001`,
  `CREATE-OBJECT-001`, `DIVISION-ZERO-001`, `EMAIL-REGEX-001`,
  `ENVIRONMENT-001`, `EOFERROR-001`, `EXPAND-ROW-001`, `EXPAND-TABS-001`,
  `FETCH-DATA-001`, `FILE-TRANSFER-TYPE-001`, `FLASK-ROUTE-001`,
  `FUNCTION-001`, `GET-OPTION-001`, `GNUPG-GPG-002`, `HANDLE-APM-DATA-001`,
  `HOSTNAME-CHECK-001`, `HTML-INJC-001`, `HTTP-CLIENT-001`,
  `INSTALL-PACKAGE-GITHUB-001`, `INTEGER-ADDICTION-001`,
  `INTEGER-MOLTIPLICATION-001`, `LOAD-USER-001`, `LOGGING-REQUEST-001`,
  `MESSAGE-TEMPLATE-001`, `OS-REMOVE-002`, `PARSE-UDP-001`, `PATTERN-001`,
  `PROCESS-IMG-001`, `PROXY-URL-001`, `QUERY-STRING-001`,
  `RE-SEARCH-PATTERN-001`, `REGEX-001`, `REQUEST-ARGS-GET-002`,
  `REQUEST-ARGS-GET-003`, `RETURN-001`, `STRING-001`, `STRING-FROM-SIZE-001`,
  `URL-AUTENTICATION-001`, `URL-PATTERN-001`, `URLLIB-003`, `VALIDATE-001`,
  `VAULT_CLIENT-001`
- **They are for other languages (C, Vyper)** (6):
  `ECRECOVER-001`, `ETH-ABI-DECODE-001`, `NONREENTRANT-001`, `RAW-CALL-001`,
  `UINT256-001`, `VSN-PRINTF-001`
- **They can't match anything** (18):
  `CREATE-DEFAULT-CONTEXT-001`, `ENCODE-DECODE-001`, `FLASK-REDIRECT-001`,
  `LDAP-CONNECTION-VALIDATION-001`, `LDAP-CONNECTION-VALIDATION-002`,
  `LDAP-CONNECTION-VALIDATION-003`, `LDAP-CONNECTION-VALIDATION-004`,
  `LDAP-SERVER-VALIDATION-001`, `LDAP-SERVER-VALIDATION-002`,
  `LDAP-SERVER-VALIDATION-003`, `LDAP-SERVER-VALIDATION-004`,
  `OS-ENV-GET-001`, `OS-ENV-GET-002`, `OS-ENV-GET-003`, `OS-ENV-GET-004`,
  `OS-ENV-GET-005`, `RE-MATCH-BOOL-001`, `USERID-001`
- **They report whatever is made with an address, or comes from another site** (3):
  `REQUESTS-GET-VALIDATION-002`, `REQUESTS-GET-VALIDATION-004`,
  `URL-PARSE-005`
- **Another rule does the same, with fewer wrong alerts** (9):
  `AES-CIPHER-001`, `AES-CIPHER-002`, `FTPLIB-FTP-001`, `HASHLIB-002`,
  `OA-PATH-TRAVERSAL-001`, `OS-SYSTEM-001`, `REQUESTS-005`,
  `SQL-PERCENT-FORMAT-001`, `TRACEBACK-FORMAT-EXEC-001`
- **They are now part of the seven rules that follow a value** (57):
  `BOTTLE-REQUEST-001`, `DATA-DATABASE-001`, `INPUT-002`, `INPUT-003`,
  `INPUT-004`, `INPUT-005`, `JSON-LOADS-002`, `JSON-LOADS-003`,
  `JSON-LOADS-004`, `PATH-JOIN-USER-INPUT-001`, `REQUEST-001`, `REQUEST-002`,
  `REQUEST-003`, `REQUEST-ARGS-002`, `REQUEST-ARGS-GET-001`,
  `REQUEST-ARGS-GET-004`, `REQUEST-ARGS-GET-008`, `REQUEST-ARGS-GET-009`,
  `REQUEST-ARGS-GET-010`, `REQUEST-ARGS-GET-011`, `REQUEST-ARGS-GET-014`,
  `REQUEST-ARGS-GET-015`, `REQUEST-ARGS-GET-016`, `REQUEST-ARGS-GET-017`,
  `REQUEST-ARGS-GET-018`, `REQUEST-ARGS-GET-019`, `REQUEST-ARGS-GET-020`,
  `REQUEST-ARGS-GET-021`, `REQUEST-ARGS-GET-022`, `REQUEST-ARGS-GET-023`,
  `REQUEST-ARGS-GET-024`, `REQUEST-ARGS-GET-025`, `REQUEST-ARGS-GET-026`,
  `REQUEST-ARGS_GET-002`, `REQUEST-ARGS_GET-003`, `REQUEST-ARGS_GET-004`,
  `REQUEST-ARGS_GET-005`, `REQUEST-ARGS_GET-006`, `REQUEST-ARGS_GET-007`,
  `REQUEST-ARGS_GET-008`, `REQUEST-ARGS_GET-009`, `REQUEST-ARGS_GET-010`,
  `REQUEST-ARGS_GET-011`, `REQUEST-ARGS_GET-012`, `REQUEST-ARGS_GET-013`,
  `REQUEST-HEADER-GET-001`, `REQUEST-JSON-001`, `REQUEST-JSON-002`,
  `REQUEST-JSON-003`, `REQUEST-JSON-004`, `SESSION-002`, `SESSION-003`,
  `SESSION-004`, `URL-PARSE-002`, `URL-PARSE-003`, `URL-PARSE-004`,
  `URLLIB-REQUEST-002`
- **A number read with `int(input())` can't inject anything** (4):
  `INT-INPUT-001`, `INT-INPUT-002`, `INT-INPUT-003`, `INT-INPUT-004`

</details>

- **Two rules that reported safe SQL queries.** `SQL-001` and
  `SQL-PARAMETRIZED-QUERY-002`, from Devaic v2.0, looked for `SELECT`,
  `INSERT`, `UPDATE` or `DELETE` in capital letters, so they also reported
  `execute("SELECT ... WHERE id = ?", (user_id,))` in a file that reads a
  request, and `method="DELETE"`. The new rules find the queries that can
  be injected.
- **Eleven files that nothing used any more**, from before the Python engine:
  `src/RunPatchitpyFromFile.js`, `src/utilities/` and `launch_tool/script_py/`.

### Changed
- **The alert is where the value may do harm**, not where it comes from:
  on `os.system("ping " + host)` and not on `host = request.args["host"]`.
- **A short file is checked in less time**: about 80 ms from the command
  line, with the start of Python, instead of 110. The extension starts
  the engine from `launch_tool/redlyne.py`, so Python doesn't have to compile
  it every time.
- **Fewer alerts have a price.** Version 0.1.2 reported 150 of the 155
  vulnerable programs of PoisonPy and 113 of the 121 of SecurityEval, this
  one 131 and 109. But only 72 of those 113 had a finding of the right
  category, and now 97 of the 109 have one. It also rewrote more programs:
  58 of PoisonPy and 101 functions of SafeCoder, and now 50 and 30, because
  the rewrites that broke programs are gone.
- **The benchmarks were measured again.** These figures published before
  were wrong: those on Copilot, because all of its 978 programs, and 46
  unfinished prompts, had been counted as vulnerable, and only 371 are;
  those of DeVAIC v2, because 121 of its 441 rules were not loaded; those of
  Bandit and Pylint on SafeCoder, because its functions had the indentation
  of their class, and these tools could read only 44% of them. DeVAIC v2 is no
  longer among the tools compared. See "Measured performance" in the README.
- `eval`, `pickle`, `jsonpickle`, MD5 and SHA-1: the comment now says what
  the replacement does differently.
- The lines that a patch adds to check its input, and the values that it
  quotes or escapes, are not reported when the code is analysed again.
- `python tests/benchmark.py` measures the Python engine, and stops if it
  fails. It started the bash one, which is gone, and all its times were 0.
- For rule authors: a remediation can state when its rewrite is safe
  (`uses`, `var_from`, `when_file`, `unless_file`, `unless_under`,
  `leaves_no`; see the docstring of `redlyne_engine.py`).
- Engine: `--lines FIRST:LAST` analyses part of a file, `--cell
  FIRST:LAST` says which lines are the cell to patch when the file holds
  a whole notebook, `--folder DIR` says where the file really is when it
  is a copy, and the `engine-result` output has an `edit` field with the
  exact change, `findings` with the line, the rule, the CWE, the category
  and the explanation of each alert, and `remaining` with those that the
  change leaves.

## [0.1.2] - 2026-05-10

### Fixed
- The Python engine was filtering out required imports if their text
  appeared anywhere in the patched source — including inside comments
  or string literals. For example, a comment like
  `# expected: ast.literal_eval + import ast` made the engine think
  `import ast` was already there and drop it from the imports list,
  so Remediation.js had nothing to insert. The check now uses a
  regex anchored at start-of-line to match real import statements
  only, the same way Python parses them.
- Rule `pattern_not` and `pattern_not_file` checks were being
  evaluated against the raw source, so a sanitizer mention inside a
  comment (e.g. `# use escape(name) here`) could suppress a legitimate
  detection on a real `make_response(name)` call elsewhere in the
  file. Comments are now blanked out (preserving line numbers and
  positions) before negation checks, so only real Python code can
  suppress a detection.

## [0.1.1] - 2026-05-10

### Fixed
- Import duplication check could be fooled by comments or strings
  containing the import statement (e.g. `# please add: import ast`
  would suppress the insertion of a real `import ast`). The check now
  matches the import statement only at the start of a line, the way
  Python actually parses it.

## [0.1.0] - 2026-05-10

### Changed (breaking)
- **Cross-platform**: the engine no longer requires WSL or bash. The
  extension now runs natively on Windows, macOS, and Linux. The only
  runtime dependency is Python 3.10+ on `PATH`.
- **Engine**: rewrote the detection and remediation core in Python (was
  bash + sed + jq). Same interface, same JSON shape, faster and portable.
- **OWASP Top 10:2025**: category names emitted by detections now follow
  the 2025 taxonomy (finalized January 2026). Notably `Identification
  and Authentication Failures` → `Authentication Failures`, and
  `Server-Side Request Forgery` is folded into `Injection`.

### Added
- Devaic v2.0 rule schema integrated. **459 detection rules** load,
  up from 8 in v0.0.1.
- **70+ rules now ship with auto-remediation** (drop-in safer
  alternatives for crypto, TLS, deserialization, Flask debug, JWT,
  subprocess shell, password hashing, Jinja2 autoescape, SQL parametrization,
  LDAP escape, and 14 multi-line templates that rewrite vulnerable
  blocks of code) — up from 4 in v0.0.1.
- **Multi-line template engine** for remediation: a single rule can
  rewrite an entire vulnerable block (e.g. `with open(file) as f: yaml.load(f)`
  → `os.path.join + isfile guard + safe_load`) preserving indentation
  and adding required imports.
- **Scope-aware suppression** (`pattern_not_file`): file-level negative
  lookahead lets rules recognize sanitization helpers (`escape()`,
  `secure_filename()`, `os.path.isfile()`, parameterized SQL) on lines
  other than the matched one — cuts ~21 percentage points of FPR.
- **Detection bench**: `tests/bench_dataset.py` measures recall on
  1,455 known-vulnerable Python files from three benchmarks:
  - SecurityEval (s2e-lab): 47.1% recall (57/121)
  - Copilot CWE Scenarios (Pearce et al.): 61.6% recall (631/1024)
  - **PoisonPy (Cotroneo et al.)**, the dataset Devaic was originally
    benchmarked on, now reproducible apples-to-apples:
    - **Recall 97.4%** | **Precision 71.2%** | **F1 0.823** (n=310 paired)
- **Patching bench**: `tests/bench_patching.py` measures fix safety
  on PoisonPy and SecurityEval. Headline:
  - **38.4%** of detected vulnerabilities receive an auto-fix
  - **100% syntax + 100% regression safety** on all 58 generated
    patches — every auto-fix compiles as valid Python and the rule
    that triggered the fix no longer fires after the patch
- Regression test suite expanded to 14 fixtures + golden files with
  parity tests on every push.
- UTF-8 encoding enforced everywhere — Windows code-page corruption
  fixed.

### Performance
- Per-snippet analysis: ~70-100 ms (was 17-22 s in v0.0.1) — roughly
  **250× faster**.
- Engine startup + 459-rule load: ~85 ms.
- Detection bench on 1,455 files: ~6 s wall-clock.
- Patching bench on PoisonPy + SecurityEval: ~0.5 s.

### Fixed
- 121 detection rules that previously failed to compile due to bash
  POSIX-vs-Python regex incompatibilities now load successfully.
- `REQUESTS-VERIFY-001` pattern (was a typo with two consecutive dots
  that never matched any real `requests.X(verify=False)` call).
- Cross-platform character encoding: rule and fixture files were being
  read with the system code page on Windows, corrupting non-ASCII
  characters in docstrings and producing different scan results than
  on macOS/Linux.

## [0.0.1] - 2026-05-01

### Added
- Initial release of Redlyne
- Vulnerability detection for Python code
- Automated patch suggestions via context menu

### Notes
- Windows + WSL only. Cross-platform support planned for v0.1.0.
