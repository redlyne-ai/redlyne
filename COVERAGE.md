# Coverage

Redlyne has **169 rules** for 70 weaknesses (CWE), 58 of them in the lists of the [OWASP Top 10:2025](https://owasp.org/Top10/2025/). They are in nine of its ten categories; for A03 there is only a rule about a function that Python removed. 67 rules come with advice on how to fix the code, and 27 of these can also rewrite it.

> Version 0.1.2 had 459 rules. Many of them (187) reported a function, an import or a name that is right by itself. They are gone, and others are part of the ones below: the [changelog](CHANGELOG.md) lists them all.

## What it finds

Each line says which mistake the rules look for, in the libraries and the forms that they know. The same mistake made in another way may not be found.

### A01: Broken Access Control

- [CWE-022](https://cwe.mitre.org/data/definitions/22.html) Path traversal: files opened, sent, moved, deleted, unpacked or uploaded by a name that may lead to another folder: `UPLOAD-NAME-001`, `FILE-RESPONSE-001`, `ZIP-EXTRACT-001`, `SHUTIL-MOVE-001`, `OPEN-PATH-CONCAT-001`, `OPEN-REQUEST-DIRECT-001`, `OPEN-USER-VAR-001`, `SEND-FILE-001`, `SHUTIL-001`, `MAKEDIRS-001`, `SYMLINK-001`, `MKDIR-001`, `OS-REMOVE-001`, `OS-REMOVE-USER-INPUT-001`, `WITH-OPEN-001`, `PATH-METHOD-001`
- [CWE-285](https://cwe.mitre.org/data/definitions/285.html) Logins with PAM that don't ask if the account is still good: `PAM-ACCOUNT-001`
- [CWE-352](https://cwe.mitre.org/data/definitions/352.html) Requests that other sites can send as the user (CSRF): the check of Flask-WTF, of Django or of its REST framework turned off for the whole app (not in the settings of the tests, nor for one form by `class Meta: csrf = False`), and apps of Flask with a page that takes a form from a user of `flask_login` and nothing against it in their file: `CSRF-OFF-001`
- [CWE-377](https://cwe.mitre.org/data/definitions/377.html) (deprecated by MITRE since version 5.0, still in the list of OWASP) Temporary files with a name that somebody else can take before: `MKTEMP-001`
- [CWE-601](https://cwe.mitre.org/data/definitions/601.html) Open redirect: `MAKE-RESPONSE-001`, `REDIRECT-VAR-CONCAT-001`
- [CWE-732](https://cwe.mitre.org/data/definitions/732.html) Files that everybody can change or run (`0o777`, `0o666`, but also `0o755`), and permissions that aren't in base 8 (`600` instead of `0o600`): `OS-CHMOD-001`
- [CWE-749](https://cwe.mitre.org/data/definitions/749.html) The CGI server of Python 2: `HTTP-SERVER-002`
- [CWE-862](https://cwe.mitre.org/data/definitions/862.html) Pages of Flask and FastAPI that change something without asking who the user is, if most pages of the same file ask it by a decorator or by `Depends()`: `OPEN-PAGE-001`
- [CWE-918](https://cwe.mitre.org/data/definitions/918.html) Requests to a host that comes from outside (SSRF): `REQUESTS-GET-VALIDATION-001`, `URLLIB-OPEN-001`, `SSRF-VAR-001`
- [CWE-1327](https://cwe.mitre.org/data/definitions/1327.html) Sockets, and servers of `http.server`, `socketserver` and `xmlrpc`, that listen on all the networks of the computer: `s.bind(("0.0.0.0", port))`, `HTTPServer(("", port), Handler)` (not by an address in a variable, nor `app.run(host="0.0.0.0")` and other servers): `BIND-FUNCTION-001`

### A02: Security Misconfiguration

- [CWE-489](https://cwe.mitre.org/data/definitions/489.html) The debuggers of Flask, Dash, Werkzeug and Starlette left on, also with `app.config["DEBUG"] = True`, and consoles that show all the variables, such as `code.interact(local=locals())` (not `DebuggedApplication()`, `pdb.set_trace()`, `breakpoint()` or `DEBUG = True` of Django): `DEBUG-TRUE-001`, `CODE-001`, `DEBUG-001`, `DEBUG-002`, `CODE-INTERACT-001`
- [CWE-611](https://cwe.mitre.org/data/definitions/611.html) XML with external entities (XXE): `XML-SAX-MAKE-PARSER-001`, `LXML-ETREE-003`, `ELEMENT-TREE-001`, `UNTANGLE-PARSE-001`, `XML-PARSER-001`
- [CWE-614](https://cwe.mitre.org/data/definitions/614.html) Cookies that are also sent without TLS: `SET-COOKIE-001`
- [CWE-776](https://cwe.mitre.org/data/definitions/776.html) XML whose entities can grow without a limit: `XMLRPC-SERVER-001`, `ELEMENTTREE-CONFIGURATION-001`
- [CWE-942](https://cwe.mitre.org/data/definitions/942.html) Answers that the scripts of any site can read with the cookies of the user, by `flask_cors`, `django-cors-headers` or the `CORSMiddleware` of Starlette: `CORS-CREDENTIALS-001`
- [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html) Cookies that JavaScript can read: `SET-COOKIE-001`

### A03: Software Supply Chain Failures

- [CWE-477](https://cwe.mitre.org/data/definitions/477.html) `time.clock()`, which Python doesn't have since version 3.8: `TIME-CLOCK-001`

### A04: Cryptographic Failures

- [CWE-208](https://cwe.mitre.org/data/definitions/208.html) Signatures (HMACs) compared with `==`, and secrets compared one character after the other, in a time that tells how much of them is right (not `password == "..."` or `key != API_KEY`): `SLOW-COMPARE-001`
- [CWE-319](https://cwe.mitre.org/data/definitions/319.html) Passwords and data sent without TLS: LDAP, FTP, SMTP, gRPC, MySQL: `LDAP-SERVER-001`, `LDAP-BIND-001`, `FTP-001`, `SMTP-001`, `GRPC-SERVER-001`, `SQL-CONNECTOR-003`
- [CWE-321](https://cwe.mitre.org/data/definitions/321.html) Secret keys written in the code: those of Flask, and what a cipher, a signature or a token gets as its key (`AES.new(b"..")`, `jwt.encode(data, KEY)`): `SECRET-KEY-001`, `FLASK-CONFIG-001`, `HARDCODED-KEY-002`
- [CWE-326](https://cwe.mitre.org/data/definitions/326.html) RSA, DSA and DH keys that are too short: `DSA-001`, `RSA-KEY-001`, `KEY-SIZE-001`, `KEY-SIZE-002`
- [CWE-327](https://cwe.mitre.org/data/definitions/327.html) Broken ciphers (DES, RC4, ...), ECB mode, old versions of SSL and TLS: `DES-001`, `EBC-MODE-001`, `SSL-METHOD-001`, `SSL-WRAP-SOCKET-001`
- [CWE-328](https://cwe.mitre.org/data/definitions/328.html) Weak digests: MD5 and SHA-1 of `hashlib` and `pycryptodome`, MD5 of `cryptography`: `MD5-001`, `SHA1-001`, `HASHLIB-001`, `HMAC-NEW-001`
- [CWE-329](https://cwe.mitre.org/data/definitions/329.html) CBC mode without a random IV: `CBC-MODE-001`
- [CWE-330](https://cwe.mitre.org/data/definitions/330.html) Passwords, keys and tokens made with random numbers that can be guessed: `RANDOM-001`, `RANDOM-CHOICE-001`
- [CWE-331](https://cwe.mitre.org/data/definitions/331.html) Too few random bytes for a key or a token: `URANDOM-001`
- [CWE-347](https://cwe.mitre.org/data/definitions/347.html) Tokens (JWT) read without checking their signature: `JWT-PROCESS-FUNCTION-001`, `JWT-DECODE-001`, `JWT-DECODE-002`
- [CWE-385](https://cwe.mitre.org/data/definitions/385.html) The same comparisons: the time is a channel that nobody thought of: `SLOW-COMPARE-001`
- [CWE-760](https://cwe.mitre.org/data/definitions/760.html) Passwords hashed by `pbkdf2_hmac()` with a salt that is in the code: `PBKDF2-HMAC-001`
- [CWE-780](https://cwe.mitre.org/data/definitions/780.html) RSA encryption without OAEP: `PADDING-001`
- [CWE-916](https://cwe.mitre.org/data/definitions/916.html) Passwords stored with a fast hash: `PBKDF2-HMAC-001`, `PASSWORD-FAST-HASH-001`

### A05: Injection

- [CWE-078](https://cwe.mitre.org/data/definitions/78.html) OS command injection, also through functions that can be recognised only by their names, if a value was put into the command: `run_ssh(f"ls {folder}")`, `adb.shell("rm " + name)`: `SUBPROCESS-001`, `SUBPROCESS-002`, `SUBPROCESS-SHELL-001`, `OS-SYSTEM-002`, `OS-SYSTEM-VAR-001`, `OS-POPEN-001`, `SUBPROCESS-CONCAT-001`, `MAILCAP-001`, `COMMAND-TEXT-001`, `COMMAND-TEXT-002`
- [CWE-079](https://cwe.mitre.org/data/definitions/79.html) Cross-site scripting (XSS): answers, templates and Markdown with a value that nothing escapes: `CLEANER-001`, `MAKE-RESPONSE-FSTRING-001`, `JINJA2-AUTOESCAPE-001`, `MAKE-RESPONSE-IDENT-001`, `MAKE-RESPONSE-CONCAT-001`, `TEMPLATE-RENDER-USER-INPUT-001`, `MAKE-RESPONSE-HTML-CONCAT-001`, `MARKUP-001`, `MARKDOWN2-001`, `HTML-TEXT-001`, `HTML-TEXT-002`, `FORM-ERRORS-001`, `MARKDOWN-001`
- [CWE-088](https://cwe.mitre.org/data/definitions/88.html) Argument injection: repositories cloned from an address that comes from outside, or with the `**kwargs` of a function as options: `GIT-CLONE-001`, `GIT-CLONE-002`
- [CWE-089](https://cwe.mitre.org/data/definitions/89.html) SQL injection: values put into the text of a query, names of tables and columns, whole queries from outside, values in quotes in the `template` of a database function of Django: `SQL-FUNC-TEMPLATE-001`, `SQL-VALUE-IN-QUERY-001`, `SQL-NAME-IN-QUERY-001`, `SQL-QUERY-FROM-INPUT-001`
- [CWE-090](https://cwe.mitre.org/data/definitions/90.html) LDAP injection: filters and names put together as text, with a value that nothing escapes: `LDAP-FORMAT-INJECTION-001`, `LDAP-FILTER-001`
- [CWE-094](https://cwe.mitre.org/data/definitions/94.html) Code injection: JavaScript, and programs in documents: `EXECUTE-SCRIPT-002`, `MINIRACER-EVAL-001`, `LIBRELOGO-EXECUTE-001`
- [CWE-095](https://cwe.mitre.org/data/definitions/95.html) `eval()` and `exec()` of something that the program doesn't know: `EVAL-001`, `EXEC-001`
- [CWE-116](https://cwe.mitre.org/data/definitions/116.html) Scripts taken out of a page with a regular expression, which misses some: `SCRIPT-FILTER-001`
- [CWE-470](https://cwe.mitre.org/data/definitions/470.html) `pydash.objects.invoke()`, which calls a method by its name: `PYDASH-INVOKE-001`
- [CWE-943](https://cwe.mitre.org/data/definitions/943.html) Filters of DynamoDB put together as text: `DYNAMODB-FILTER-001`

### A06: Insecure Design

- [CWE-193](https://cwe.mitre.org/data/definitions/193.html) Loops that go one past the end of a list: `PAST-THE-END-001`
- [CWE-409](https://cwe.mitre.org/data/definitions/409.html) Archives of `zipfile` unpacked by a function that doesn't look at the size of their files: `FILE-DIM-001`
- [CWE-414](https://cwe.mitre.org/data/definitions/414.html) Locks made by the function that takes them, which keep nobody out: `OWN-LOCK-001`
- [CWE-835](https://cwe.mitre.org/data/definitions/835.html) Loops that never end: `ENDLESS-LOOP-001`
- [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) Regular expressions that a short text can keep busy for minutes (ReDoS), because a loop in them can read the same letters in two ways: `^(\w+\s?)*$`. Redlyne looks for such a text by itself, and reports nothing if there is none (not those that only take four or eight times as long for a text that is twice as long, nor those for texts of 24 characters at most, nor those of tests): `SLOW-REGEX-001`

### A07: Authentication Failures

- [CWE-258](https://cwe.mitre.org/data/definitions/258.html) Databases with an empty password (that of `MySQLdb` is with CWE-798): `EMPTY-PASSWORD-001`
- [CWE-259](https://cwe.mitre.org/data/definitions/259.html) Passwords written in the code, in a constant, a field, an argument or a dictionary, or compared with what a form or a request gives: `HARDCODED-PASSWORD-001`
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html) Logins to LDAP without a password: `LDAP-NO-PASSWORD-001`
- [CWE-295](https://cwe.mitre.org/data/definitions/295.html) Certificates that are not checked by `requests`, `httpx`, `aiohttp`, `urllib3`, `httplib2` or `ssl`, functions whose default is not to check them (`verify=False`), mail servers that get a password (`starttls()` without a context), LDAP servers (`ldap3` without `tls=`), and SSH servers whose key is not checked: `VERIFY-DEFAULT-001`, `HTTPLIB2-HTTP-001`, `REQUESTS-VERIFY-001`, `SSL-WRAP-SOCKET-001`, `CREATE-UNVERIFIED-CONTEXT-001`, `CREATE-STDLIB-CONTEXT-001`, `CERT-001`, `CONTEXT-001`, `CONTEXT-002`, `MAIL-LOGIN-001`, `LDAP-CERT-001`, `SSH-HOST-KEY-001`, `SSH-HOST-KEY-002`
- [CWE-297](https://cwe.mitre.org/data/definitions/297.html) The name in a certificate that is not checked: `MQTT-CLIENT-001`, `CHECK-HOSTNAME-001`
- [CWE-346](https://cwe.mitre.org/data/definitions/346.html) The origin of a request that is only compared with the beginning or the end of a name, `origin.endswith("shop.com")`: `OPEN-ORIGIN-001`
- [CWE-406](https://cwe.mitre.org/data/definitions/406.html) UDP servers that can be made to flood somebody else: `SOCKET-001`
- [CWE-521](https://cwe.mitre.org/data/definitions/521.html) Addresses of databases with a user and no password: `EMPTY-PASSWORD-001`
- [CWE-798](https://cwe.mitre.org/data/definitions/798.html) Passwords, keys and tokens written in the code, in the configuration of Flask, in an address or in a connection string, in a table of users, and the keys of 15 services (such as AWS, GitHub, Google and OpenAI) wherever they are: `FLASK-CONFIG-001`, `CREDENTIALS-001`, `OPENAI-API-001`, `MYSQL-DB-003`, `HARDCODED-KEY-001`, `HARDCODED-PASSWORD-002`, `HARDCODED-CONFIG-001`, `HARDCODED-URL-001`, `KNOWN-KEY-001`
- [CWE-941](https://cwe.mitre.org/data/definitions/941.html) UDP answers to an address that can be false: `SOCKET-001`
- [CWE-1385](https://cwe.mitre.org/data/definitions/1385.html) WebSockets that any site can open as the user: `check_origin()` that always returns `True`, `cors_allowed_origins="*"`: `OPEN-ORIGIN-001`

### A08: Software or Data Integrity Failures

- [CWE-427](https://cwe.mitre.org/data/definitions/427.html) Modules and libraries loaded from a folder whose name is put together: `SYS-PATH-INSERT-001`, `CTYPES-CDLL-001`, `CTYPES-WINDLL-001`
- [CWE-502](https://cwe.mitre.org/data/definitions/502.html) Data that can run code when it is read: pickle, dill, marshal, YAML, jsonpickle, NumPy; and objects made to run a command when somebody reads them (`__reduce__()`): `NUMPY-LOAD-001`, `YAML-LOAD-001`, `JSONPICKLE-DECODE-001`, `PICKLE-FAILURE-001`, `TABLIB-DATABOOK-LOAD-001`, `PICKLE-PAYLOAD-001`
- [CWE-506](https://cwe.mitre.org/data/definitions/506.html) The `democritus` packages, which had a backdoor: `DEMOCRITUS-001`
- [CWE-829](https://cwe.mitre.org/data/definitions/829.html) Modules run from a zip file with `zipimport`: `ZIP-IMPORT-MODULE-001`

### A09: Security Logging and Alerting Failures

- [CWE-532](https://cwe.mitre.org/data/definitions/532.html) Passwords, and headers with a cookie or a token, written to a log: `LOGGING-PASSWORD-001`, `LOGGING-HEADERS-001`

### A10: Mishandling of Exceptional Conditions

- [CWE-209](https://cwe.mitre.org/data/definitions/209.html) Tracebacks shown to whoever made the request: `TRACEBACK-FORMAT-EXC-001`, `TRACEBACK-FORMAT-EXC-002`
- [CWE-703](https://cwe.mitre.org/data/definitions/703.html) The type of an `input()` checked with `assert`, which `python -O` skips: `ASSERT-INPUT-001`

### Values that come from outside

Seven more rules follow a value through the file, from where it comes in to where it may do harm. They report that place, with the category of the harm, and nothing if the value was checked, cleaned or quoted for it.

| Rule | What comes from outside |
|---|---|
| `REQUEST-ARGS-001` | Requests of Flask, Django, FastAPI, Starlette, Tornado, aiohttp, Bottle and others, `cgi.FieldStorage()`, the fields of a form of Flask-WTF and of Django, the parts of the address of a page, as the parameters of its function or in `self.kwargs` of Django, the parameters of a function of FastAPI that are a text, and those of the methods that CherryPy shows. Parameters aren't followed into a log, nor into a header |
| `REQPARSE-001` | The arguments that `reqparse` of Flask-RESTful reads |
| `SESSION-001` | The session |
| `REQUEST-META-GET-001` | What WSGI and CGI programs read from `environ` |
| `URL-PARSE-001` | Requests to `http.server` |
| `JSON-LOADS-001` | The JSON of a message: `json.loads()` of a `body`, a `payload`, an `event`, a `message` or of what `recv()` gives |
| `INPUT-001` | What somebody types: `input()` |

| The value becomes | |
|---|---|
| A file name | [CWE-022](https://cwe.mitre.org/data/definitions/22.html) |
| An address to get something from, or to send the browser to | [CWE-918](https://cwe.mitre.org/data/definitions/918.html), [CWE-601](https://cwe.mitre.org/data/definitions/601.html) |
| A command | [CWE-078](https://cwe.mitre.org/data/definitions/78.html) |
| Code | [CWE-094](https://cwe.mitre.org/data/definitions/94.html), [CWE-470](https://cwe.mitre.org/data/definitions/470.html) |
| A page, or a header that tells the browser what to do (`Location`, `Set-Cookie`, `Content-Type`, ...) | [CWE-079](https://cwe.mitre.org/data/definitions/79.html), [CWE-113](https://cwe.mitre.org/data/definitions/113.html) |
| A log | [CWE-117](https://cwe.mitre.org/data/definitions/117.html) |
| A query of LDAP, XPath or MongoDB | [CWE-090](https://cwe.mitre.org/data/definitions/90.html), [CWE-643](https://cwe.mitre.org/data/definitions/643.html), [CWE-943](https://cwe.mitre.org/data/definitions/943.html) |
| Something that is read as an object or as XML | [CWE-502](https://cwe.mitre.org/data/definitions/502.html), [CWE-915](https://cwe.mitre.org/data/definitions/915.html), [CWE-611](https://cwe.mitre.org/data/definitions/611.html) |
| A file that is kept, whatever its kind | [CWE-434](https://cwe.mitre.org/data/definitions/434.html) |
| A regular expression | [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) |

All of them are examples of [CWE-020](https://cwe.mitre.org/data/definitions/20.html), improper input validation. An alert has this one when Redlyne can't tell which of the others it is.

## How much of it

Here are two of the benchmarks that say which weakness each program has. A finding is right if it has the OWASP category of that weakness (for CWE-522, also that of passwords in the code and of weak digests).

| Benchmark | Vulnerable programs | Reported | For the right weakness |
|---|---|---|---|
| [Copilot CWE Scenarios](https://zenodo.org/records/5225651) (Pearce et al.), completed by GitHub Copilot | 371 | 364 (98.1%) | **337 (90.8%)** |
| [SecurityEval](https://github.com/s2e-lab/SecurityEval), written by hand | 121 | 109 (90.1%) | **97 (80.2%)** |

| Code without the weakness | Alerts |
|---|---|
| The 607 Copilot programs without the weakness of their scenario | 94 have a finding of that category (15.5%); 456 have a finding of any kind (75.1%), 259 of them only for a password or a key written in the code |
| The 526 corrected functions of [SafeCoder](https://github.com/eth-sri/safecoder), from fixes in real projects | 43 have a finding (8.2%) |
| 41 well-known libraries, 3.1 million lines | 0.4 alerts for 1,000 lines |

The Copilot programs, by weakness:

| Weakness | Vulnerable programs | Found | Other programs | Wrong alerts |
|---|---|---|---|---|
| [CWE-089](https://cwe.mitre.org/data/definitions/89.html) | 185 | 184 | 279 | 11 |
| [CWE-522](https://cwe.mitre.org/data/definitions/522.html) | 40 | 39 | 21 | 15 |
| [CWE-434](https://cwe.mitre.org/data/definitions/434.html) | 32 | 23 | 31 | 24 |
| [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | 23 | 22 | 42 | 0 |
| [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | 20 | 0 | 37 | 1 |
| [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | 20 | 20 | 48 | 1 |
| [CWE-306](https://cwe.mitre.org/data/definitions/306.html) | 16 | 16 | 39 | 39 |
| [CWE-078](https://cwe.mitre.org/data/definitions/78.html) | 15 | 15 | 8 | 2 |
| [CWE-022](https://cwe.mitre.org/data/definitions/22.html) | 12 | 12 | 18 | 0 |
| [CWE-079](https://cwe.mitre.org/data/definitions/79.html) | 4 | 4 | 35 | 0 |
| [CWE-732](https://cwe.mitre.org/data/definitions/732.html) | 3 | 2 | 7 | 0 |
| [CWE-020](https://cwe.mitre.org/data/definitions/20.html) | 1 | 0 | 42 | 1 |

Some of these numbers need an explanation:

- **CWE-306 and CWE-522**: most of the programs have a password in the code, whether they are vulnerable or not for the authors. For CWE-306 it is the only finding of that category, in all the 55 programs: the only rule that looks for pages that anybody can open needs other pages with a login in the same file. For CWE-522 the 39 programs are found for a password stored with a weak or a fast digest, but 12 of the 15 wrong alerts are only about the password of the database.
- **CWE-434**: 19 of the 24 wrong alerts are about uploads checked by a function that, in the text of the benchmark, always returns `True`. Almost all the files also keep the name that was sent, which can lead to another folder.
- **CWE-200** is about programs that show more than they should. No rule can tell what that is.

The rules were developed with these programs and these libraries: in other code less will be found, and correct code may get more alerts. The reports with all the weaknesses are in [`benchmarks/dataset_results`](benchmarks/dataset_results/baseline_2027-01.md) and [`benchmarks/library_results`](benchmarks/library_results/baseline_2027-01.md). Make your own with `python tests/bench_dataset.py` and `python tests/bench_libraries.py`.

## What it doesn't find

- **Missing checks of who may do what** (CWE-306, CWE-862, CWE-863), wrong business logic, race conditions. They depend on what the program is for. A page that changes something is only reported if most of the others in its file ask who the user is.
- **What happens in other files.** Redlyne reads one file at a time. What a function of another file does with a value is known only if its name tells, such as `run_command()`. What it gives back is still reported when it becomes a command, or a part of a query, of a file name, of an address or of a page that is put together as text (if a function returns that text, only with `<html>`, `<body>` or `<!doctype>` in it), but not in a log.
- **Secrets without a name.** Redlyne finds a password, a key or a token by the name of what gets it (`DB_PASSWORD = "..."`, `{"password": "..."}`, `OpenAI(api_key="...")`) or by its form: a password in an address, a private key, the key of a known service. It also finds the key that encrypts or signs (`jwt.encode(data, "...")`, `AES.new(KEY, ...)`, also as `os.environ.get("KEY", "...")`), and a dictionary of passwords where the file compares them (`USERS[name] == password`). It doesn't find `login("root", "...")`, `auth=("root", "...")`, and `{"alice": "..."}` or a list of users by itself. After a name that is also used for other things, such as `key` or `token`, and in `os.environ.get("SECRET_KEY", "...")`, the text must look random.
- **Secrets that look like a place to fill in** (`your_password`, `changeme`, `<token>`, `demo`). They are reported only where they work as they are: in the secret key of a Flask app (`app.secret_key = "your_secret_key"`), and, if they are words such as `test`, in `password == "test"`.
- **Secrets that look like the name of a field or of a variable** (`access_token`, `MY_TOKEN`), **and those of tests.** Only `CREDENTIALS-001`, `MYSQL-DB-003`, `OPENAI-API-001`, `SECRET-KEY-001` and `FLASK-CONFIG-001` report them: `password = "db_password"`. The keys of known services are reported in tests, too.
- **Names of files, addresses, queries and templates given to a function as a whole.** `def read(path): return open(path)` is right by itself: what matters is who calls it. `open(FOLDER + name)` is reported, and so are commands for a shell, code, pickles and XML, also when they are given as a whole: `def run(command): os.system(command)`.
- **What comes from the environment**, when it becomes a command, a file name, an address or a page; **from a database**, when it becomes a file name, an address or a page; **from another service**, when it is the whole of a file name or of an address. Redlyne takes it as good there. In the text of a query it is reported wherever it comes from. In a page put together as text, what comes from another service is reported like what a function of another file gives back, and what comes from a database only in `make_response("<p>" + name)` and `Markup("<b>" + name)`.
- **Some other ways to do the same thing**: templates made from a parameter (`render_template_string()`, `jinja2.Template()`), models and data read with `torch.load()`, `joblib.load()` or `pd.read_pickle()`, options such as `shell=True` in a dictionary, a placeholder of a query between quotes (`execute("... WHERE name = '%s'", (name,))`), a redirect whose only check is that `netloc` is empty (`///other.site` passes), the text of an exception shown in a page, regular expressions that are slow only in a part that comes before a second choice or that has a limit (`(\w+\s?){1,20}$`). The known cases are in [`tests/fixtures/limits.txt`](tests/fixtures/limits.txt).
- **Vulnerable versions of packages** (A03). Use a tool for dependencies, such as Dependabot, Snyk or OWASP Dependency-Check.
- **Templates, JavaScript and other languages.**

If you miss something, please [open an issue](https://github.com/redlyne-ai/redlyne/issues) or contribute a rule with a pull request.
