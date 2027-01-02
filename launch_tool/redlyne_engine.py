#!/usr/bin/env python3
"""
Redlyne Python engine.

Loads detection + remediation rules from JSON files (the schema is that of
Devaic v2.0, with extensions), scans Python code, and emits structured
findings. It is a single process, without anything to install, that:

- runs cross-platform (Windows / macOS / Linux native — no WSL)
- takes from less than 0.1 s to about 1 s for a file (the bash one: about 17 s)
- also reads the code with `ast`, to tell what a line is about, and only falls
  back to the text where Python can't parse it

Usage:
    python redlyne_engine.py <input.py>                    # detail JSON
    python redlyne_engine.py <input.py> --format engine-result   # parity-test format
    python redlyne_engine.py <input.py> --lines 10:25      # only these lines

From redlyne.py, which only calls main(), it starts sooner.

Schema (Devaic v2.0):
    [
        {
            "id": "RULE-001",
            "description": "human-readable description",
            "vulnerabilities": "INJC, SDIF",       (single or comma-separated)
            "pattern": "regex.*",                  (Python regex, run on each line)
            "pattern_not": [".*", ".*"],           (list of exception regexes)
            "find_var": "request\\.args\\.get\\(", (optional, for variable tracking)
            "remediation": [
                {
                    "source": "regex(.*)",
                    "replacement": "patched.*",
                    "imports": "from x import y",
                    "comment": "human-readable fix"
                }
            ]
        }
    ]

Each rule file is a JSON ARRAY. Multiple rules per file are loaded.

Redlyne extensions for the detection, all optional:

    "pattern_file": "regex"     the file must match. If it doesn't, the pattern isn't
                                even compiled: a word that a long one needs, such as
                                `openai`, saves some milliseconds here
    "pattern_near": "regex"     one of the lines about the same thing must match:
                                those of the statement, those that read what it
                                sets, the first ones of the function around it.
                                For what is only wrong for some uses, such as
                                random numbers for a password
    "pattern_not_file": ["..."] the file must not match any of these
    "pattern_not_function": ["..."]
                                nor must the function that a line is in, those that
                                call it or that it calls, and what is outside of
                                all functions
    "scan": "statements"        match whole statements instead of lines, with
                                their strings already put together: what the
                                patterns get is described at "Statements" below
    "scan": "uses"              the pattern is about values that come from outside:
                                it matches what gives them, up to the end of its
                                name, `input\\(` or `request\\.args\\b`. They are
                                followed through the variables and the functions of
                                the file, and reported where they may do harm: not
                                where they are compared, shown or quoted, nor after
                                a check (see _Uses)
    "scan": "calls"             the pattern is about functions that only their names
                                tell: it is matched with each call of one that is
                                not in the file, as `self._run_ssh(command)`, its
                                name and that of what it gets, or `key=name` for a
                                named argument. Also as
                                `new fabric.Connection.run(command)` if the file
                                tells who made its object, and with `return(page)`.
                                Reported if this is a text with a value in it that
                                the code doesn't know (see _Given)
    "pattern_text": "regex"     with "calls" scanned so: that text must match, where
                                `?` stands for the values, and for itself.
                                `pattern_not` is about it, too
    "scan": "code"              what only the structure of the code tells: "check" is
                                the name of the function that finds it (see
                                _CHECKS_OF_CODE), and there is no pattern. A rule for
                                lines may have a "check" too: its pattern is then only
                                for Python 3.8, where the structure can't be read:
                                "calls" and "code" find nothing there
    "calls": ["os.system"]      the functions whose calls the pattern matches.
                                Nothing is reported if all that a call gets is
                                written in the code, or was checked before (see
                                _Given)
    "unless": "safe_loader"     the calls that a function of the engine knows to be
                                right are not reported (see _RIGHT_CALLS)
    "only_joined": true         with "calls", for the names of files and for
                                addresses: nothing for a value that comes from
                                elsewhere as a whole, `open(path)`, only if
                                something is before it, `open(FOLDER + name)`
    "in_strings": ["pattern_not"]
                                this regex (or "pattern") looks for something that
                                is written in a string, such as `localhost`. For the
                                others, what begins in a string is only text, and
                                not code: "never use AES.MODE_ECB"
    "terms": {"NAME": "regex"}  pieces of regex. `<NAME>` stands for one of them
                                in the patterns of this rule and of those after
                                it in the file, and in the terms that follow
    "notes": {"NAME": "text"}   what each term is, for those who read the rule
    "cwe": ["CWE-078"]          the weaknesses, which the findings have, too.
                                "vulnerabilities" has the categories that OWASP
                                gives to them (COVERAGE.md has a list). With
                                "scan": "uses" the engine tells which ones a finding
                                has: the first is for those that it can't tell

A pattern or a term can also be a list of regexes: one of them has to match.

A function has its full name in the patterns: `os\\.system\\(` also finds `system(x)`
after `from os import system`, and `o.system(x)` after `import os as o`.

What is only written is no code. Comments and docstrings are not reported, and
neither is what looks like a call in a string, such as "never use eval(x)". They
don't count for pattern_not and the like either. VAR_PLACEHOLDER is the
variable itself: not the same word in a string, nor the name of an argument, nor
a field of some other object.

A remediation rewrites only the lines its rule reported, never comments or
string literals, and is dropped if the file would stop compiling. When the
regex alone can't tell whether a rewrite is safe, it can state a condition
(Redlyne extension, all optional). If the condition doesn't hold the user
still gets the finding and the comment, without the rewrite:

    "uses": "random"        the name must not be something else in this file
                            (e.g. `from numpy import random`). Names imported
                            from a module are written `flask.make_response`,
                            more than one name is separated by spaces
    "var_from": "regex"     the group `var` must always be assigned from this
                            expression (matched against the whole right side),
                            and at least once from more than its group `default`
    "when_file": "regex"    the file must match
    "unless_file": "regex"  the file must not match (or a list of regexes)
    "unless_under": "regex" no line that starts like this opens a block around
                            the code: `if` for what may be an option (an `else`
                            block is under its `if`, too)
    "leaves_no": "regex"    nothing in the patched file may match: for code that
                            only works if it changes everywhere (e.g. the two
                            digests of a comparison)
    "other_lines": true     also rewrite lines reported by other rules
"""
from __future__ import annotations

import ast
import builtins
import codecs
import json
import re
import string
import sys
import textwrap
import time
import warnings
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from copy import copy
from dataclasses import dataclass, field
from functools import lru_cache, reduce
from itertools import count, groupby, islice, product, zip_longest
from operator import and_, or_
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, NamedTuple, Optional, Sequence


class _Regex:
    """A regex that is compiled when something is first asked of it. A file needs few of them."""

    def __init__(self, pattern: str, flags: int = 0) -> None:
        self.pattern, self._flags = pattern, flags

    def __getattr__(self, name: str):  # (`search`, `sub`, .. the first time)
        value = getattr(re.compile(self.pattern, self._flags), name)
        setattr(self, name, value)
        return value


SCRIPT_DIR = Path(__file__).resolve().parent
RULES_DIR = SCRIPT_DIR / "rules"


# ---------------------------------------------------------------------------
# The codes of the rule files, and the categories of the OWASP Top 10:2025
# (https://owasp.org/Top10/2025/) that they stand for.
#
# The codes are those of DeVAIC, for the categories of 2021. Since then:
#   - "Identification and Authentication Failures" are "Authentication Failures".
#   - SSRF has no category of its own, it is a "Broken Access Control".
#   - "Software Supply Chain Failures" (SSCF) and "Mishandling of Exceptional
#     Conditions" (MOEC) are new.
# A rule has the category whose list of CWEs has its own ("cwe" in the rule files).
OWASP_CODE_MAP: dict[str, str] = {
    "INJC": "Injection",
    "CRYF": "Cryptographic Failures",
    "SECM": "Security Misconfiguration",
    "BRAC": "Broken Access Control",
    "IDAF": "Authentication Failures",
    "AUTH": "Authentication Failures",
    "SLMF": "Security Logging and Alerting Failures",
    "INSD": "Insecure Design",
    "SSRF": "Broken Access Control",
    "SDIF": "Software or Data Integrity Failures",
    "SSCF": "Software Supply Chain Failures",
    "MOEC": "Mishandling of Exceptional Conditions",
}


def _owasp_codes_to_names(raw: str) -> list[str]:
    """
    Convert a Devaic vulnerabilities field (e.g. 'INJC, SDIF') to a sorted
    list of full OWASP category names. Unknown codes are silently dropped.
    """
    if not raw:
        return []
    out: set[str] = set()
    for code in raw.split(","):
        name = OWASP_CODE_MAP.get(code.strip())
        if name:
            out.add(name)
    return sorted(out)


# ---------------------------------------------------------------------------
# Rule data model
# ---------------------------------------------------------------------------
@dataclass
class Remediation:
    """A single remediation directive: regex substitution + optional import."""
    source: re.Pattern         # what to find
    replacement: str           # what to replace it with (regex backrefs OK)
    imports_required: list[str] = field(default_factory=list)
    comment: str = ""
    # Conditions for a safe rewrite, see the module docstring.
    uses: list[str] = field(default_factory=list)
    var_from: Optional[re.Pattern] = None
    when_file: Optional[re.Pattern] = None
    unless_file: list[re.Pattern] = field(default_factory=list)
    unless_under: Optional[re.Pattern] = None
    leaves_no: Optional[re.Pattern] = None
    other_lines: bool = False
    check: Optional[re.Pattern] = None  # see _added_check()


def _added_check(replacement: str) -> Optional[re.Pattern]:
    """
    Regex for the lines that a multi-line replacement adds above the patched
    statement: they make it safe, so scan() must not report them in turn.
    """
    *added, _ = replacement.split("\n")
    if not added:
        return None
    groups = {"": "", "indent": r"[ \t]*", "var": r"\w+"}
    regex = "^"
    for text, group in re.findall(r"(?s)(.*?)(?:\\g<(\w+)>|\Z)", "\n".join(added) + "\n"):
        regex += re.escape(text.replace("\\\\", "\\")) + groups.get(group, r"[^\n]*")
    return re.compile(regex, re.MULTILINE)


def _any_of(value, terms: dict[str, str]) -> str:
    """The regex in a rule: a list is any of its entries, and `<NAME>` one of the terms."""
    parts = [p for p in ([value] if isinstance(value, str) else value or []) if p and p.strip()]
    text = parts[0] if len(parts) == 1 else "|".join(f"(?:{p})" for p in parts)
    unknown = set(re.findall(r"<([A-Z_][A-Z0-9_]*)>", text)) - terms.keys()
    if unknown:
        raise ValueError(f"unknown terms: {', '.join(sorted(unknown))}")
    return re.sub(r"<([A-Z_][A-Z0-9_]*)>", lambda m: terms[m.group(1)], text)


# The variable of a rule with find_var, in its patterns and in the lines: a letter
# that programs don't have, as many times as the letters of its name.
_VAR_SIGN = "\u01c2"


def _regex(value, terms: dict[str, str], has_var: bool = False, compiled=re.compile) -> Optional[re.Pattern]:
    text = _any_of(value, terms)
    if has_var:  # (which can also be one of the names that `[a-zA-Z_]+` stands for)
        use = f"(?:(?<!{_VAR_SIGN}){_VAR_SIGN}+(?!{_VAR_SIGN}))"
        text = text.replace("VAR_PLACEHOLDER", use).replace("a-z", f"a-z{_VAR_SIGN}")
    return compiled(text) if text else None


_MODULE_RE = _Regex(r"(?<![\w|])([\w|]*\w)\)?\\\.")


def _modules_in(regex: str) -> frozenset[str]:
    """The modules that a regex names before a dot: `os`, or both of `(?:json|pickle)`."""
    names = _MODULE_RE.findall(re.sub(r"\\[a-zA-Z]", " ", regex))
    return frozenset(name for some in names for name in some.split("|") if len(name) > 1)


def _word(name: str) -> str:
    """A regex for a name: not a part of a longer one, nor the letter before `f"..."`."""
    return rf"(?<!\w){re.escape(name)}(?![\w'\"])"


def _marked(line: str, var: Optional[str]) -> str:
    return re.sub(_word(var), _VAR_SIGN * len(var), line) if var else line


def _always_has(regex: str, word: str) -> bool:
    """True if nothing without `word` can match a regex."""
    regex, groups = re.sub(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]", "", regex), 1
    while groups:
        regex, groups = re.subn(
            r"\((?!\()([^()]*)\)(?P<maybe>[?*]|\{0)?",
            lambda m: word if not m["maybe"] and all(word in part for part in m[1].split("|")) else "",
            regex,
        )
    return all(word in part for part in regex.split("|"))


@dataclass
class Rule:
    """A single detection + remediation rule (Devaic v2.0 schema, plus
    Redlyne extensions, see the module docstring)."""
    rule_id: str
    description: str
    owasp: list[str]           # one or more OWASP Top 10 categories
    pattern: re.Pattern        # main detection regex
    pattern_not: Optional[re.Pattern]  # any-of exclusion, line-scoped
    pattern_not_file: Optional[re.Pattern]  # any-of exclusion, file-scoped
    find_var: Optional[re.Pattern]     # for variable-tracking rules
    remediations: list[Remediation]    # 0 or more patch directives
    raw: dict                  # original JSON, useful for debugging
    statements: bool = False   # match statements, not lines ("scan": "statements")
    pattern_file: Optional[re.Pattern] = None  # the file must match
    pattern_not_function: Optional[re.Pattern] = None  # any-of exclusion, see _Uses.is_told()
    pattern_near: Optional[re.Pattern] = None  # the lines about the same thing must, see _Uses.rows_about()
    modules: frozenset[str] = frozenset()  # what is before a dot in the pattern, or in find_var: `os`
    uses: bool = False         # "scan": "uses", see _Uses
    by_name: bool = False      # "scan": "calls", see _Uses.texts_given_to()
    pattern_text: Optional[re.Pattern] = None  # .. and what the text must have
    check: str = ""            # "scan": "code", see _CHECKS_OF_CODE
    is_about_var: bool = False  # every match has the variable
    is_plain: bool = False     # what matches a line also matches the whole text
    calls: tuple[str, ...] = ()  # the functions that the rule is about, see _Given
    only_joined: bool = False
    unless: str = ""           # what makes a call right, see _RIGHT_CALLS
    in_strings: tuple[str, ...] = ()  # the regexes that may match a text, see _Code._matches()
    cwe: tuple[str, ...] = ()  # the weaknesses: `CWE-078`

    @classmethod
    def from_devaic_json(
        cls, data: dict, terms: Optional[dict[str, str]] = None, compiled=re.compile
    ) -> "Rule":
        """
        Parse a single Devaic v2.0 rule object. `terms` are those of the rules
        before it in the file, and gets its own. `compiled` makes the regexes.
        """
        terms = {} if terms is None else terms
        for name, value in data.get("terms", {}).items():
            terms[name] = f"(?:{_any_of(value, terms)})"
        if data.get("scan", "lines") not in ("lines", "statements", "uses", "calls", "code"):
            raise ValueError(f"unknown scan {data['scan']!r}")
        if (data.get("scan") == "code" or "check" in data) and data.get("check") not in _CHECKS_OF_CODE:
            raise ValueError(f"unknown check {data.get('check')!r}")
        if data.get("unless", "safe_loader") not in _RIGHT_CALLS:
            raise ValueError(f"unknown name {data['unless']!r}")

        # vulnerabilities: comma-separated codes → OWASP names
        owasp = _owasp_codes_to_names(data.get("vulnerabilities", ""))

        pattern = data["pattern"] if data.get("scan") != "code" else ""
        # find_var (optional)
        fv = data.get("find_var", "")
        find_var = compiled(fv) if fv and fv.strip() else None

        # remediations: list of {source, replacement, imports, comment}
        rems: list[Remediation] = []
        for r in data.get("remediation", []) or []:
            src = r.get("source", "")
            if not src:
                continue
            imports_raw = r.get("imports", "") or ""
            conditions = {
                key: compiled(r[key])
                for key in ("var_from", "when_file", "unless_under", "leaves_no")
                if r.get(key)
            }
            unless_file = r.get("unless_file", [])
            rems.append(Remediation(
                source=compiled(src),
                replacement=r.get("replacement", ""),
                imports_required=[i.strip() for i in imports_raw.splitlines() if i.strip()],
                comment=r.get("comment", ""),
                uses=r.get("uses", "").split(),
                unless_file=[
                    compiled(p)
                    for p in ([unless_file] if isinstance(unless_file, str) else unless_file)
                ],
                other_lines=r.get("other_lines", False),
                check=_added_check(r.get("replacement", "")),
                **conditions,
            ))

        return cls(
            rule_id=data["id"],
            description=data.get("description", ""),
            owasp=owasp,
            pattern=_regex(pattern, terms, find_var is not None, compiled) or re.compile(""),
            pattern_not=_regex(data.get("pattern_not"), terms, find_var is not None, compiled),
            # Checked against the entire source instead of just the matched
            # line. Useful for catching sanitization helpers (escape(),
            # secure_filename(), os.path.isfile(), ...) that appear a few
            # lines below the dangerous call.
            pattern_not_file=_regex(data.get("pattern_not_file"), terms, compiled=compiled),
            find_var=find_var,
            remediations=rems,
            raw=data,
            statements=data.get("scan") == "statements",
            pattern_file=_regex(data.get("pattern_file"), terms, compiled=compiled),
            pattern_near=_regex(data.get("pattern_near"), terms, compiled=compiled),
            pattern_not_function=_regex(data.get("pattern_not_function"), terms, compiled=compiled),
            modules=_modules_in(_any_of([pattern, fv] if isinstance(pattern, str) else [*pattern, fv], terms)),
            uses=data.get("scan") == "uses",
            by_name=data.get("scan") == "calls",
            pattern_text=_regex(data.get("pattern_text"), terms, compiled=compiled),
            check=data.get("check", ""),
            is_about_var=_always_has(_any_of(pattern, terms), "VAR_PLACEHOLDER"),
            is_plain=not re.search(
                r"\(\?<?!|(?<!\\)\$|(?<![\\\[])\^|\\[AZ]", _any_of(pattern, terms)
            ),
            calls=tuple(data.get("calls", ())),
            only_joined=data.get("only_joined", False),
            unless=data.get("unless", ""),
            in_strings=tuple(data.get("in_strings", ())),
            cwe=tuple(data.get("cwe", ())),
        )

    def primary_comment(self) -> str:
        """Comment to surface to the user. Prefers first remediation comment,
        falls back to the rule description."""
        for r in self.remediations:
            if r.comment:
                return r.comment
        return self.description


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------
def load_rules(
    rules_dir: Path = RULES_DIR, verbose: bool = False, compiled=re.compile
) -> tuple[list[Rule], list[str]]:
    """
    Walk the rules dir and load every *.json file. Each file is expected
    to contain a JSON ARRAY of Devaic v2.0 rule objects.

    Returns (rules, errors). Errors is a list of human-readable strings
    describing rules that failed to load — typically because their regex
    is POSIX-only syntax incompatible with Python's `re` module.

    By default we don't print anything: the caller decides what to do with
    the errors (silence them in production, surface them with --verbose
    in dev). This keeps the engine's stderr clean for normal use.

    With `compiled=_Regex` this takes much less time, but a wrong regex is only
    found when it is needed.
    """
    if not rules_dir.exists():
        raise FileNotFoundError(f"Rules dir not found: {rules_dir}")

    rules: list[Rule] = []
    errors: list[str] = []

    for path in sorted(rules_dir.rglob("*.json")):
        try:
            # Force UTF-8: on Windows Python defaults to the system code
            # page (cp1252/cp850), which corrupts non-ASCII characters in
            # rule comments and breaks parity tests cross-platform.
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            errors.append(f"invalid JSON in {path.name}: {e}")
            continue

        if not isinstance(data, list):
            errors.append(f"{path.name} is not a JSON array, skipping")
            continue

        terms: dict[str, str] = {}
        for rule_data in data:
            try:
                rules.append(Rule.from_devaic_json(rule_data, terms, compiled))
            except (KeyError, TypeError, ValueError, AttributeError, re.error) as e:
                rule_id = rule_data.get("id", "?") if isinstance(rule_data, dict) else "?"
                errors.append(f"rule {rule_id} from {path.name}: {e}")

    if verbose and errors:
        print(f"# {len(errors)} rule(s) failed to load:", file=sys.stderr)
        for err in errors:
            print(f"#   {err}", file=sys.stderr)

    return rules, errors


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------
# What a line sets, before the value: `name = ` or `(name := `, and `name: str = `.
_TARGET_RE = _Regex(
    r"(?P<owner>\.[ \t]*)?(?<!\w)(?P<name>[^\W\d]\w*)(?P<space>[ \t]*:?(?<=[ \t:]))?=[ \t]*$"
)
_TYPED_TARGET_RE = _Regex(
    r"(?:^|[;(,])[ \t]*(?!(?:else|try|finally)\b)(?:[^\W\d]\w*(?P<owner>\.))?(?P<name>[^\W\d]\w*)"
    r"(?P<space>[ \t]*):(?!=)[^=;]*=[ \t]*$"
)
# A name in the program, but not the letter before `f"..."`: a field, an argument `name=`, `name :=`.
_NAME_RE = _Regex(
    r"(?P<owner>\.[ \t]*)?(?<!\w)(?P<name>[^\W\d]\w*)(?![\w'\"])"
    r"(?:(?P<argument>[ \t]*=(?!=|[ \t]*[}!:]))|(?P<walrus>[ \t]*:=))?"
)
# `self.`, before a field, and the text before a string that is a key: `config["` or `config.get("`.
_OWNER_RE = _Regex(r"(?:[^\W\d]\w*[ \t]*\.[ \t]*)*$")
_KEY_RE = _Regex(r"(?:[\w)\]]\[|\.get\()\s*$")
_SOURCE_RE = _Regex(r"[\w.]*\w\(?\Z")  # `input(`, `request.args`
_LINE_END_RE = _Regex(r"\r\n?|\n")
_FROM_RE = _Regex(  # `from os import system, path as p`, `import subprocess as sp`
    r"(?:^|;)[ \t]*(?:from[ \t]+(?P<module>\w[\w.]*)[ \t]+)?import\b[ \t]*(?P<names>\([^()]*\)|(?:[^\n;\\]|\\\r?\n)*)",
    re.MULTILINE,
)


def _imports_in(text: str) -> Iterator[tuple[str, str, str]]:
    """What a program imports: ("flask", "request", "r") for `from flask import request as r`, ("", "os.path", "osp")."""
    for m in _FROM_RE.finditer(text):
        for own, *others in filter(None, map(str.split, m["names"].replace("\\", " ").strip("() ").split(","))):
            name = others[-1] if others else own if m["module"] else own.partition(".")[0]
            if name.isidentifier() and own.replace(".", "").isidentifier():
                yield m["module"] or "", own if others or m["module"] else name, name


# A piece of code often comes without its imports. These names have one meaning for everybody.
_BY_CONVENTION = {
    "ET": "xml.etree.ElementTree", "minidom": "xml.dom.minidom", "make_parser": "xml.sax.make_parser",
    "FTP": "ftplib.FTP", "SMTP": "smtplib.SMTP", "SMTP_SSL": "smtplib.SMTP_SSL", "urlopen": "urllib.request.urlopen",
    "Popen": "subprocess.Popen", "check_output": "subprocess.check_output", "check_call": "subprocess.check_call",
    "mktemp": "tempfile.mktemp", "SSLContext": "ssl.SSLContext", "g": "flask.g",
}
_MAY_MISS_RE = _Regex(rf"(?<![\w.])(?P<name>{'|'.join(_BY_CONVENTION)})\b(?P<is_used>[ \t]*[.(])?")
_ALL_OF_RE = _Regex(r"\bimport[ \t]*\*")


@lru_cache(maxsize=4)
def _not_imported(source: str) -> tuple[tuple[str, str, str], ...]:
    """
    The same for what a program uses, and neither imports nor makes: ("xml.etree", "ElementTree", "ET")
    for `ET.parse(path)`. Nothing if the name is there in any other way, such as `def urlopen(url):`.
    """
    if _MAY_MISS_RE.search(source) is None:
        return ()
    text, strings = _without_notes(source)
    found = [m for m in _MAY_MISS_RE.finditer(text) if not _inside(strings, m.start())]
    others = {m["name"] for m in found if not m["is_used"] or _DEFINES_RE.search(text, max(m.start() - 20, 0), m.start())}
    names = [name for name in dict.fromkeys(m["name"] for m in found) if name not in others]
    is_told = _ALL_OF_RE.search(text) is not None  # (`from ftplib import *` may give it)
    return () if is_told else tuple((*_BY_CONVENTION[name].rpartition(".")[::2], name) for name in names)


_CONSTANT_RE = _Regex(r"_\w+|[A-Z]\w*_\w*")
_NEW_ROW_RE = _Regex(r"\r\n?|\n")
_DEFINES_RE = _Regex(r"\b(?:def|class)[ \t]+$")
_DEFINITION_RE = _Regex(r"[ \t]*(?:async[ \t]+)?(?:def|class)\b")
_MOST_ROWS, _MOST_TEXT = 40, 2_000  # of a call that is looked at as one line


class _Row(NamedTuple):
    """A line to look in. If a call begins there, all of it: what goes on in the next ones is in it too."""
    text: str
    parts: tuple[tuple[int, int], ...] = ()  # where these begin, in this text and in the file


def _rows(text: str) -> list[str]:
    """The lines of a text, as Python and the editors count them. (A form feed ends one for splitlines())"""
    rows = _LINE_END_RE.split(text)
    return rows if rows[-1] else rows[:-1]


def _owner(text: str, pos: int) -> str:
    """What the field at `pos` belongs to: `self.` for `self.name`."""
    return re.sub(r"\s", "", _OWNER_RE.search(text[max(pos - 100, 0):pos]).group(0))


class _Code:
    """
    The lines to analyse, as Python reads them: comments, docstrings and other
    strings that are statements by themselves are blank. The other strings are
    there, but what looks like code in one of them is only text.
    """

    def __init__(self, code: str, before: str = "", after: str = ""):
        self._source = (before + code + after).replace(_VAR_SIGN, "_")
        self.text, self.strings = _without_notes(self._source)
        self.begin, self.end = len(before), len(before) + len(code)
        self.whole = self.text[self.begin:self.end]
        self.lines = _rows(self.whole)
        # (also those of the rows after the lines)
        self.starts = [self.begin, *(self.begin + m.end() for m in _LINE_END_RE.finditer(code + after))]
        self._ends = [m.start() for m in _LINE_END_RE.finditer(self.text)]
        self._lasts = self._rows_of_calls()
        self._names: dict[str, list[tuple[int, bool, bool]]] = defaultdict(list)
        self._with: dict[tuple, tuple[list[str], list[int]]] = {}
        self._full_names: dict[int, list[tuple[int, int]]] = defaultdict(list)  # see full_names()
        self._after_names: dict[int, list[tuple[int, int]]] = defaultdict(list)
        self._named_lines: list[str] = []
        # All that a rule without a variable looks at, for a quick answer
        calls = "\n".join(self.row(self.lines, row).text for row in self._lasts)
        self.all_rows = f"{self.whole}\n{calls}" if calls else self.whole

    def _rows_of_calls(self) -> dict[int, int]:
        """The rows in which a call begins that goes on in the next ones, and the last row of each."""
        lasts: dict[int, int] = {}
        opened: list[int] = []
        for pos in _brackets(self.text)[0]:
            sign = self.text[pos]
            if sign in "([{":
                opened.append(pos)
            elif sign not in ")]}":
                opened.clear()  # (a statement begins: those above were left open)
            elif opened:
                start = opened.pop()
                if self.text[start] == "(" and self.begin <= start < self.end:
                    first, last = (bisect_right(self.starts, p) - 1 for p in (start, pos))
                    if first < last and not _DEFINITION_RE.match(self.lines[first]):
                        lasts[first] = max(last, lasts.get(first, 0))
        for first in sorted(lasts, reverse=True):  # foo(<..>).bar(<..>)
            lasts[first] = lasts.get(lasts[first], lasts[first])
        return {
            first: last for first, last in lasts.items()
            if last - first < _MOST_ROWS and self.starts[last] - self.starts[first] < _MOST_TEXT
        }

    def row(self, lines: list[str], row: int) -> _Row:
        """
        One of the lines, with the rest of a call that begins there. It is as if it were
        written in one row, so that a rule finds the same: `f(a, b)` for `f(`, `a,`, `b,`, `)`.
        """
        after_names = self._after_names if lines is self._named_lines else {}
        parts = [*after_names.get(row, ())]
        if row not in self._lasts:
            return _Row(lines[row], tuple(parts))
        text = lines[row].rstrip()
        for n in range(row + 1, self._lasts[row] + 1):
            line = lines[n] if n < len(lines) else self.text[self.starts[n]:].partition("\n")[0]
            bare = line.strip()
            if bare[:1] in (")", "]", "}"):
                text = text.rstrip(",")
            elif bare and text[-1:] not in ("(", "[", "{"):
                text += " "
            indent = len(line) - len(line.lstrip())
            parts.append((len(text), self.starts[n] + indent))
            parts += [(len(text) + pos - indent, place) for pos, place in after_names.get(n, ())]
            text += bare
        return _Row(text, tuple(parts))

    def _place(self, row: int, line: _Row, pos: int) -> int:
        """Where something in a line is in the file."""
        parts = [(0, self.starts[row]), *line.parts, (sys.maxsize, sys.maxsize)]
        i = bisect_right(parts, (pos, sys.maxsize)) - 1
        (start, place), (_, following) = parts[i], parts[i + 1]
        return min(place + pos - start, following)  # (`flask.send_file` can be longer than its own name there)

    def _is_text(self, start: int, end: int) -> bool:
        """True for a piece of a string, if it isn't its start: `"`, or `b"`."""
        i = bisect_right(self.strings, (start, -1)) - 1
        if i < 0 or end > self.strings[i][1]:
            return False
        opening = _OPENING_RE.match(self.text, self.strings[i][0])
        return opening is None or start >= opening.end()

    def _matches(self, pattern: re.Pattern, row: int, line: _Row, in_strings: bool) -> Iterator[re.Match]:
        """
        What matches in a line and is code: not `eval(x)` in "never use eval(x)", nor in
        `def eval(x):`. With `in_strings` it may be a text, like `localhost`, but no call.
        """
        m = pattern.search(line.text)
        while m:
            start, end = (self._place(row, line, pos) for pos in m.span())
            is_text = self._is_text(start, end) or (
                self.text[start:start + 1] not in ("'", '"') and self._is_text(start, start + 1)
            )
            if not (is_text and not (in_strings and re.fullmatch(r"[^('\"]+", m.group(0)))) and not (
                _DEFINES_RE.search(line.text, max(m.start() - 20, 0), m.start())
            ):
                yield m
            m = pattern.search(line.text, m.start() + 1) if m.start() < len(line.text) else None

    def search(
        self, pattern: re.Pattern, row: int, line: _Row, in_strings: bool = False
    ) -> Optional[re.Match]:
        """The first of the matches in a line."""
        return next(self._matches(pattern, row, line, in_strings), None)

    def find(
        self, pattern: re.Pattern, row: int, line: _Row, in_strings: bool = False
    ) -> Optional[re.Match]:
        """The same if it begins in this row. (What is in the next ones is found there)"""
        m = self.search(pattern, row, line, in_strings)
        return m if m and (not line.parts or m.start() < line.parts[0][0]) else None

    def full_names(self, modules: frozenset[str]) -> tuple[list[str], list[int]]:
        """
        The lines with the own names of the functions of these modules, and which ones use
        another: `os.system(x)` for `system(x)`, if there is a `from os import system`.
        """
        names = {}
        for module, own, name in (*_imports_in(self.text), *_not_imported(self._source)):
            whole = f"{module}.{own}" if module else own
            if name != whole and not modules.isdisjoint(whole.split(".")):
                names[name] = whole
        lines, imports = self.lines.copy(), [m.span() for m in _FROM_RE.finditer(self.text)]
        uses = rf"(?<![\w.])(?<!def )(?:{'|'.join(map(re.escape, names))})(?=[(.])"
        alone = [*filter(_CONSTANT_RE.fullmatch, names)]  # verify_mode = CERT_NONE
        uses += rf"|(?<![\w.])(?:{'|'.join(alone)})(?!\w|[ \t]*=(?!=))" if alone else ""
        for m in re.finditer(uses, self.whole) if names else ():
            row = bisect_right(self.starts, self.begin + m.start()) - 1
            if not _inside(self.strings, self.begin + m.start()) and not _inside(imports, self.begin + m.start()):
                line, whole = lines[row], names[m.group(0)]
                at = m.start() + self.begin - self.starts[row] + len(line) - len(self.lines[row])
                lines[row] = line[:at] + whole + line[at + len(m.group(0)):]
                self._full_names[row].append((at, at + len(whole)))
                self._after_names[row].append((at + len(whole), self.begin + m.end()))
        self._named_lines = lines
        return lines, sorted(self._full_names)

    def find_names(
        self, pattern: re.Pattern, row: int, line: _Row, in_strings: bool = False
    ) -> Optional[re.Match]:
        """The same as find() for a line with full names: the match has one of them."""
        spans, found = self._full_names[row], self._matches(pattern, row, line, in_strings)
        return next((m for m in found if any(m.start() < b and a < m.end() for a, b in spans)), None)

    def _is_key(self, start: int) -> bool:
        """True in the string of `config["allowed_hosts"]`."""
        begin = self.strings[bisect_right(self.strings, (start, len(self.text))) - 1][0]
        return _KEY_RE.search(self.text, max(begin - 40, 0), begin) is not None

    def rows_with(self, pattern: re.Pattern) -> Iterator[int]:
        """The rows of the file with something that matches, and that is not in a string (or in a key)."""
        m = pattern.search(self.text)
        while m:
            if not self._is_text(m.start(), m.end()) or self._is_key(m.start()):
                yield self._row(m.start())
            m = pattern.search(self.text, m.start() + 1)

    def is_told(self, row: int, others: list[int]) -> bool:
        """True if one of the other rows of the file may say something about a line, see _Uses.is_told()."""
        uses = _uses_in(self._source) if others else None
        return others != [] and (uses is None or uses.is_told(self._row(self.starts[row]), others))

    def _row(self, pos: int) -> int:
        """The number that a row of the whole file has for the parser of Python."""
        return bisect_left(self._ends, pos) + 1

    def _text_of(self, number: int) -> str:
        """The row of the file that has this number."""
        start = self._ends[number - 2] if number > 1 else 0
        return self.text[start:self._ends[number - 1] if number <= len(self._ends) else None]

    def variables(self, value: re.Pattern) -> list[tuple[str, Optional[str], Optional[frozenset]]]:
        """
        What is set to a value that matches, in file order: `name = ..`, with the
        functions that have this variable if they are known, or `self.name = ..`,
        with its owner. The argument of `call(name=..)` only if that is a function
        or a class of the same file.
        """
        found: dict[tuple[str, Optional[str]], Optional[frozenset]] = {}
        rows = [(row, self.lines, self.find) for row in range(len(self.lines) if value.search(self.all_rows) else 0)]
        rows += [(row, self._named_lines, self.find_names) for row in sorted(self._full_names)]
        for row, lines, find in rows:
            line = self.row(lines, row)
            m = find(value, row, line)
            before = line.text[:m.start()] if m else ""
            target = _TYPED_TARGET_RE.search(before) or _TARGET_RE.search(before)
            if target is None:
                continue
            at, name = self._place(row, line, target.start("name")), target.group("name")
            uses, is_inside = _uses_in(self._source), _depth(self.text, at) > 0
            gets = uses.gets(name, self._row(at)) if uses and is_inside else None
            scopes = None
            if gets is None and (target.group("space") is not None or not is_inside):
                gets = [(name, _owner(self.text, at) if target.group("owner") else None)]
                if uses and not target.group("owner"):
                    gets += [(name, "self.")] if uses.is_in_class(name, self._row(at)) else []
                    scopes = uses.scopes_at(name, self._row(at)) if len(gets) == 1 else None
            for key in gets or ():
                others = found.get(key, scopes)
                found[key] = scopes | others if scopes and others else None
        return [(*key, scopes) for key, scopes in found.items()]

    def harm_of(self, source: re.Pattern) -> list[tuple[re.Match, int, Optional[str], set[str]]]:
        """
        Where the values may do harm that come in by what matches, such as `input(`
        and `request.args`: the match, the line, the variable that has the value
        there and what it does, if this can be told (see _Uses._weakness_at()). Without
        the variable for what does harm as it comes in, and for all that Python
        can't read.
        """
        found: dict[int, tuple] = {}
        does: dict[int, set[str]] = defaultdict(set)
        uses = _uses_in(self._source) if source.search(self.text) else None
        first, known = self._row(self.begin), {True: set(), False: set()}
        for m in source.finditer(self.text):
            name = _SOURCE_RE.search(self.text, max(m.end() - 200, 0), m.end())
            if name is None or self._is_text(m.start(), m.end()):
                continue
            row = self._row(m.end())
            places = uses and uses.harm_of(name.group(0) + ")" * name.group(0).endswith("("), row, known)
            is_route = self.text[name.start() - 1:name.start()] == "@" or name.group(0).rpartition(".")[2][:-1] in _ADDS_PAGES
            if places is None and is_route:
                continue  # (the row of `@app.route("/users/<name>")` does no harm)
            for var, what, start, end in [(None, (), row, row)] if places is None else places:
                rows = range(start, end + 1)
                in_text = [n for n in rows if var and re.search(_word(var), self._text_of(n))]
                for n in in_text or rows[:1]:
                    if 0 <= n - first < len(self.lines):
                        found.setdefault(n - first, (m, n - first, var))
                        does[n - first].update(what)
        return [(*found[n], does[n]) for n in sorted(found)]

    def found_by(self, rule: "Rule") -> Optional[list[tuple[Optional[re.Match], int]]]:
        """
        The lines that a rule with "scan": "calls" (see _Uses.texts_given_to()), or with a
        "check", finds, and what its pattern matches. None if a check can't read the file.
        """
        uses, first, found = _uses_in(self._source), self._row(self.begin), {}
        rows = uses.rows_with(rule.check) if uses and rule.check else None
        if uses is None or rule.check and rows is None:
            return None if rule.check else []
        if rule.check:
            places = [(None, "", row) for row in rows]
        else:
            places = uses._ask(lambda: uses.texts_given_to(rule.pattern, rule.only_joined), [])
        for m, text, row in places:
            is_right = rule.pattern_not is not None and rule.pattern_not.search(text)
            is_other = rule.pattern_text is not None and not rule.pattern_text.search(text)
            if 0 <= row - first < len(self.lines) and not is_right and not is_other:
                found.setdefault(row - first, m)
        return [(found[row], row) for row in sorted(found)]

    def lines_with(
        self, name: str, owner: Optional[str], scopes: Optional[frozenset]
    ) -> tuple[list[str], list[int]]:
        """
        The lines, with marks in the place of `name` (or `self.name`) where it is
        the variable, and which ones have some. It isn't in a string, nor as the
        name of an argument or a field, if it isn't one of the same `owner`, nor in
        another function than those in `scopes`.
        """
        key = name, owner, scopes
        if key not in self._with:
            rows, whole = defaultdict(list), (owner or "") + name
            for at, end in self._places_of(name, owner):
                start = end - len(whole)
                rows[self._row(at), whole].append((start if self.text.startswith(whole, start) else at, end))
            if "locals()" in self.text or "vars()" in self.text:  # `"{name}".format(**locals())`
                shown = rf"[%{{]\(?{re.escape(name)}\b[^\n]*?\b((?:locals|vars)\(\))"
                for m in re.finditer(shown, self.text):
                    rows[self._row(m.start(1)), m.group(1)].append(m.span(1))
            uses, lines, marked = _uses_in(self._source), self.lines.copy(), set()
            for (parsed_row, what), spans in rows.items():
                nodes = uses and uses.at(what, parsed_row, len(spans))
                if nodes and scopes:
                    nodes = [node for node in nodes if not uses.is_another(node, scopes)]
                if nodes is not None and not nodes:
                    continue
                for start, end in spans:
                    if self.begin <= start < self.end:
                        row = bisect_right(self.starts, start) - 1
                        a, b = start - self.starts[row], end - self.starts[row]
                        lines[row] = lines[row][:a] + _VAR_SIGN * (b - a) + lines[row][b:]
                        marked.add(row)
            marked.update([row for row, last in self._lasts.items() if any(row < n <= last for n in marked)])
            self._with[key] = lines, sorted(marked)
        return self._with[key]

    def _places_of(self, name: str, owner: Optional[str]) -> Iterator[tuple[int, int]]:
        """Where a name is a variable, or a field of this owner."""
        if not self._names:
            for m in _NAME_RE.finditer(self.text):
                if not m.group("walrus"):
                    place = m.start("name"), bool(m.group("owner")), bool(m.group("argument"))
                    self._names[m.group("name")].append(place)
        for at, is_field, is_argument in self._names.get(name, ()):
            if not _inside(self.strings, at) and not (is_argument and _depth(self.text, at)):
                if (_owner(self.text, at) if is_field else None) == owner:
                    yield at, at + len(name)

    def near(self, row: int) -> str:
        """The lines that tell what one is for (see _Uses.rows_about()), or the whole file."""
        uses, rows = _uses_in(self._source), _rows(self._source)
        about = uses.rows_about(self._row(self.starts[row])) if uses else range(1, len(rows) + 1)
        # (a bracket that is never closed may have been closed below the last row)
        return "\n".join(rows[n - 1] for n in sorted(about) if n <= len(rows))

    def gives_only(self, functions: tuple[str, ...], row: int, least: int) -> bool:
        """True if the code knows all that it gives to one of the functions in a line (see _Given)."""
        uses, at = _uses_in(self._source), self._row(self.starts[row])
        rows = range(at, at + self._lasts.get(row, row) - row + 1)
        found = [call for name in functions for n in rows for call in (uses and uses.calls_at(name, n) or ())]
        return found != [] and all(uses.gives_only(call, least) for call in found)

    def is_right(self, name: str, row: int) -> bool:
        """True if the calls in a line that one of _RIGHT_CALLS is about are all right."""
        uses, at = _uses_in(self._source), self._row(self.starts[row])
        (functions, is_right), rows = _RIGHT_CALLS[name], range(at, at + self._lasts.get(row, row) - row + 1)
        found = [call for one in functions for n in rows for call in (uses and uses.calls_at(one, n) or ())]
        return found != [] and all(uses._ask(lambda: is_right(uses, call), False) for call in found)


# The rules look for these names, whatever they stand for: `import simplejson as json`
_USUAL_NAMES = frozenset(
    "np mqtt st _ json yaml pickle cPickle etree ET ElementTree subprocess MySQLdb urlparse httplib".split()
)
# What comes from these is only told by its module: `secrets.choice` isn't `random.choice`
_NEEDS_MODULE_RE = _Regex(r"urllib|secrets|cgi|json|Crypto(?:dome)?\.Random")


@lru_cache(maxsize=2)
def _other_names(source: str) -> dict[str, tuple[str, list[tuple[int, int]]]]:
    """
    What a program has another name for: {"r": "request"} after `from flask import request as r`,
    {"osp": "os.path"} after `import os.path as osp`. With its module if the program calls
    something else so, or every program does: "flask.request", "secrets.choice", "tarfile.open".
    And the rows of the functions where the name stands for something else.
    """
    given: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for module, own, name in _imports_in(_without_notes(source)[0]):
        given[name].add((module, own))
    found = {
        name: (module, own) for name, ((module, own), *more) in given.items()
        if not more and name not in _USUAL_NAMES and (own != name or _NEEDS_MODULE_RE.fullmatch(module))
    }
    where, names = _where_set(source) if found else {}, {}
    for name, (module, own) in found.items():
        first, rows = own.partition(".")[0], where.get(name, ())
        others = [one for other, ones in given.items() if other != name for one in ones if first == other or own == one[1]]
        is_taken = first != name and first in where or any(one not in ((module, own), ("", first)) for one in others)
        if None in rows or is_taken and not module:
            continue
        needs_module = module and (is_taken or hasattr(builtins, own) or _NEEDS_MODULE_RE.fullmatch(module))
        names[name] = f"{module}.{own}" if needs_module else own, [*rows]
    return names


def _where_set(source: str) -> dict[str, set[Optional[tuple[int, int]]]]:
    """The rows of the functions that give something else to a name, None for the program around them."""
    tree, numbers = _tree(source)
    found: dict[str, set[Optional[tuple[int, int]]]] = defaultdict(set)
    todo: list[tuple[ast.AST, Optional[tuple[int, int]], bool]] = [(tree, None, False)]
    while todo:
        node, rows, is_method = todo.pop()
        for name in () if is_method else _names_set_by(node):
            found[name].add(None if isinstance(node, (ast.Global, ast.Nonlocal)) else rows)
        if rows is None and isinstance(node, (*_FUNCTIONS, ast.Lambda, *_COMPREHENSIONS)):
            rows = numbers[node.lineno], numbers[node.end_lineno]
        is_class = isinstance(node, ast.ClassDef)
        todo += [(child, rows, is_class and isinstance(child, _FUNCTIONS)) for child in ast.iter_child_nodes(node)]
    return found


def _names_set_by(node: ast.AST) -> list[str]:
    """The names that a node gives to something: `name = ..`, `def name(..)`, `except .. as name`, `global name`."""
    if isinstance(node, ast.Name):
        return [] if isinstance(node.ctx, ast.Load) else [node.id]
    if isinstance(node, (*_FUNCTIONS, ast.ClassDef, ast.ExceptHandler, *_CAPTURES)):
        return [name for name in (getattr(node, "name", None), getattr(node, "rest", None)) if name]
    return [node.arg] if isinstance(node, ast.arg) else node.names if isinstance(node, (ast.Global, ast.Nonlocal)) else []


def _with_own_names(*parts: str) -> list[str]:
    """The parts of a program, where what it imports with another name has its own (see _other_names())."""
    source, found, start = "".join(parts), [], 0
    names = _other_names(source)
    if not names:
        return [*parts]
    any_of, (text, strings, *_) = "|".join(map(re.escape, names)), _without_notes(source)
    imports, ends = [m.span() for m in _FROM_RE.finditer(text)], [m.end() for m in _NEW_ROW_RE.finditer(source)]
    # (not the name of an argument or of a method, nor the letters of r"..", f"{name!r}")
    uses = re.compile(
        rf"[ \t]+as[ \t]+(?P<given>{any_of})(?!\w)|(?<![\w.!])(?<!def )(?:{any_of})(?!\w|[\"']|[ \t]*=(?!=))"
    )

    def own_name(m: re.Match) -> str:
        at, (own, others) = start + m.start(), names[m["given"] or m[0]]
        if _inside(strings, at):
            return m[0]
        if _inside(imports, at):  # `import request as r`, but `from tarfile import open as unpack`
            return "" if m["given"] and source.endswith(own, 0, at) else m[0]
        row = bisect_right(ends, at) + 1
        return m[0] if m["given"] or any(first <= row <= last for first, last in others) else own

    for part in parts:
        found.append(uses.sub(own_name, part))
        start += len(part)
    return found


def _line_matches_rule(line: str, rule: Rule) -> bool:
    """
    True if a line is vulnerable for a rule: its pattern is there and none
    of the exceptions (pattern_not) is.
    """
    is_there = rule.pattern.search(line) is not None
    return is_there and (rule.pattern_not is None or rule.pattern_not.search(line) is None)


def scan(code: str, rules: list[Rule], before: str = "", after: str = "") -> list[dict]:
    """
    Scan source code, applying every rule: line by line or, if it has
    "scan": "statements", statement by statement (see _statements()), or with
    "scan": "uses" where the values that it is about do harm (see _Uses).

    If `code` is only a part of a file, `before` and `after` are the rest of
    it. Nothing is reported there, but they tell what is a string or a comment
    in `code`, where the values in its statements come from and what is done
    with them. `pattern_file`, `pattern_not_file` and `pattern_not_function`
    look at them too.

    For rules with find_var, the scanner first identifies all variables
    matching the find_var pattern across the file, then for each captured
    variable runs the main pattern, where VAR_PLACEHOLDER is a use of that
    variable (see _Code.lines_with()).
    For rules without find_var, runs the main pattern directly per line.

    What the line-scoped pattern_not can't see: a rule whose pattern_not_file
    matches anywhere in the source reports nothing (manual TLS hardening,
    autoescape=True, ...). pattern_not_function is for the checks of a value
    (escape(), secure_filename(), os.path.isfile(), ...): they only count in the
    function of the line, in those that call it or that it calls, and outside
    of all functions.

    What is only written, in a comment, in a docstring or in another string,
    neither is a finding nor hides one (see _Code).

    The lines that a patch adds above a statement to check its input are not
    findings, so patched code is not reported because of its own patches.
    """
    matches: list[dict] = []
    cut = None if before else _cut_string(code + after)
    if cut and cut.end() <= len(code) and _with_start(code + after) == code + after:  # it begins in a docstring
        code = re.sub(r"\S", " ", code[:cut.end()]) + code[cut.end():]
    as_it_is, (before, code, after) = _rows(code), _with_own_names(before, code, after)
    to_scan = code
    for check in {rem.check for rule in rules for rem in rule.remediations if rem.check}:
        to_scan = check.sub(lambda m: re.sub(r"\S", " ", m.group(0)), to_scan)
    lines = _rows(to_scan)
    text = _Code(to_scan, before, after)
    with_checks = text if to_scan == code else _Code(code, before, after)
    whole = _Code(before + to_scan + after) if before or after else text
    # (all of it is a comment for `# users\nimport sqlite3\n..`, a program in one row)
    whole_text = whole.text if whole.text.strip() else before + to_scan + after

    modules = frozenset().union(*(rule.modules for rule in rules))
    with_names, named = text.full_names(modules)
    if whole is not text:
        whole.full_names(modules)
    all_names = "\n".join(text.row(with_names, row).text for row in named)

    statements = None
    # Rows of the rules with "calls", what they say of them, and the first one that did
    told: dict[tuple[int, str], str] = {}

    def look_for(rule: Rule) -> list[dict]:
        nonlocal statements
        matches: list[dict] = []
        found: set[int] = set()  # the lines
        checks: list[int] = []  # .. of the file with what pattern_not_function looks for
        if rule.pattern_file is not None and not rule.pattern_file.search(whole_text):
            return matches
        if rule.pattern_not_file is not None and any(with_checks.rows_with(rule.pattern_not_file)):
            return matches
        if rule.statements:
            if statements is None:
                try:
                    statements = _statements(code, before, after)
                except Exception as e:  # the other rules must find what they can, anyway
                    print(f"# statements not read: {e!r}", file=sys.stderr)
                    statements = []
            matches += _match_statements(statements, rule, _rows(code))
            return matches
        if rule.uses:
            for m, row, var, does in with_checks.harm_of(rule.pattern):
                if lines[row].strip():
                    finding = _finding(rule, m, row + 1, lines[row], var)
                    categories = {OWASP_CODE_MAP[_category_of(what)] for what in does}
                    finding["owasp"] = sorted(categories) or finding["owasp"]
                    finding["cwe"] = sorted(does & _WEAKNESSES.keys()) or finding["cwe"][:1]
                    matches.append(finding)
            return matches
        if rule.by_name or rule.check:
            rows_found = with_checks.found_by(rule)
            for m, row in rows_found or ():
                if lines[row].strip() and told.setdefault((row, rule.description), rule.rule_id) == rule.rule_id:
                    matches.append(_finding(rule, m, row + 1, lines[row]))
            if rows_found is not None or not rule.pattern.pattern:
                return matches
        if rule.find_var is None:
            is_there = not rule.is_plain or rule.pattern.search(text.all_rows)
            if not is_there and not rule.pattern.search(all_names):
                return matches
            others = (row for row in named if row not in found)
            places = [(None, text.lines, range(len(lines) if is_there else 0), text.find)]
            places.append((None, with_names, others, text.find_names))
        else:
            # Variable tracking: find all variables, scan with each.
            places = []
            for var, owner, scopes in whole.variables(rule.find_var):
                shown, rows = text.lines_with(var, owner, scopes)
                rows = rows if rule.is_about_var else range(len(lines))
                places.append((var, shown, rows, text.find))
        for var, shown, rows, find in places:
            for row in rows:
                line = text.row(shown, row)
                m = find(rule.pattern, row, line, "pattern" in rule.in_strings)
                if m is not None and rule.pattern_not is not None:
                    is_right = text.search(rule.pattern_not, row, line, "pattern_not" in rule.in_strings)
                    m = None if is_right else m
                if m is not None and rule.calls:
                    if with_checks.gives_only(rule.calls, row, _WHOLE if rule.only_joined else _KNOWN):
                        m = None
                if m is not None and rule.unless and with_checks.is_right(rule.unless, row):
                    m = None
                if m is not None and rule.pattern_near is not None:
                    m = m if rule.pattern_near.search(with_checks.near(row)) else None
                if m is not None and rule.pattern_not_function is not None:
                    checks = checks or [*with_checks.rows_with(rule.pattern_not_function)]
                    m = None if with_checks.is_told(row, checks) else m
                if m is not None:
                    found.add(row)
                    matches.append(_finding(rule, m, row + 1, lines[row], var))
                    if var:  # not the marks
                        its, spans = text.row(text.lines, row).text, map(m.span, range(1, m.re.groups + 1))
                        matches[-1]["captures"] = [its[a:b] if a >= 0 else None for a, b in spans]
        return matches

    for rule in rules:
        try:
            matches += look_for(rule)
        except Exception as e:  # the other rules must find what they can, anyway
            print(f"# {rule.rule_id} not used: {e!r}", file=sys.stderr)
    for match in matches:
        match["code"] = as_it_is[match["line"] - 1]
    return matches


def _finding(rule: Rule, m: Optional[re.Match], line: int, code: str, var: Optional[str] = None) -> dict:
    return {
        "rule_id": rule.rule_id,
        "description": rule.description,
        "owasp": list(rule.owasp),
        "cwe": list(rule.cwe),
        "line": line,
        "code": code,
        "captures": list(m.groups()) if m else [],
        "captured_var": var,
        "comment": rule.primary_comment(),
    }


def _match_statements(statements: list[tuple], rule: Rule, lines: list[str]) -> list[dict]:
    """
    What a "scan": "statements" rule finds. The line is the one where the last
    value that the pattern matched gets into its string or, if that is not one
    of the lines to scan (None), the one of the statement. Then the statement is
    searched again without this value, for those that get in on other lines.
    """
    found: dict[int, dict] = {}
    for text, marks, line in statements:
        m = rule.pattern.search(text)
        if m is None or rule.pattern_not and rule.pattern_not.search(text):
            continue
        here: dict[Optional[int], re.Match] = {}
        while m:
            values = [where for at, where in marks if m.start() <= at < m.end()]
            here[values[-1] if values else None] = m
            if not values:  # (nothing to take out of the text: it would match again)
                break
            others = []
            for at, where in marks:
                if where and where not in here and where not in found:
                    others.append((at, where))
                else:
                    end = text.index("}", at) + 1
                    text = text[:at] + "0" * (end - at) + text[end:]
            m, marks = rule.pattern.search(text) if others else None, others
        if len(here) > 1:
            here.pop(None, None)
        for where, m in here.items():
            where = where or line
            if where:
                found.setdefault(where, _finding(rule, m, where, lines[where - 1]))
    return [found[line] for line in sorted(found)]


# ---------------------------------------------------------------------------
# Remediation
# ---------------------------------------------------------------------------
# Comments and string literals, closed or not. Purely lexical, so it also works
# on fragments that don't parse.
_LITERAL_RE = _Regex(
    r"#[^\n]*"
    r"|(?P<prefix>(?<!\w)[a-zA-Z]{1,2})?(?:"
    r"'''(?:\\.|[^\\])*?(?:'''|\Z)"
    r'|"""(?:\\.|[^\\])*?(?:"""|\Z)'
    r"|'(?:\\.|[^'\\\n])*'?"
    r'|"(?:\\.|[^"\\\n])*"?'
    r")",
    re.DOTALL,
)
# What must stay above the imports: the module docstring with the comments
# before it or, without a docstring, the shebang and encoding lines (and what
# a notebook cell starts with, like `%%time`).
_PROLOGUE_RE = _Regex(
    r"(?:[ \t\f]*(?:#[^\n]*)?\n)*"
    r"[rRuU]?(?:'''(?:\\.|(?!''')[^\\])*'''|\"\"\"(?:\\.|(?!\"\"\")[^\\])*\"\"\""
    r"|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\")[ \t]*(?:#[^\n]*)?\n"
    r"(?:[ \t]*\n)?"
    r"|(?:[ \t\f]*(?:#[^\n]*)?\n)?[ \t\f]*#[^\n]*?coding[:=][^\n]*\n"
    r"|(?:#!|# Databricks notebook source|(?:[ \t]*\n)*%%)[^\n]*\n",
    re.DOTALL,
)
_FUTURE_IMPORT_RE = _Regex(
    r"^from[ \t]+__future__[ \t]+import[ \t]*(?:\([^)]*\)|(?:[^\n]*\\\n)*)[^\n]*\n(?:[ \t]*\n)?",
    re.MULTILINE,
)
# Blank lines and comments, if an import follows.
_BEFORE_IMPORTS_RE = _Regex(r"(?:[ \t\f]*(?:#[^\n]*)?\n)*(?=(?:import|from)[ \t])")
_IMPORT_RE = _Regex(r"^(?:import|from)[ \t]", re.MULTILINE)
# A line that does something, like `sys.path.insert(..)` or `!pip install ..`.
# Not so `app = Flask(__name__)`, which only gives a name to a new object.
_RUNS_RE = _Regex(
    r"^[ \t]*(?!(?:import|from|def|class|except)\b|\w+[ \t]*=(?!=))(?:[^\s#@][^\n#]*[(\[]|[!%])"
    r"|^[ \t]*(?:(?:import|from)\b|\w+[ \t]*=)[^\n#;]*;[^\n#]*[(\[]",
    re.MULTILINE,
)

# Commands in a notebook: `%matplotlib inline`, `!pip install flask`, `files = !ls`, `len?`.
_MAGIC_RE = _Regex(
    r"^([ \t]*(?:\w[\w.,\[\] \t]*=[ \t]*)?)(?=%%?[a-zA-Z]|!|\?|[\w.%*]+\?\??[ \t]*$)", re.MULTILINE
)
# Functions that will run in another interpreter, without the imports at the
# top of their file (operators of Airflow, components of Kubeflow).
_RUNS_ELSEWHERE_RE = _Regex(
    r"(?:Virtualenv|ExternalPython)Operator\b|\bkfp\b|\bgetsource\("
    r"|@task\.\w*(?:virtualenv|external_python|docker|kubernetes)\b"
)


_OPENING_RE = _Regex(r"#[^\r\n]*|(?P<prefix>(?<!\w)[a-zA-Z]{1,2})?(?P<quotes>'''|\"\"\"|['\"])")
_IN_BRACES_RE = _Regex(_OPENING_RE.pattern + r"|(?P<sign>[()\[\]{}:\n])")


class _Literal(NamedTuple):
    """A comment or a string, closed or not."""
    start: int
    end: int
    prefix: str
    quotes: str  # (of a comment: none)
    is_closed: bool
    spans: list[tuple[int, int]]  # without what an f-string has in braces


@lru_cache(maxsize=4)  # asked again for every rule
def _literals(text: str, has_rows: bool = True) -> list[_Literal]:
    """The comments and the strings. Without `has_rows` every string ends with its row."""
    found, pos, in_vain = [], 0, [0]
    while m := _OPENING_RE.search(text, pos):
        found.append(_literal_at(text, m, in_vain, has_rows))
        pos = found[-1].end
    return found


def _literal_at(text: str, m: re.Match, in_vain: list[int], has_rows: bool = True, depth: int = 0) -> _Literal:
    """
    The comment or the string that starts at `m`. `in_vain` has the number of letters read
    so far after braces that nobody closes: `f"{f"{f"{` can be read in too many ways.
    """
    start, pos, quotes = m.start(), m.end(), m.group("quotes")
    prefix = (m.group("prefix") or "").lower()
    if quotes is None:
        return _Literal(start, pos, prefix, "", True, [m.span()])
    if len(quotes) == 3 and not has_rows:
        quotes, pos = quotes[0], pos - 2
    skip = r"\\N\{[^{}\n]*\}|\\[^{]|\{\{?" if "f" in prefix or "t" in prefix else r"\\."
    stop = quotes if len(quotes) == 3 else rf"{quotes}|\n"
    marks = re.compile(f"{skip}|(?P<stop>{stop})", re.DOTALL)
    spans, first = [], start
    end, is_closed = len(text), False
    while mark := marks.search(text, pos):
        pos = mark.end()
        if mark.group("stop"):
            is_closed = mark.group(0) == quotes
            end = pos if is_closed else mark.start()
            break
        is_code = mark.group(0) == "{" and depth < 5  # (f-strings in f-strings)
        is_code = is_code and in_vain[0] < 20 * len(text) + 10_000
        inside = _in_braces(text, pos, len(quotes) == 3, depth, in_vain) if is_code else None
        if inside:  # (else the brace is not closed)
            spans += (first, mark.start()), *inside[1]
            first, pos = inside[0], inside[0] + 1  # (what follows the brace is in the span)
    return _Literal(start, end, prefix, quotes, is_closed, [*spans, (first, end)])


def _in_braces(
    text: str, pos: int, has_rows: bool, above: int, in_vain: list[int]
) -> Optional[tuple[int, list[tuple[int, int]]]]:
    """
    The brace that closes the one before `pos` in an f-string, and the spans of
    the strings before it: since Python 3.12 they can have the same quotes.
    """
    spans, depth, is_format, start = [], 0, False, pos
    while m := _IN_BRACES_RE.search(text, pos):
        pos, sign = m.end(), m.group("sign")
        if sign is None and is_format:  # `{number:#x}`
            pos = m.start() + 1
        elif sign is None:
            literal = _literal_at(text, m, in_vain, depth=above + 1)
            pos = literal.end
            if not literal.is_closed or not literal.quotes and not has_rows:
                break
            spans += literal.spans
        elif sign == "}" and depth == 0:
            return m.start(), spans
        elif sign in "([{":
            depth += 1
        elif sign in ")]}":
            depth -= 1
        elif sign == ":" and depth == 0:
            is_format = True
        if depth < 0 or sign == "\n" and not has_rows:
            break
    in_vain[0] += pos - start
    return None


@lru_cache(maxsize=4)
def _literal_spans(text: str, has_rows: bool = True) -> list[tuple[int, int]]:
    """Spans of comments and strings, except what f-strings have in braces."""
    return [span for literal in _literals(text, has_rows) for span in literal.spans]


@lru_cache(maxsize=4)
def _blank_comments(text: str) -> str:
    """Replace comments (not the `#!` line, nor a `#` in a string) with spaces."""
    return _blank(text, [c for c in _comments(text) if not text.startswith("#!", c[0])])


def _comments(text: str, has_rows: bool = True) -> list[tuple[int, int]]:
    return [(c.start, c.end) for c in _literals(text, has_rows) if not c.quotes]


def _blank(text: str, spans: Iterable[tuple[int, int]]) -> str:
    """The text with spaces in the place of what is in the (sorted) spans."""
    pieces, last = [], 0
    for start, end in spans:
        pieces += text[last:start], re.sub(r"\S", " ", text[start:end])
        last = end
    return "".join(pieces) + text[last:]


def _inside(spans: list[tuple[int, int]], pos: int) -> bool:
    """True if `pos` falls after the start of one of the (sorted) spans."""
    i = bisect_right(spans, (pos, -1)) - 1
    return i >= 0 and pos < spans[i][1]


# A bracket, or a word at the start of a row that can't be in brackets: one of the
# rows above is not finished (yet).
_BRACKET_RE = _Regex(
    r"(?P<bracket>[()\[\]{}])|^[ \t]*(?:(?:def|class|return|raise|with|while|try|except|finally|elif|del"
    r"|assert|pass|break|continue|global|nonlocal|import)\b|from[ \t]+[\w.]+[ \t]+import\b|@\w)",
    re.MULTILINE,
)


@lru_cache(maxsize=4)
def _brackets(text: str) -> tuple[list[int], list[int]]:
    """Positions of the brackets, and how many are open after each of them."""
    literals = _literal_spans(text)
    positions, depths = [], []
    depth = 0
    for m in _BRACKET_RE.finditer(text):
        if not _inside(literals, m.start()) and (depth or m.group("bracket")):
            sign = m.group("bracket")
            depth = 0 if sign is None else depth + 1 if sign in "([{" else max(depth - 1, 0)
            positions.append(m.start())
            depths.append(depth)
    return positions, depths


def _depth(text: str, pos: int) -> int:
    """How many brackets are open before `pos`."""
    positions, depths = _brackets(text)
    i = bisect_left(positions, pos) - 1
    return depths[i] if i >= 0 else 0


# A string that is a statement by itself: nothing before it on its line, or
# only the start of a function or class, and nothing after it.
_BEFORE_NOTE_RE = _Regex(r"[ \t\f]*(?:(?:(?:async[ \t]+)?def|class)\b[^\n]*:[ \t]*)?$")
_AFTER_NOTE_RE = _Regex(r"[ \t\f]*(?:[;#\r\n]|\Z)")
_RAW_NOTEBOOK_RE = _Regex(r"\s*\{\s*\"(?:cells|metadata|nbformat)\"\s*:")


@lru_cache(maxsize=4)
def _without_notes(text: str) -> tuple[str, list[tuple[int, int]]]:
    """
    The code with spaces in the place of what Python doesn't run (comments,
    docstrings and other strings that are statements by themselves), and the
    spans of the strings that are left.
    """
    if _RAW_NOTEBOOK_RE.match(text):  # all its code is in strings
        return text, []
    # If the quotes of a docstring are missing, it can't be told which ones open a
    # string and which ones close it.
    has_rows = all(literal.is_closed or len(literal.quotes) == 1 for literal in _literals(text))
    notes = []
    for literal in _literals(text, has_rows):
        row = text.rfind("\n", 0, literal.start) + 1
        if not literal.quotes:
            if literal.start or not text.startswith("#!"):
                notes.append((literal.start, literal.end))
        elif (
            has_rows and literal.prefix in ("", "r", "u") and _AFTER_NOTE_RE.match(text, literal.end)
            and _BEFORE_NOTE_RE.match(text[row:literal.start]) and _starts_statement(text, row)
        ):
            notes.append((literal.start, literal.end))
    text = _blank(text, notes)
    return text, _literal_spans(text, has_rows)


def _starts_statement(text: str, pos: int) -> bool:
    """False if the line that starts at `pos` goes on from the one above."""
    positions, depths = _brackets(text)
    i = bisect_left(positions, pos) - 1
    return not text.endswith("\\\n", 0, pos) and (i < 0 or depths[i] == 0)


def _is_under(text: str, pos: int, opening: re.Pattern) -> bool:
    """True if a line like `opening` starts one of the blocks around `pos`."""
    literals = _literal_spans(text)
    end = text.find("\n", pos)
    start = (end if end >= 0 else len(text)) + 1
    indent = sys.maxsize
    for line in reversed(text[:start - 1].split("\n")):
        start -= len(line) + 1
        bare = line.lstrip()
        if (
            len(line) - len(bare) < indent and bare and bare[0] not in "#)]}"
            and not _inside(literals, start)  # the text of a string
        ):
            if opening.match(bare):
                return True
            indent = len(line) - len(bare)
            if re.match(r"(?:elif|else|except|finally)\b", bare):
                indent += 1  # then the `if` or `try` it belongs to
    return False


def _readings(source: str) -> dict[str, None]:
    """The code as it is and, if it is of a notebook, without its commands."""
    return dict.fromkeys((source, _MAGIC_RE.sub(r"\g<1>0  #", source)))


def _compiles(source: str) -> bool:
    for text in _readings(source):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                compile(text, "<redlyne>", "exec", dont_inherit=True)
            return True
        except (SyntaxError, ValueError, OverflowError, RecursionError, MemoryError):
            pass
    return False


def _import_row(source: str, imports: list[str]) -> int:
    """
    Row (0-based) of a file where new imports can go: with the other imports
    if the file starts with them, else as high up as possible.
    """
    prologue = _PROLOGUE_RE.match(source)
    end = prologue.end() if prologue else 0
    spans = _literal_spans(source)
    for m in _FUTURE_IMPORT_RE.finditer(source):
        if not _inside(spans, m.start()):
            end = max(end, m.end())
    others = _BEFORE_IMPORTS_RE.match(source, end)
    top = row = others.end() if others else end
    # What the program does between its imports, like `sys.path.insert(..)` or
    # `monkey.patch_all()`, the new ones may need as well. They must still come
    # before the first use of what they import.
    names = "|".join(_Names("\n".join(imports)).bindings)
    used = re.compile(
        rf"^(?![ \t]*(?:import|from)\b)[^\n]*\b(?:{names})\b", re.MULTILINE
    ).search(source, top)
    # Where the packages of others are, may even be up to a module that it imports.
    # So what comes with one of them (markupsafe with Flask) goes to its import.
    roots = {re.split(r"[ .]", i)[1] for i in imports}
    roots.difference_update(getattr(sys, "stdlib_module_names", ()))
    package = "|".join("flask" if r == "markupsafe" else r for r in roots)
    runs, seen = False, top
    for m in _IMPORT_RE.finditer(source, top, used.start() if used else top):
        runs = runs or bool(_RUNS_RE.search(source, seen, m.start()))
        seen = m.start()
        found = package and re.match(rf"\w+[ \t]+(?:{package})\b", source[seen:m.end() + 40])
        if (runs or found) and not _inside(spans, seen) and _starts_statement(source, seen):
            row, runs, package = seen, False, "" if found else package
    return source.count("\n", 0, row)


def _indented(source: str, imports: list[str]) -> list[str]:
    """The imports like the first line of code. (All of a notebook cell may be indented.)"""
    m = re.match(r"(?:[ \t]*(?:(?:#|%%)[^\n]*)?\n)*([ \t]*)", source)
    return [m.group(1) + i for i in imports]


def insert_imports(source: str, imports: list[str]) -> str:
    """Add import statements to a whole file."""
    if not imports:
        return source
    rows = source.split("\n")
    row = _import_row(source, imports)
    return "\n".join(rows[:row] + imports + rows[row:])


class _Names:
    """
    What the names of a file are bound to, so that patches don't fall for
    look-alikes: after `from numpy import random` or `secrets = load()`,
    `random` and `secrets` are not the modules the patch is about.
    """

    MODULE = (0, sys.maxsize)

    def __init__(self, source: str, folder: Optional[Path] = None):
        # Where the modules of the program may be: next to the file or, if its
        # main file is further up, there.
        self.folders = [folder, *folder.absolute().parents] if folder else []
        # name → [(scope, kind, what)]. The scope is the first and last line of
        # the function (or MODULE). Kind and what are ("import", "html.escape"),
        # ("value", <right side of the assignment>) or ("other", None) for
        # parameters, loop variables, functions, ...
        self.bindings: dict[str, list[tuple]] = {}
        self.imports: dict[str, int] = {}  # module-level statement → its line
        # Imports in functions: (name, scope, line from which it is there for sure).
        self.local_imports: list[tuple[str, tuple, int]] = []
        self.shared: set[str] = set()  # declared global or nonlocal
        self.used: set[str] = set()
        self.scopes = {self.MODULE}
        if re.search(r"^[ \t]*%(?:run|pylab)\b", source, re.MULTILINE):
            self._bind("*", self.MODULE, "import", "%run.*")  # brings names, too
        for text in _readings(source):
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    tree = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                continue
            self._read_tree(tree)
            return
        self._read_lines(source)

    def _bind(self, name: str, scope: Optional[tuple], kind: str, what=None) -> None:
        if scope:  # there is none for class bodies: only the body itself sees their names
            self.bindings.setdefault(name, []).append((scope, kind, what))

    def _bind_import(
        self, module: str, name: str, alias: str, scope: Optional[tuple], line: Optional[int]
    ) -> None:
        """`from module import name as alias`, or `import name as alias`."""
        bound = alias or (name if module else name.split(".")[0])
        if module:
            self._bind(bound, scope, "import", f"{module}.{name}")
        else:
            self._bind(bound, scope, "import", name if alias else bound)
        if scope and scope != self.MODULE:
            self.local_imports.append((bound, scope, line or sys.maxsize))
        elif line and not alias:
            statement = f"from {module} import {name}" if module else f"import {name}"
            self.imports.setdefault(statement, line)

    def _read_tree(self, tree: ast.Module) -> None:
        # Statements that always run: those right in the module or in a function.
        direct = {id(node) for node in tree.body}
        done: set[int] = set()  # assignment targets already recorded
        todo: list[tuple] = [(tree, self.MODULE)]
        while todo:
            node, scope = todo.pop()
            inner = scope
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._bind(node.name, scope, "other")
                inner = (node.lineno, node.end_lineno)
                self.scopes.add(inner)
                direct.update(id(child) for child in node.body)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                self.shared.update(node.names)
            elif isinstance(node, ast.ClassDef):
                self._bind(node.name, scope, "other")
                inner = None
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                module = ""
                if isinstance(node, ast.ImportFrom):
                    module = "." * node.level + (node.module or "")
                line = node.lineno if id(node) in direct else None
                for a in node.names:
                    self._bind_import(module, a.name, a.asname or "", scope, line)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    names, base = [], target
                    while isinstance(base, ast.Attribute):
                        names.append(base.attr)
                        base = base.value
                    if isinstance(base, ast.Name):
                        done.add(id(target))
                        name = ".".join([base.id, *reversed(names)])
                        self._bind(name, scope, "value", node.value)
            elif isinstance(node, ast.Name):
                if isinstance(node.ctx, ast.Load):
                    self.used.add(node.id)
                elif id(node) not in done:
                    self._bind(node.id, scope, "other")
            elif isinstance(node, ast.arg):
                self._bind(node.arg, scope, "other")
            elif isinstance(getattr(node, "name", None), str) and not isinstance(node, ast.alias):
                self._bind(node.name, scope, "other")  # except ... as name, case name
            todo += [(child, inner) for child in ast.iter_child_nodes(node)]

    def _read_lines(self, source: str) -> None:
        """Fallback for code that doesn't parse. It sees most names, not their scope."""
        source = re.sub(  # what is imported in parentheses goes on one line
            r"(?<=\bimport)\s*\(([^()]*)\)",
            lambda m: " " + " ".join(m.group(1).split()) + "\n" * m.group(0).count("\n"),
            _blank_comments(source),
        )
        self.used.update(re.findall(r"\w+", source))
        # Functions, classes, parameters, loop variables, what is deleted and what
        # is before `=` in lines like `a, b =`, `a +=` and `a: int =`.
        for names in re.findall(
            r"(?m)\bdef\s+(\w+)\s*\(((?:[^()]|\([^()]*\))*)|\bclass\s+(\w+)|\bfor\b([^:\n]*?)\bin\b"
            r"|\bas[ \t]+(\w+)[ \t]*[,:)]|^[ \t]*(\w+(?:[ \t]*,[ \t]*\w+)+)[ \t]*=(?!=)"
            r"|^[ \t]*(\w+)[ \t]*(?:[-+*/%@&|^<>]+|:[^=\n]+)=|^[ \t]*(?:del|global)[ \t]([^\n;]+)",
            re.sub(r"\[(?:[^\[\]]|\[[^\[\]]*\])*\]", "", source),  # (without type hints)
        ):
            for name in re.findall(r"(?:^|[,(])[\s*]*(\w+)", ",".join(names)):
                self._bind(name, self.MODULE, "other")
        literals, start = _literal_spans(source), 0
        for number, line in enumerate(source.split("\n"), start=1):
            in_string = _inside(literals, start)
            start += len(line) + 1
            m = re.match(r"(\s*)(?:from\s+([\w.]+)\s+)?import\s+([^;]+)", line)
            if m:
                # An indented one may be in any function. One in a string imports
                # nothing, but if the string ends sooner than it seems to, it may.
                scope, at = ((1, sys.maxsize), None) if m.group(1) else (self.MODULE, number)
                if in_string:
                    at = None
                for part in m.group(3).strip(" \t\r\\").split(","):
                    name, _, alias = " ".join(part.split()).partition(" as ")
                    if name:
                        self._bind_import(m.group(2) or "", name, alias, scope, at)
                continue
            m = re.match(r"(?:.*:)?\s*([\w.]+)\s*=(?!=)(.*)", line)
            if m:
                self._bind(m.group(1), self.MODULE, "value", m.group(2).strip())

    def refers_to(self, name: str, origin: str) -> bool:
        """
        False if the file binds `name` to anything but `origin`: a module, a
        builtin or, with a dot, something imported from a module.
        """
        found = self.bindings.get(name)
        if not found and "." in origin:  # it may come from any `import *`
            found, origin = self.bindings.get("*"), origin.rpartition(".")[0] + ".*"
        for _, kind, what in found or []:
            # `yaml = None` is how a missing optional dependency is handled.
            missing = kind == "value" and isinstance(what, ast.Constant) and what.value is None
            if (kind, what) != ("import", origin) and not missing:
                return False
        return True

    def can_import(self, statement: str) -> bool:
        """False if the imported name is already used for something else."""
        for name, found in _Names(statement).bindings.items():
            origin = found[0][2]
            if not self.refers_to(name, origin) and name in self.bindings:
                return False
            # It may come from an `import *`, if not from this module. (Flask has
            # no other function with the name of one that patches import.)
            stars = {what for _, _, what in self.bindings.get("*", [])}
            if ("." in origin or name in self.used) and name not in self.bindings and (
                stars - {"flask.*", origin.rpartition(".")[0] + ".*"}
            ):
                return False
            # The program may have a module of its own that is called the same.
            module = origin.split(".")[0]
            if any(
                (folder / f"{module}.py").is_file() or (folder / module / "__init__.py").is_file()
                for folder in self.folders
            ):
                return False
        return True

    def has_import(self, statement: str, line: int) -> bool:
        """True if the file has this import above `line`."""
        return any(
            # (`import os.path` also gives `os`)
            (i == statement or i.startswith(statement + ".")) and at < line
            for i, at in self.imports.items()
        )

    def hides_import(self, statement: str, line: int) -> bool:
        """
        True if a function around `line` imports the same name, maybe further
        down: until then the name has no value there, whatever the module has.
        """
        return any(
            first <= line <= last and line <= since and name in _Names(statement).bindings
            for name, (first, last), since in self.local_imports
        )

    def comes_from(self, name: str, origin: re.Pattern, line: int) -> bool:
        """
        True if `name`, as seen from `line`, is only ever assigned from `origin`,
        and not only from what its group `default` matches.
        """
        if name in self.shared:
            return False
        around = [s for s in self.scopes if s[0] <= line <= s[1]]
        for scope in sorted(around, reverse=True):  # innermost first
            found = [b for b in self.bindings.get(name, []) if b[0] == scope]
            if found:
                try:
                    matches = [
                        kind == "value"
                        and origin.fullmatch(what if isinstance(what, str) else ast.unparse(what))
                        for _, kind, what in found
                    ]
                except (RecursionError, AttributeError):
                    return False  # a very long expression, or no ast.unparse (Python 3.8)
                return all(matches) and any(m.groupdict().get("default") is None for m in matches)
        return False


class _Patch:
    """
    A piece of code being patched. `before` and `after` are the rest of the
    file: they never change, but they decide whether a rewrite is safe.
    """

    def __init__(
        self, code: str, matches: list[dict], before: str, after: str, folder: Optional[Path]
    ):
        self.code = code
        self.imports: list[str] = []
        self.before, self.after = before, after
        self.original = _blank_comments(before + code + after)
        self.names = _Names(before + code + after, folder)

        # Reported line → rows (0-based) it takes up in self.code, updated as
        # patches add lines.
        starts = [0, *(m.end() for m in _LINE_END_RE.finditer(code))]
        first_rows = {
            m["line"]: code.count("\n", 0, starts[m["line"] - 1]) for m in matches
        }
        self.rows = {line: {row} for line, row in first_rows.items()}
        # Reported line → its line number in the whole file.
        self.file_line = {
            line: before.count("\n") + row + 1 for line, row in first_rows.items()
        }

        # How to compile the code: in its file or, if it is a fragment, inside
        # a function. None if it doesn't compile to begin with.
        self.frame = next((f for f in (
            lambda c, imports: insert_imports(before + c + after, imports),
            lambda c, _: "def _():\n" + textwrap.indent(c, " "),
            lambda c, _: "async def _():\n" + textwrap.indent(c, " "),
        ) if _compiles(f(code, []))), None)

    def apply(self, rem: Remediation, var: Optional[str], reported: list[int]) -> None:
        """Apply one directive to the reported lines, wherever it is safe."""
        if not all(self.names.refers_to(u.rpartition(".")[2], u) for u in rem.uses):
            return
        if not all(self.names.can_import(i) for i in rem.imports_required):
            return
        if rem.imports_required and _RUNS_ELSEWHERE_RE.search(self.original):
            return
        if rem.when_file and not rem.when_file.search(self.original):
            return
        if any(p.search(self.original) for p in rem.unless_file):
            return
        line = min(self.file_line[n] for n in reported)
        imports = [i for i in rem.imports_required if not self.names.has_import(i, line)]

        pattern, replacement = rem.source, rem.replacement
        if var:
            if "VAR_PLACEHOLDER" in pattern.pattern:
                pattern = re.compile(pattern.pattern.replace("VAR_PLACEHOLDER", re.escape(var)))
            replacement = replacement.replace("VAR_PLACEHOLDER", var)

        document = self.before + self.code + self.after
        hits = []
        lines = {
            row: line for line in (self.rows if rem.other_lines else reported)
            for row in self.rows[line]
        }
        literals = _literal_spans(document)
        checked = {c.end() for c in rem.check.finditer(document)} if rem.check else ()
        begin, end = len(self.before), len(self.before) + len(self.code)
        # The pattern sees the whole file: a call or a string may start above
        # the code, or end below it.
        for m in pattern.finditer(document, begin):
            if m.start() >= end:
                break
            new = m.expand(replacement)
            if m.end() > end or new == m.group(0) or _inside(literals, m.start()):
                continue
            if m.start() in checked:
                continue  # patched already
            first = document.count("\n", begin, m.start())
            span = range(first, first + m.group(0).count("\n") + 1)
            line = next((self.file_line[lines[row]] for row in span if row in lines), None)
            if line is None or any(self.names.hides_import(i, line) for i in rem.imports_required):
                continue
            if rem.var_from and not self.names.comes_from(m.group("var"), rem.var_from, line):
                continue
            if rem.unless_under and _is_under(document, m.start(), rem.unless_under):
                continue
            if "\n" in new and not _starts_statement(document, m.start()):
                continue  # no place for new lines
            hits.append((m.start() - begin, m.end() - begin, new))

        if hits and rem.leaves_no:
            patched = document
            for start, end, new in reversed(hits):
                patched = patched[:begin + start] + new + patched[begin + end:]
            if rem.leaves_no.search(_blank_comments(patched)):
                return
        self._replace(hits, imports)

    def _replace(self, hits: list[tuple[int, int, str]], imports: list[str]) -> None:
        """Make the replacements (sorted by position) that leave code that compiles."""
        if hits and not self._commit(hits, imports) and len(hits) > 1:
            if not _compiles(self.frame(self.code, self.imports + imports)):
                return
            middle = len(hits) // 2
            self._replace(hits[middle:], imports)  # first, or positions would move
            self._replace(hits[:middle], imports)

    def _commit(self, hits: list[tuple[int, int, str]], imports: list[str]) -> bool:
        """Make all the replacements, or none if the code would stop compiling."""
        code, rows = self.code, self.rows
        imports = self.imports + [i for i in imports if i not in self.imports]
        for start, end, new in reversed(hits):
            first = code.count("\n", 0, start)
            last = first + code.count("\n", start, end)
            shift = new.count("\n") - (last - first)
            if shift:
                rows = {
                    line: {
                        r for row in now for r in (
                            [row] if row < first
                            else [row + shift] if row > last
                            else range(first, last + shift + 1)
                        )
                    }
                    for line, now in rows.items()
                }
            code = code[:start] + new + code[end:]
        if self.frame and not _compiles(self.frame(code, imports)):
            return False
        self.code, self.rows, self.imports = code, rows, imports
        return True


def remediate(
    code: str, matches: list[dict], rules: list[Rule],
    before: str = "", after: str = "", folder: Optional[Path] = None,
) -> tuple[str, list[str]]:
    """
    Apply remediation patches to source code based on matched rules.

    Every remediation directive of a matched rule is applied to the lines that
    rule reported. A directive that isn't safe there, or that would leave code
    that no longer compiles, is skipped. When `code` is only a part of a file,
    `before` and `after` are the rest of it; `folder` is where the file is.

    Returns (patched_code, imports_to_add): the caller is responsible for
    inserting the imports (see `insert_imports` and `build_edit`).
    """
    if not matches:
        return code, []

    # A few ids are shared by more than one rule: keep them all.
    rules_by_id: dict[str, list[Rule]] = {}
    for rule in rules:
        rules_by_id.setdefault(rule.rule_id, []).append(rule)
    groups: dict[tuple[str, Optional[str]], list[dict]] = {}
    for m in matches:
        groups.setdefault((m["rule_id"], m.get("captured_var")), []).append(m)

    patch = _Patch(code, matches, before, after, folder)
    for (rule_id, var), found in groups.items():
        same_id = rules_by_id.get(rule_id, [])
        for rule in same_id:
            reported = [
                m["line"] for m in found
                if len(same_id) == 1 or _line_matches_rule(_marked(m["code"], var), rule)
            ]
            for rem in rule.remediations if reported else []:
                patch.apply(rem, var, reported)

    return patch.code, patch.imports


def build_edit(
    code: str, patched: str, imports: list[str], before: str = "", after: str = ""
) -> Optional[dict]:
    """
    What an editor has to do to apply a patch: replace the analysed lines with
    `code` and, when the imports belong further up in the file, insert
    `imports` at the start of line `imports_line` (0-based).
    """
    if patched == code:
        return None
    document = before + patched + after
    row = _import_row(document, imports)
    imports = _indented(document, imports)
    first = before.count("\n")
    if imports and row >= first:
        rows = patched.split("\n")
        patched = "\n".join(rows[:row - first] + imports + rows[row - first:])
        imports = []
    return {
        "code": patched,
        "imports": "".join(i + "\n" for i in imports),
        "imports_line": row,
    }


# ---------------------------------------------------------------------------
# Statements, for the rules with "scan": "statements"
# ---------------------------------------------------------------------------
# A query can be built from values in many ways: f-string, `+`, `%`, .format(),
# .join(), `+=`, on one line or on many, in the call or above it. Line by line a
# rule would need a pattern for each of them. These rules get whole statements
# instead, on one line and with every string as it will be:
#
#     sql = "SELECT * FROM users"       sql = «SELECT * FROM users»
#     if name:
#         sql += (                      sql += «SELECT * FROM users WHERE name = '{name}'»
#             " WHERE name = '%s'"
#             % name)
#     cur.execute(sql)                  cur.execute(«SELECT * FROM users WHERE name = '{name}'»)
#
# `{..}` is a value that the code doesn't tell, and the expression it comes from,
# traced back to where it is set. What can't do harm is not in braces: numbers
# (`0`), constants of other files and what was checked (their name). Those who
# write a pattern should also know that
#   - `{` and `}` are only for these values: the braces of a string are `(` and
#     `)`, and comments of SQL (`-- ..`, `/* .. */`) are left out
#   - an expression has no quotes: name.replace("'", "") is
#     `{name.replace(apostrophe,)}`, the others are `quotation` and `backtick`
#   - the parameter of a web route is `{request.args.name}`
#   - ALL % name and ALL.format(name) are `«ALL % {name}»`, if ALL is in another
#     file
_MOST_TEXTS = 6  # that are followed when a string can be more than one
_MOST_PARTS = 100  # of a string or a list
_MOST_VALUES = 1000  # of a list in a list in a list ..: `rows = [rows, rows]` again and again
_LONGEST = 100_000  # characters without a value: `x += x` again and again


class _Inserted(NamedTuple):
    """The part of a string that the code doesn't tell."""
    origin: str  # the expression it comes from: `request.args.get(id)`
    line: int    # where it gets into the string


class _Value(NamedTuple):
    """What an expression may be worth, as far as strings are concerned."""
    texts: tuple = ()  # all it can be: tuples of fixed parts (str) and _Inserted ones
    is_text: bool = False  # made of string constants, at least in part
    items: Optional[tuple] = None  # of a list, tuple or set; of a dict, its keys
    values: Optional[tuple] = None  # what a dict has for these keys

    @property
    def looks(self) -> tuple:
        """The texts of the value once it is in a string."""
        if self.items is None:
            return self.texts
        items, values = _smaller(self)[2:]
        if values is not None:
            items = [_Value(_joined(pair, ": ")) for pair in zip(items, values)]
        return _joined([_fixed("("), _Value(_joined(items, ", ")), _fixed(")")])


def _fixed(text: str, is_text: bool = False) -> _Value:
    return _Value(((text,),), is_text)


_NUMBER = _fixed("0")
_CODE = _fixed("0", True)  # text that can't do harm: a date, a hash


def _smaller(value: _Value, most: int = _MOST_PARTS) -> _Value:
    """The value, but of a list of long lists only the start of each."""
    if value.items is None:
        return value
    items, values = (
        v and tuple(_smaller(item, most // 10) for item in v[:most])
        for v in (value.items, value.values)
    )
    return value._replace(items=items, values=values)


def _bounded(value: _Value) -> _Value:
    """The value or, if it is a list that was put into itself too often, what is in there."""
    parts, ends, deepest, size = [(value, 0)], [], 0, 0
    while parts:
        part, depth = parts.pop()
        deepest, size = max(deepest, depth), size + 1
        if part.items is None:
            ends.append(part)
        else:
            parts += ((inner, depth + 1) for inner in part.items + (part.values or ()))
        if size > (_MOST_VALUES if deepest > 5 else 20 * _MOST_VALUES):
            return _either(ends)
    return value


def _joined(values: Iterable[_Value], between: str = "") -> tuple:
    """The texts of these values, one after the other."""
    rows: list[tuple] = [()]
    for i, value in enumerate(values):
        gap = (between,) if i and between else ()
        rows = [row + gap + text for row in rows for text in value.looks][:_MOST_TEXTS]
        if len(rows[0]) > 4 * _MOST_PARTS:
            rows = [*map(_short, rows)]
    return tuple(map(_short, rows))


def _short(text: tuple, first: int = 0, last: int = 0, longest: int = _LONGEST) -> tuple:
    """A text with as few parts as possible, and without its middle if there are still too many."""
    first, last = first or _MOST_PARTS // 2, last or _MOST_PARTS // 2
    parts: list = []
    for is_fixed, group in groupby(text, lambda part: isinstance(part, str)):
        parts += [_cut("".join(group), longest)] if is_fixed else group
    if len(parts) <= first + last:
        return tuple(parts)
    middle = "".join(part for part in parts[first:-last] if isinstance(part, str))
    return (*parts[:first], _left_out(middle), *parts[-last:])


def _cut(text: str, most: int) -> str:
    """A long text without its middle, but with its quotes in pairs."""
    if len(text) <= most:
        return text
    half = most // 2
    return text[:half] + _left_out(text[half:-half]) + text[-half:]


def _left_out(text: str) -> str:
    """What stands for a part that isn't shown: a quote if it opens or closes one."""
    return " ' " if text.count("'") % 2 else "  "


def _insertions(text: tuple) -> int:
    return sum(isinstance(part, _Inserted) for part in text)


def _is_fixed(value: _Value) -> bool:
    if value.items is not None:
        return all(map(_is_fixed, value.items + (value.values or ())))
    return not any(map(_insertions, value.texts))


def _keys(value: _Value) -> _Value:
    """What a loop over a dict gives, or `list(value)`."""
    return value._replace(values=None)


def _is_number(value: _Value) -> bool:
    return bool(value.texts) and _is_fixed(value) and not value.is_text


def _is_known_text(value: Optional[_Value]) -> bool:
    """True for a text that the code tells, or a list or a dict of which it tells a part."""
    if value and value.items:
        return any(map(_is_fixed, value.values or value.items))
    return bool(value) and _is_fixed(value) and not _is_number(value)


def _is_amount(value: _Value) -> bool:
    """True for a number, or a constant that can be one."""
    return _is_number(value) and bool(re.fullmatch(r"[\d.]+|[A-Z0-9_]+", "".join(value.looks[0])))


def _inserted(value: _Value) -> list[_Inserted]:
    """What the code doesn't tell of a value, or of what is in it."""
    texts = [text for v in (value, *(value.items or ())) for text in v.texts]
    return [part for text in texts for part in text if isinstance(part, _Inserted)]


def _is_asked(value: _Value) -> bool:
    """True if the value, or something in it, is what a request asks for."""
    return any(_ASKED_RE.search(part.origin) for part in _inserted(value))


def _harm(value: Optional[_Value]) -> int:
    """0 if a value can't do harm, 1 if it can't between quotes, 2 if it can."""
    if not value:
        return 2
    if value.items is not None:
        return max(map(_harm, value.items + (value.values or ())), default=0)
    parts = [part for text in value.texts for part in text if isinstance(part, _Inserted)]
    return max((1 if ".replace(apostrophe," in part.origin else 2 for part in parts), default=0)


def _elements(value: _Value) -> tuple:
    """What a loop over the value gives. (Of what is unknown, more of the same.)"""
    if value.items is None and value.is_text and _is_fixed(value):
        return tuple(_fixed(letter, True) for letter in "".join(value.texts[0])[:_MOST_PARTS])
    return (value._replace(is_text=False),) if value.items is None else value.items


def _either(values: Iterable[_Value]) -> _Value:
    """One of these values, the code doesn't tell which."""
    values = tuple(dict.fromkeys(values)) or (_fixed(""),)
    if len(values) == 1:
        return values[0]
    texts = sorted(dict.fromkeys(t for v in values for t in v.texts), key=_insertions, reverse=True)
    rows, items, parts = [v.items for v in values], None, None
    if any(v.values is not None for v in values):
        pairs = dict.fromkeys(
            pair for v in values for pair in zip(_elements(v), v.values or _elements(v))
        )
        items, parts = tuple(k for k, _ in pairs), tuple(v for _, v in pairs)
    elif any(row is not None for row in rows):  # each place, and what may be all of the list
        others = [v for v in values if v.items is None]
        places = zip_longest(*(row for row in rows if row is not None))
        items = tuple(_either([*filter(None, place), *others]) for place in places)
        items = items or tuple(others)
    return _Value(tuple(texts[:_MOST_TEXTS]), any(v.is_text for v in values), items, parts)


def _is_sql(text: tuple, signs: str = "=<>'\"`") -> bool:
    """True if a text may be a part of a query already: `'{name}'` or `id = {id}`, not `%{id}%`."""
    is_sql = re.compile(rf"[{signs}]|\w\s|\s\w| % ").search
    return any(is_sql(part) for part in text if isinstance(part, str))


def _in_line(value: _Value, line: int) -> _Value:
    """The same value, that gets into a query in this line if it isn't in one yet."""
    texts = tuple(
        text if value.is_text and _is_sql(text) else tuple(
            part._replace(line=line) if isinstance(part, _Inserted)
            else re.sub("\ue000\\d+", f"\ue000{line}", part) if "\ue000" in part else part for part in text
        ) for text in value.texts
    )
    items, values = (v and tuple(_in_line(i, line) for i in v) for v in (value.items, value.values))
    return _Value(texts, value.is_text, items, values)


def _placed(value: _Value, node: ast.expr) -> _Value:
    """The value of this expression, that gets into a string."""
    is_list = isinstance(node, (ast.Tuple, ast.List, ast.Dict))  # each part has its line
    return value if is_list else _in_line(value, node.lineno)


def _without(value: _Value, quote: str) -> _Value:
    """A value where these quotes were removed or doubled. Its origin tells it to the rules."""
    return _with(value, f".replace({quote.translate(_QUOTES)},)")


def _with(value: _Value, more: str, line: int = 0) -> _Value:
    """The same value, with something added to where its unknown parts come from."""
    return value._replace(texts=tuple(
        tuple(
            _Inserted(part.origin + more, line or part.line)
            if isinstance(part, _Inserted) else part for part in text
        ) for text in value.texts
    ))


# Functions and methods whose result is a number, a date, an id, or made to be
# put into a query.
_HARMLESS_RE = _Regex(
    r"int|float|len|bool|complex|round|floor|ceil|abs|sum|hash|ord|id|range|Decimal|quantize"
    r"|UUID|uuid[1-7]|index|count|random|uniform|randint|randrange|getint|getfloat|getboolean"
    r"|time|time_ns|now|utcnow|today|date|datetime|timedelta|relativedelta|total_seconds|timestamp"
    r"|Timestamp|fromisoformat|fromtimestamp|strptime|to_datetime|combine|astimezone|perf_counter"
    r"|parse_date(?:time)?|isoparse|date_range|weekday|isocalendar|monthrange|mktime|monotonic"
    r"|getpid|getuid|getsize|getmtime|bit_length|getrandbits|randbelow|u?int(?:8|16|32|64)"
    r"|intersection|mean|median|std|nunique|cint|flt|get_param_as_int"
    r"|number_input|slider|date_input|time_input|\w*embed\w*"
    r"|(?:is|has)_\w+|startswith|endswith|get_ident|Identifier|Literal|Placeholder|bindparam"
)
_HARMLESS_TEXT_RE = _Regex(
    r"token_hex|hexdigest|hex|hexlify|oct|bin|isoformat|strftime|\w*b64encode|gethostname"
    r"|generate_password_hash|make_password|hashpw|secure_filename|slugify|mkdtemp|mkstemp"
    r"|gettempdir|TemporaryDirectory|getcwd|cwd|home"
)
# ... whose result is a date or a number, if their object is one
_NUMBER_METHOD_RE = _Regex(
    r"replace|add|subtract|shift|(?:start|end)_of|floor|ceil|format|normalize|to\w*|item|min|max"
)
# ... whose result is what they get, more or less. The methods: what their object is.
_SAME_RE = _Regex(
    r"str|repr|ascii|list|tuple|set|frozenset|sorted|reversed|iter|dict|deque|deepcopy|choices"
    r"|sample|repeat|cycle|dedent|cleandoc|compile|cast|normalize|unquote|unquote_plus|mogrify"
    r"|text|SQL|abspath|realpath|normpath|expanduser|dirname|basename|mark_safe"
    r"|urlsafe_\w*decode|a?closing"
)
# ... that escape something else: html.escape(), shlex.quote(), bleach.clean()
_NO_SQL_RE = _Regex(
    r"(?:[\w.]+\.)?(?:html|markupsafe|flask|bleach|cgi|shlex|re|escape|saxutils)"
)
_ESCAPE_RE = _Regex(r"escape|quote|clean")
_SAME_METHOD_RE = _Regex(
    r"[lr]?strip|lower|upper|title|capitalize|casefold|swapcase|encode|decode|expandtabs"
    r"|removeprefix|removesuffix|[lr]just|center|zfill|keys|copy|tolist|r?split|splitlines"
    r"|r?partition|as_string"
)
# ... that complain about a bad value: `if not is_allowed(table):`, `check_name(table)`.
_CHECK_RE = _Regex(
    r"(?i)^(?!.*(?:(?<!pro)file|image|extension|login|password|token|auth|user|email|connect"
    r"|permission|csrf|captcha|signature|webhook|spam|rate_?limit|length|check_(?:call|output)"
    r"|ensure_(?:table|schema|database|db|index|view|column|collection|dir)s?$"
    r"|ensure_\w*?(?:dir(?:s|ectory|ectories)?|folders?|parents?)(?:_?exists?)?$"
    r"|(?:check|ensure|verify|assert)_?(?!\w*(?:table|column))\w*exists?$))"
    r".*(?:(?<!in)valid|allow|permit|whitelist|is_?safe|is_?known|identifier"
    r"|(?:table|column)_?exists|has_?(?:table|column)|(?:^|_)(?:check|ensure|verify|assert))"
)
# ... that never return.
_ENDS_RE = _Regex(
    r"(?:sys\.|os\.)?_?exit|quit|(?:(?:flask|api|ns|\w*namespace|self)\.)?abort|st\.stop"
    r"|(?:self|pytest|\w*parser|ctx|context)\.(?:fail|error|exit)"
)
# ... that may be such a function of another file, or a check that raises an exception
_STOPS_RE = _Regex(
    "(?i)exit|quit|abort|error|fail|raise|die|stop|throw|validat|check|ensure|verify"
)
_HANDLE_RE = _Regex(r"(?i)self|cls|\w*(?:cur|cursor|conn|connection|db|engine|session)")
# ... what comes from outside as a whole: a check of `request` says nothing about what is in it
_WHOLE_RE = _Regex(
    r"(?i)(?:\w+_)?(?:request|req|event|payload|body|json|form|headers|update|message|msg|data|doc"
    r"|document|record|params|kwargs)"
)
_WHOLE_ORIGIN_RE = _Regex(
    r"\w*(?:json|yaml|toml)\w*\.(?:safe_|full_)?loads?\(.*\)"
    r"|(?:\w+\.)*\w*request\.(?:(?:get_)?json(?:\(.*\))?|form|args|values|data|GET|POST)"
)
_NUMERIC = {"int", "float", "Decimal", "UUID", "date", "datetime"}
# ... types that a web framework, or one for commands or tools, checks as well
_CHECKED_TYPES = {
    *_NUMERIC, "bool", "Literal", "conint", "confloat", "StrictInt", "PositiveInt",
    "NonNegativeInt", "PositiveFloat", "NonNegativeFloat", "UUID1", "UUID4", "time", "timedelta"
}
# ... nothing else gets through them
_PARSERS = {
    *_NUMERIC, "strptime", "fromisoformat", "ZoneInfo", "timezone", "ip_address", "ip_network"
}
_DOLLAR_RE = _Regex(r"\$(?:\$|(?P<name>[^\W\d]\w*)|\{(?P<braced>[^\W\d]\w*)\})")
_NUMERIC_SPEC_RE = _Regex(r"%|[bcdeEfFgGnoxX,_]$")  # (`%Y-%m-%d`)
# a parameter, or something of it that is a constant if it is one: `columns.get(key)`
_PART_RE = _Regex(
    r"\x01(\w+)\x01((?:\.replace\([^()]+,\))*)(?=($)|\[|\.(?!join\(|get\([^,]*,.*\x01))"
)
_PERCENT_RE = _Regex(
    r"%(?:\((?P<key>[^()]*)\))?[-+ #0]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[hlL]?(?P<type>[a-zA-Z%])"
)
# ... that add something to a list, a set or a dict
_ADDS = ("append", "add", "insert", "extend", "update", "setdefault")
# ... of a constant (`Path("a.txt")`, `re.compile("..")`, `questionary.text("Name?")`) that give
# what the code doesn't tell
_READS_RE = _Regex(r"read|open$|(?:full)?match$|search$|finditer$")
# ... that give one of the things in a list, and which of their arguments it is
_ONE_OF = {
    "choice": 0, "next": 0, "selectbox": 1, "radio": 1, "multiselect": 1, "pills": 1,
    "segmented_control": 1, "select_slider": 1,
}
# Functions that run a query (and not `format_sql`).
_ASKS_RE = _Regex(
    r"(?i)execute|(?!.*(?:error|format|log|print|text)).*(?:query|sql|select|lookup)"
    r"|(?:raw|scalars?|run|ask|get|find|search|fetch)(?:_?(?:val|row|one|all|first))?$"
)
# Decorators of the functions for a web address, and of those whose types are checked as well.
_ROUTES = ("route", "get", "post", "put", "patch", "delete", "api_route", "expose")
_TYPED_RE = _Regex(r"\w*(?:command|tool)|field|mutation|subscription|websocket")
# Attributes that are a number, or one of the constants of a module.
_FIXED_RE = _Regex(
    r"\w*\.(?:lastrowid|rowcount|shape|st_(?:size|[acm]time)|\w*embeddings?|db_table"
    r"|ascii_(?:letters|lowercase|uppercase)|(?:hex|oct)?digits)|request\.remote_addr|client\.host"
    r"|(?:\w+_)?(?:user|chat|author|member|guild|channel|server|role)\.(?:id|pk)"
    r"|\w*(?:date|day|time|start|end|since|until|now|month|week|dt)\.(?:year|month|day|hour|minute)"
    r"|self\.(?:\w+_size|\w*(?:limit|timeout|interval))"
)
# Libraries for bots, on services where the ids of users and chats are numbers
_BOTS_RE = _Regex(
    r"(?:telebot|telegram|aiogram|pyrogram|telethon|discord|disnake|nextcord|hikari|interactions|vk_api|vkbottle)\b"
)
# The tables of a database that say which other ones there are.
_CATALOGUE_RE = _Regex(
    r"(?i)sqlite_(?:master|schema)|information_schema|pg_(?:tables|class|catalog)|show tables"
)
# A regex that accepts one of these is no check of a value.
_HOSTILE = (
    "a' b", "1 or 1=1", "a;b", "1;b", "a'@b.co", "a'b", "/a'b", "1' b", "A' B", "a-b'", "x y",
    "f(1)",
)
_WITH_QUOTES = tuple(text for text in _HOSTILE if "'" in text)
# A row of a table, whose columns can have names like those of constants.
_ROW_RE = _Regex(
    r"(?i)\b(?:itertuples|iterrows|fetch\w*|execute|(?:\w+_)?(?:rows?|rec|records?))\b[^.]*$"
)
# What a request asks for.
_ASKED_RE = _Regex(
    r"\breq(?:uest)?\.(?:args|form|GET|POST|values|json|get_json|data|query_params|query|params)\b"
    r"|\b(?:raw_)?input\(|\bargv\b|\b(?:requests|httpx)\.(?:get|post)\(|\burlopen\("
)
_ASKED_NAME_RE = _Regex(
    r"(?i)(?:\w+_)?(?:request|session|argv|stdin|input|context|event|user|g|args)"
)


class _Reader:
    """
    Reads a program from top to bottom, without running it, and keeps track of
    what its variables may hold (`env`). `found` gets the statements that are in
    the lines from `first` to `last`, as described above: (text, [(position,
    line) of what is inserted], line). There are more than one for a statement
    if its strings can be more than one thing.
    """

    def __init__(self, first: int, last: int, tree: ast.AST):
        self.first, self.last = first, last
        nodes = list(ast.walk(tree))
        self.options, self.in_urls = _checked_options(nodes), _numbers_in_urls(nodes)
        self.has_walrus = any(isinstance(node, ast.NamedExpr) for node in nodes)
        self.has_tests = any(getattr(node, "name", "") == "pytest" for node in nodes)  # imported
        self.has_number_ids = any(map(_gives_number_ids, nodes))
        functions = [n for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        self.regexes = {  # variables that are one
            self._key(target) for node in nodes if isinstance(node, ast.Assign)
            and _called(node.value) == "compile" for target in node.targets
        }
        self.idle = _idle(functions)  # `check_name` if this file defines it, and it only prints
        self.fills = {f: _filled_by(f) for f in functions}  # the lists and dicts that they change
        self.changes = {f: _changed_by(f, names) for f, names in self.fills.items()}
        self.outside = {  # attributes that get a value where their object isn't `self`
            part.attr for node in nodes if isinstance(node, (ast.Assign, ast.AugAssign))
            if not isinstance(node.value, ast.Constant)
            for target in getattr(node, "targets", [getattr(node, "target", None)])
            for part in getattr(target, "elts", [target])
            if isinstance(part, ast.Attribute) and _last_name(part.value) not in ("self", "cls")
        }
        self.fields: dict[str, set[str]] = {}  # of the classes: those that a framework checks
        self.texts: dict[str, set[str]] = {}  # and those that can be any text
        self.models: set[str] = {"BaseModel", "SQLModel"}  # these check them by themselves
        self.records: set[str] = set()  # and these only have fields
        self.imported: set[str] = set()  # known as a whole, but not what they are made of
        self.no_sql: set[str] = set()  # imported functions that escape something else
        self.module: dict[str, _Value] = {}  # the variables outside of functions
        self.defined = _defined(nodes)  # `name`, or `self.name` for a method
        self.ends: dict[str, Optional[tuple]] = {}  # of these functions, see _end()
        self.returns: Optional[list] = None  # of the function that _quiet() reads
        self.given: dict[str, set[str]] = {}  # its parameters, and what is known of their parts
        self.depth = 0  # of functions that call others
        self.reported: Optional[dict] = None  # the variables, while _report() doesn't change them
        self.values: dict[int, tuple] = {}  # what its expressions are worth
        self.hidden: list[tuple[ast.Call, dict]] = []  # calls in its texts that run a query
        self.found: list[tuple[str, list, int]] = []
        # of the scope that is being read, with the attributes of the classes they are in
        self.functions: list[tuple] = []
        self.conditions: dict[str, ast.expr] = {}  # what its variables were last set to
        self.about: dict[str, set[str]] = {}  # the conditions that a variable is in
        self.followed = 0  # of them, to read a test
        self.jumps: dict[str, list] = {"Continue": [], "Break": []}  # what held at each of them
        self.parts: dict[str, set[str]] = {}  # `args.table` and `args['table']` of `args`
        self.checked: set[str] = set()  # what the code checks without having set it
        self.shared: dict[str, _Value] = {}  # what the functions in the scope put in its variables

    # -- statements ---------------------------------------------------------
    def scope(self, body: list, env: dict[str, _Value]) -> None:
        """Read a module or a function, and then the functions defined in it."""
        self.functions, self.conditions, self.about, self.shared = [], {}, {}, {}
        rows = range(body[0].lineno, body[-1].end_lineno + 1) if body else ()
        if any(names and function.lineno in rows for function, names in self.changes.items()):
            reader, inside = self._quiet(), dict(env)  # what they leave there, for all the scope
            reader._block(body, inside)
            before = dict(inside)
            reader._share(inside)
            self.shared = {k: v for k, v in inside.items() if v is not before.get(k)}
        self._block(body, env)
        if env is self.module:
            self.ends = {}  # (some of its variables were not set yet)
        self._share(env)
        for function, owners in self.functions:
            inner = dict(env)
            self._parameters(function, inner)
            for attributes in owners:
                inner.update(attributes)
            self.scope(function.body, inner)

    def _share(self, env: dict[str, _Value]) -> None:
        """Add what the functions of the scope leave in its variables."""
        for function, _ in self.functions:
            names = self.changes.get(function)
            if names:
                self._run([function], lambda k: re.match(r"\w*", k)[0] in names, env)

    def _parameters(self, function: ast.AST, env: dict[str, _Value]) -> None:
        decorators, route = set(), ""
        for node in getattr(function, "decorator_list", ()):
            try:
                name, text = _name_of(node), ast.dump(node)
            except RecursionError:
                continue  # a very long one
            decorators.add(name)
            if name in _ROUTES and (name != "patch" or "/" in text):  # (that of mock)
                route += text
        # FastAPI and Typer check that `page: int` is a number, Flask and click don't.
        is_typed = route or any(map(_TYPED_RE.fullmatch, decorators))
        is_typed = is_typed and not decorators & {"route", "option", "argument"}
        is_test = decorators & {"fixture", "parametrize"} or (
            self.has_tests and getattr(function, "name", "").startswith("test_")
        )
        defaults = _defaults(function.args)
        for arg in ast.walk(function.args):
            if isinstance(arg, ast.arg) and arg.arg not in ("self", "cls"):
                kinds = _names(arg.annotation) if arg.annotation else set()
                in_url = re.search(rf"<(?:(\w+)[^<>]*:)?{arg.arg}(?::(\w+))?>", route)
                origin = f"request.args.{arg.arg}" if route else arg.arg
                if arg.arg in ("row", "rows", "res", "result", "results"):  # not of a cursor
                    origin = f"args.{arg.arg}"
                if self.returns is not None:
                    origin = f"\1{arg.arg}\1"  # (see returns)
                if {"int", "float", "uuid", "any"} & {in_url[1], in_url[2]} if in_url else (
                    is_typed and self._is_limited(arg.annotation, defaults.get(arg.arg), kinds, env)
                    or arg.arg in self.in_urls or is_test or arg.arg in ("tmp_path", "tmpdir")
                    or "command" in decorators and arg.arg in self.options
                ):
                    self._set(arg.arg, _fixed(arg.arg), env)
                else:
                    self._set(arg.arg, _Value(((_Inserted(origin, arg.lineno),),)), env)
                models = [self.fields[kind] for kind in kinds if kind in self.fields]
                is_checked = is_typed or self.models.issuperset(kinds & self.fields.keys())
                fields = set.intersection(*models) if models and is_checked else set()
                if any(
                    _is_enum(kind, env) or not models and kind not in env and kind[:1].isupper()
                    for kind in kinds
                ):
                    fields = fields | {"value"}
                for field in fields:
                    self._set(f"{arg.arg}.{field}", _fixed(field), env)
                for field in set().union(*(self.texts.get(kind, ()) for kind in kinds)):
                    value = _Value(((_Inserted(f"{origin}.{field}", arg.lineno),),))
                    self._set(f"{arg.arg}.{field}", value, env)

    def _is_limited(
        self, kind: Optional[ast.expr], default: Optional[ast.expr], kinds: set, env: dict
    ) -> bool:
        """True if what has this type can only be a number, or one of some words."""
        if kinds & _CHECKED_TYPES and "str" not in kinds:
            return True
        if any(_is_enum(name, env) for name in kinds - self.imported):
            return True
        for part in filter(None, (kind, default)):  # `sort: str = Query(pattern="^(id|name)$")`
            for k in ast.walk(part):
                if isinstance(k, ast.keyword) and k.arg in ("pattern", "regex"):
                    if _stops(str(getattr(k.value, "value", ".")), "search"):
                        return True
        return False

    def _block(self, body: list, env: dict[str, _Value]) -> bool:
        """Read statements in a row. False if what follows them never runs."""
        goes_on = True
        for node in body:
            try:
                goes_on = self._statement(node, env) and goes_on
            except (RecursionError, ValueError):
                pass  # a very long expression or number
            except Exception as error:  # the others can still tell something
                print(f"# line {node.lineno} not read: {error!r}", file=sys.stderr)
        return goes_on

    def _statement(self, node: ast.stmt, env: dict[str, _Value]) -> bool:
        kind = type(node).__name__
        if kind in ("FunctionDef", "AsyncFunctionDef"):
            self.functions.append((node, ()))
            return True
        if kind == "ImportFrom":  # a lower-case name is as constant as an upper-case one
            for name in node.names:
                own = name.asname or name.name
                if _NO_SQL_RE.fullmatch(node.module or "") and _ESCAPE_RE.search(name.name):
                    self.no_sql.add(own)
                elif not _ASKED_NAME_RE.fullmatch(name.name):
                    self.imported.add(own)
                    self._set(own, _fixed(own), env)
                elif name.asname:  # `from flask import request as r`
                    self._set(own, _Value(((_Inserted(name.name, node.lineno),),)), env)
            return True
        if kind == "ClassDef":
            self._class(node, env)
            return True
        if kind == "If":
            self._report(node.test, env)
            yes, no = dict(env), dict(env)
            self._assume(node.test, True, yes)
            self._assume(node.test, False, no)
            ends = [yes] if self._block(node.body, yes) else []
            return self._merge(env, ends + [no] * self._block(node.orelse, no))
        if kind in ("While", "For", "AsyncFor"):
            return self._loop(node, env)
        if kind in ("With", "AsyncWith"):
            before = dict(env)
            for item in node.items:
                self._report(item.context_expr, env)
                if item.optional_vars:
                    self._assign(item.optional_vars, self.value(item.context_expr, env), env)
            goes_on = self._block(node.body, env)
            if any(_called(item.context_expr) == "suppress" for item in node.items):
                return self._merge(env, [before, dict(env)])
            return goes_on
        if kind in ("Try", "TryStar"):
            states, goes_on = [dict(env)], True
            for part in node.body:  # any of them may raise the exception
                goes_on = self._block([part], env) and goes_on
                states.append(dict(env))
            goes_on = self._block(node.orelse, env) and goes_on
            ends = [dict(env)] if goes_on else []
            for handler in node.handlers:
                inside: dict[str, _Value] = {}
                self._merge(inside, states)
                if self._block(handler.body, inside):
                    ends.append(inside)
            goes_on = self._merge(env, ends)
            return self._block(node.finalbody, env) and goes_on
        if kind == "Match":
            self._report(node.subject, env)
            ends = []
            for case in node.cases:
                inside = dict(env)
                is_or = type(case.pattern).__name__ == "MatchOr"  # `"id" | "name"`
                choices = case.pattern.patterns if is_or else [case.pattern]
                if all(type(part).__name__ == "MatchValue" for part in choices):
                    self._trust(node.subject, inside)
                if self._block(case.body, inside):
                    ends.append(inside)
            others = getattr(node.cases[-1].pattern, "pattern", node) is None  # `case _:`
            return self._merge(env, ends if others else [*ends, dict(env)])
        return self._simple(node, env)

    def _loop(self, node: ast.stmt, env: dict[str, _Value]) -> bool:
        is_while = isinstance(node, ast.While)
        self._report(node.test if is_while else node.iter, env)
        if not is_while and _called(node.iter) == "range":  # its arguments must be numbers
            for arg in node.iter.args:
                self._trust(arg, env)
        if self.returns is None and self._is_changed_in(node, env):
            # What a round leaves to the next one: `last = rows[-1]["name"]`
            for end in self._quiet()._round(node, env)[0]:
                for key in env.keys() & end.keys():
                    if _is_known_text(env[key]) and not _is_fixed(end[key]):
                        env[key] = _bounded(_either([env[key], end[key]]))
        ends, breaks = self._round(node, env)
        each = () if is_while else _elements(self.value(node.iter, env))
        always = ends and each and all(map(_is_fixed, each))  # `for c in "'\";":`
        self._merge(env, ends if always else [dict(env), *ends])
        if is_while:
            self._assume(node.test, False, env)
        else:  # `for name in names: if name not in ALLOWED: raise ..`
            for source in _looped(node, lambda part: all(
                self.value(part, end) == _fixed(self._key(part) or "") for end in ends
            )):
                self._trust(source, env)
        ends = [dict(env)] if self._block(node.orelse, env) else []
        if is_while and isinstance(node.test, ast.Constant) and node.test.value:  # `while True:`
            ends = []
        return self._merge(env, ends + breaks)

    def _round(self, node: ast.stmt, env: dict[str, _Value]) -> tuple[list[dict], list[dict]]:
        """Read what is in a loop. Returns what holds before the next round, and after a `break`."""
        inside = dict(env)
        if isinstance(node, ast.While):
            self._assume(node.test, True, inside)
        else:
            self._forget(node.target)
            self._assign(node.target, _either(_elements(self.value(node.iter, env))), inside)
            if _called(node.iter) == "finditer":  # for `m.group(1)`
                self._remember(node.target, node.iter)
        outer, self.jumps = self.jumps, {"Continue": [], "Break": []}
        ends = [inside] if self._block(node.body, inside) else []
        jumps, self.jumps = self.jumps, outer
        return ends + jumps["Continue"], jumps["Break"]

    def _is_changed_in(self, loop: ast.stmt, env: dict[str, _Value]) -> bool:
        """True if a loop changes a text or a list that the code tells before it."""
        for node in ast.walk(loop):
            is_more = _called(node) in _ADDS and isinstance(node.func, ast.Attribute)
            if is_more or isinstance(getattr(node, "ctx", None), ast.Store):
                changed = node.func if is_more else node
                while isinstance(changed, (ast.Attribute, ast.Subscript)):  # `fields[0] = ..`
                    if _is_known_text(env.get(self._key(changed))):
                        return True
                    changed = changed.value
                if _is_known_text(env.get(self._key(changed))):
                    return True
        return False

    def _simple(self, node: ast.stmt, env: dict[str, _Value]) -> bool:
        self._report(node, env, self._grown(node, env))
        if isinstance(node, ast.Return) and self.returns is not None:
            self._end(node.value or ast.Constant(None), env)
        self._change(node, env)
        if isinstance(node, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
            return False
        call = getattr(node, "value", None)
        ends = self._ends(call, env) if isinstance(node, ast.Expr) else None
        if ends:  # `def die(message): print(message); sys.exit(1)`, or one that only prints it
            is_todo = "NotImplemented" in ast.dump(self.defined[self._function(call) or ""])
            return is_todo or bool(ends[2])
        function = getattr(call, "func", None)
        if _called(call) in ("error", "exit") and isinstance(function, ast.Attribute):
            if re.search(r"\bArgumentParser\(", self._origin(function.value, env)):
                return False
        return not _ENDS_RE.fullmatch(self._key(function) or "")

    def _grown(self, node: ast.stmt, env: dict[str, _Value]) -> Optional[_Value]:
        """What `query += ..` makes of a text: its start and its end, the rest was shown before."""
        added = _additions(node)
        if isinstance(node, ast.AugAssign):
            now = self._added(node, env)
        else:
            now = self.value(node.value, env) if added else None
        if not added or not now.is_text:
            return now
        last = 6 + sum(max(map(len, self.value(part, env).looks), default=0) for part in added)
        return _Value(tuple(_short(text, 6, last, 400) for text in now.texts), True)

    def _added(self, node: ast.AugAssign, env: dict[str, _Value]) -> _Value:
        """What the variable of `query += ..` is now."""
        old = self.value(node.target, env)
        if _is_number(old) and "".join(old.looks[0]).isdigit():  # `total = 0`, `total += price`
            if not self.value(node.value, env).is_text:
                return old
        now = ast.BinOp(node.target, node.op, node.value)
        return self.value(ast.copy_location(now, node), env)

    def _change(self, node: ast.stmt, env: dict[str, _Value]) -> None:
        """What holds after a statement."""
        call = getattr(node, "value", None)
        call = call.value if isinstance(call, ast.Await) else call
        if isinstance(node, ast.AugAssign):
            now = self._added(node, env)
            self._complained(call, env)
            self._assign(node.target, now, env)
            self._forget(node.target)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
            value = self.value(node.value, env)._replace()  # (one of its own, for _merge)
            self._passed(call, env)
            self._complained(call, env)
            self._add(call, env)
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                self._forget(target)
                self._assign(target, value, env)
                self._remember(target, node.value)
                self._checked_fields(target, call, env)
        elif isinstance(node, ast.Assert):
            self._assume(node.test, True, env)
        elif isinstance(node, (ast.Break, ast.Continue)):
            self.jumps[type(node).__name__].append(dict(env))
        elif isinstance(node, ast.Expr) and isinstance(call, ast.Call):
            name = _called(call)
            is_check = _CHECK_RE.search(name) and name[:2] != "is" and name not in self.idle
            if not self._passed(call, env) and is_check:
                self._assume(call, True, env)  # it would have raised an exception
            if name == "execute" and isinstance(call.func, ast.Attribute):  # for `cur.fetchone()`
                self._remember(call.func.value, call)
            self._complained(call, env)
            self._add(call, env)
            self._gets_more(call, env)
        elif isinstance(node, ast.Expr):
            self._complained(call, env)

    def _complained(self, node: ast.expr, env: dict[str, _Value]) -> None:
        """Trust what an expression would have complained about: `TABLES[table]`, `int(n) - 1`."""
        for part in _always(node):
            name, what = _called(part), None
            if name in _PARSERS:
                what = part
            elif name == "index" and len(part.args) == 1 and isinstance(part.func, ast.Attribute):
                what, table = part.args[0], part.func.value
            elif isinstance(part, ast.Subscript) and not isinstance(part.slice, ast.Constant):
                what, table = part.slice, part.value
            if not what or not self._key(_source(what)):
                continue
            if what is not part:  # is it a list or a dict of the code?
                key = self._key(table)
                known = env.get(key) if key else self.value(table, env)
                known = None if key in self.imported else known
                if known and not (known.items and _is_fixed(_keys(known))):
                    continue
                if not known and not re.fullmatch("[A-Z][A-Z0-9_]*", _last_name(table)):
                    continue
            self._trust(what, env)

    def _add(self, call: ast.AST, env: dict[str, _Value]) -> None:
        """What `names.append(name)` or `options.update(order=order)` changes."""
        name, owner = _called(call), getattr(getattr(call, "func", None), "value", call)
        key = self._key(owner)
        if name in _ADDS and call.args and key not in env and self._add_inside(call, owner, env):
            return
        old = env.get(key) or _Value()
        if name == "reverse" and old.items:
            self._set(key, _Value(items=old.items[::-1]), env)
        if not key or name not in _ADDS or not (call.args or call.keywords):
            return
        if old.values is not None and name == "update":
            parts = [ast.keyword(None, part) for part in (call.func.value, *call.args)]
            both = ast.Call(ast.Name("dict"), [], parts + call.keywords)  # `dict(**a, **b)`
            both = self.value(ast.copy_location(both, call), env)
            if all(map(_is_fixed, both.items)):
                env[key] = _bounded(both)
                for new in both.items[len(old.items):]:
                    env.pop(f"{key}[{''.join(new.looks[0])!r}]", None)
            else:  # there may be another `options["order"]` in it
                self._set(key, both, env)
        elif call.args:
            new = self.value(call.args[-1], env)
            if not _is_fixed(new):
                self._forget(call.func.value)
            if name == "setdefault":
                if old.values is not None:
                    items, values = old.items + (self.value(call.args[0], env),), old.values + (new,)
                    new = _Value(items=items[-_MOST_PARTS:], values=values[-_MOST_PARTS:])
                    env[key] = _bounded(new)
            elif name == "insert" and old.items and getattr(call.args[0], "value", None) == 0:
                self._set(key, _Value(items=(new, *old.items)[:_MOST_PARTS]), env)
            elif old.items is not None:
                items = old.items + (_elements(new) if name in ("extend", "update") else (new,))
                env[key] = _bounded(_Value(items=items[-_MOST_PARTS:]))

    def _gets_more(self, call: ast.Call, env: dict[str, _Value]) -> None:
        """What a function of this file puts in the lists and dicts it gets: `read(path, names)`"""
        given = (self._ends(call, env) or ({},))[0]
        function = self.defined.get(self._function(call) or "")
        keys = {
            name: self._key(given[name]) for name in given.keys() & self.fills.get(function, set())
            if self.value(given[name], env).items is not None
        }
        if any(keys.values()) and self.depth < 3:
            reader, inside = self._quiet(), dict(self.module)
            reader.depth = self.depth + 1
            reader._parameters(function, inside)
            for name, node in given.items():
                inside[name] = self.value(node, env)
            reader._block(function.body, inside)
            for name, key in keys.items():
                if key and name in inside:
                    self._set(key, _either([self.value(given[name], env), inside[name]]), env)

    def _add_inside(self, call: ast.Call, owner: ast.expr, env: dict[str, _Value]) -> bool:
        """`groups[team].append(name)`, `groups.setdefault(team, []).append(name)`"""
        old = None
        if _called(owner) == "setdefault" and len(owner.args) == 2:
            old = self.value(owner.args[1], env)
            place = ast.Subscript(owner.func.value, owner.args[0], ast.Store())
            owner = ast.copy_location(place, owner)
        if not isinstance(owner, ast.Subscript) or self.value(owner.value, env).items is None:
            return False
        now = self.value(owner, env)
        old = now if now.items is not None else old
        if old is None or old.items is None:
            return False
        new, name = self.value(call.args[-1], env), _called(call)
        if old.values is None:
            items = old.items + (_elements(new) if name in ("extend", "update") else (new,))
            new = _Value(items=items[-_MOST_PARTS:])
        elif name in ("update", "setdefault"):
            keys = _elements(new) if name == "update" else (self.value(call.args[0], env),)
            values = (new.values or _elements(new)) if name == "update" else (new,)
            new = _Value(items=old.items + keys, values=old.values + values)
        self._assign(owner, new, env)
        return True

    def _checked_fields(self, target: ast.expr, call: ast.expr, env: dict[str, _Value]) -> None:
        """`page = Page(**request.args)` of pydantic raises an exception if a field is wrong."""
        name, key = _called(call), self._key(target)
        if name in ("model_validate", "model_validate_json", "parse_obj", "parse_raw"):
            name = _last_name(call.func.value)
        for field in self.fields[name] if key and name in self.models else ():
            self._set(f"{key}.{field}", _fixed(field), env)

    # -- what the functions of the file do ----------------------------------
    def _quiet(self) -> "_Reader":
        """A copy that reads a function only to know what it does."""
        reader = copy(self)
        reader.functions, reader.conditions, reader.about, reader.returns = [], {}, {}, []
        reader.jumps, reader.reported, reader.shared = {"Continue": [], "Break": []}, None, {}
        return reader

    def _end(self, result: ast.expr, env: dict[str, _Value]) -> None:
        """Keep what a function returns, and the harm that its parameters can do (see _ends)."""
        harm = {}
        for truth in (None, True, False):
            after = dict(env)
            if truth is not None:
                self._assume(result, truth, after)
            harm[truth] = {
                key: _harm(after[key]) for name, known in self.given.items()
                for key in {name, *self.parts.get(name, ())} - known if key in after
            }
        if isinstance(result, ast.Constant):
            del harm[not result.value]
        self.returns.append((self.value(result, env), harm))

    def _function(self, call: ast.expr) -> Optional[str]:
        """The name in `defined` of the function of a call."""
        name = re.sub(r"^cls\.", "self.", self._key(getattr(call, "func", None)) or "")
        return name if name in self.defined else None

    def _ends(self, call: ast.expr, env: dict[str, _Value]) -> Optional[tuple]:
        """
        For a call of a function of this file: what it gets for its parameters,
        what it returns, and the harm (see _harm) that its parameters can still
        do then: with any result (None), if it is true, if it is false. ({} if
        it never returns.)
        """
        name = self._function(call)
        if not name or self.depth > 4:
            return None
        function = self.defined[name]
        names = _parameters_of(function)
        if name not in self.ends:
            self.ends[name] = None  # (it may call itself)
            is_inner = isinstance(self.conditions.get(name), ast.Lambda) or any(
                function is own for own, _ in self.functions
            )
            reader, inside = self._quiet(), dict(self.module)
            inside.update((k, value) for k, value in env.items() if is_inner or k[:5] == "self.")
            reader._parameters(function, inside)
            reader.given = {name: self.parts.get(name, set()) & inside.keys() for name in names}
            reader.depth = self.depth + 1
            if reader._block(function.body, inside):
                reader._end(ast.Constant(None), inside)
            self.ends[name] = _smaller(_either(value for value, _ in reader.returns)), {
                truth: _most_harm([harm[truth] for _, harm in reader.returns if truth in harm])
                for truth in (None, True, False) if reader.returns
            }
        if not self.ends[name]:
            return None
        listed = [arg.arg for arg in function.args.posonlyargs + function.args.args]
        listed = [name for name in listed if name in names]
        given = {**_defaults(function.args), **dict(zip(listed, call.args))}
        if function.args.vararg:  # `def key(*columns):`
            others = ast.Tuple(call.args[len(listed):], ast.Load())
            given[function.args.vararg.arg] = ast.copy_location(others, call)
        return ({**given, **{k.arg: k.value for k in call.keywords}}, *self.ends[name])

    def _harmless(
        self, call: ast.expr, truth: Optional[bool], env: dict[str, _Value]
    ) -> Optional[list]:
        """What can only be harmless if a function of this file returns `truth` (None: anything)."""
        given, _, harm = self._ends(call, env) or ({}, None, {})
        if not harm:
            return None
        found = []
        for key, how_much in harm[truth].items():
            name, more = re.match(r"(\w+)(.*)", key, re.DOTALL).groups()
            node = given.get(name)
            if more:  # `data['sort']`, that is `request.json['sort']` here
                owner = self._key(node)
                node = owner and ast.parse(owner + more, mode="eval").body
            if node and how_much < 2:
                found.append(ast.Call(ast.Name("_no_quotes"), [node], []) if how_much else node)
        return found

    def _passed(self, call: ast.expr, env: dict[str, _Value]) -> bool:
        """Trust what a function would have complained about. False if nobody knows what it does."""
        if _called(call) in _PARSERS:
            self._trust(call, env)
            return True
        harmless = self._harmless(call, None, env)
        for node in harmless or ():
            self._trust(node, env)
        return harmless is not None

    def _returned(
        self, value: _Value, given: dict[str, tuple], call: ast.Call, env: dict[str, _Value]
    ) -> _Value:
        """
        What a function returns, with what it gets in the place of its
        parameters: `given` has the values, their texts and where they come from.
        """
        if value.items is not None:
            items, values = (
                v and tuple(self._returned(i, given, call, env) for i in v)
                for v in (value.items, value.values)
            )
            return _Value(items=items, values=values)
        found = []
        for text in value.texts:
            is_sql, parts = _is_sql(text, "=<>"), []  # (`return f"'{name}'"`: where it is used)
            for part in text:
                if isinstance(part, str):
                    parts.append(_fixed(part))
                    continue
                line = part.line if is_sql else call.lineno
                m = _PART_RE.match(part.origin)
                got = given.get(m[1], (None, None))[value.is_text or len(text) > 1] if m else None
                if got and (m[3] is not None or _is_fixed(got)):  # it, or a part of a constant
                    parts.append(_with(got, m[2], line))
                    continue
                origin = re.sub(
                    r"\x01(\w+)\x01", lambda m: given.get(m[1], m.groups())[-1], part.origin
                )
                if not value.is_text and not _ASKED_RE.search(origin):
                    origin = given[""][-1]
                parts.append(_Value(((_Inserted(origin, line),),)))
            is_one = len(parts) == 1 and not value.is_text
            found.append(parts[0] if is_one else _Value(_joined(parts), True))
        return _either(found)

    def _run(self, functions: list, is_shared: Callable, env: dict[str, _Value]) -> None:
        """Add to `env` what functions leave in the variables they share: `self.x`, `global x`."""
        for function in functions:
            inside = dict(env)
            self._parameters(function, inside)
            self._quiet()._block(function.body, inside)
            # What the first ones check holds in the others, not the other way round.
            is_first = function.name in ("__init__", "__post_init__", "model_post_init")
            is_first = is_first or "model_validator" in map(_name_of, function.decorator_list)
            for key, value in inside.items():
                old = env.get(key)
                if value is not old and is_shared(key) and (
                    is_first or key not in self.checked or not _is_fixed(value)
                ):
                    env[key] = _bounded(_either([old, value])) if old else value

    def _class(self, node: ast.ClassDef, env: dict[str, _Value]) -> None:
        if any("Enum" in _last_name(base) for base in node.bases):
            self._set(node.name, _fixed(node.name), env)  # `Order(text)` is one of its members
        inside, known = dict(env), len(self.functions)
        self._block(node.body, inside)
        own = {name: value for name, value in env.items() if name[:5] != "self."}
        for name, value in inside.items():
            if env.get(name) is not value:
                own[f"self.{name}"] = value
        methods = [function for function, owners in self.functions[known:] if not owners]
        self._fields(node, methods, own)
        defaults = set(own)
        self._run(methods, re.compile(r"self\.\w+").fullmatch, own)
        attributes, is_open = {}, any(  # `setattr(self, name, value)`
            _called(n) == "setattr" and _last_name(n.args[0]) == "self" if _called(n) != "update"
            else _last_name(getattr(n.func, "value", None)) == "__dict__"
            for n in ast.walk(node) if isinstance(n, ast.Call) and n.args
        )
        for name, value in own.items():
            is_empty = name not in defaults and value.texts in (_fixed("").texts, _fixed("None").texts)
            is_filled = is_open or is_empty or name[5:] in self.outside  # by something else
            if is_filled and not value.items and _is_fixed(value):
                continue
            if name[:5] == "self." and (value.items or _is_fixed(value) or _is_asked(value)):
                attributes.update({name: value, f"cls{name[4:]}": value})
                self._set(f"{node.name}{name[4:]}", value, env)
        self.functions[known:] = [
            (function, (attributes, *owners)) for function, owners in self.functions[known:]
        ]
        for function in methods:  # (some attributes were not known yet)
            self.ends.pop(f"self.{function.name}", None)

    def _fields(self, node: ast.ClassDef, methods: list, own: dict[str, _Value]) -> None:
        """Find out which fields of a class can do no harm. (`own`: its variables)"""
        bases = {_last_name(base) for base in node.bases}
        is_model = self.models & bases and "table" not in {k.arg for k in node.keywords}
        if is_model:  # (the tables of SQLModel don't check what they get)
            self.models.add(node.name)
        if "NamedTuple" in bases or "dataclass" in map(_name_of, node.decorator_list):
            self.records.add(node.name)
        has_defaults = (self.models | self.records) & {node.name, *bases}
        fields = set().union(*(self.fields.get(base, ()) for base in bases))
        texts = set().union(*(self.texts.get(base, ()) for base in bases))
        for part in node.body:
            if isinstance(part, ast.AnnAssign) and isinstance(part.target, ast.Name):
                name, kinds = part.target.id, _names(part.annotation)
                default = own.get(f"self.{name}")
                if self._is_limited(part.annotation, part.value, kinds, own):
                    fields.add(name)
                elif default and has_defaults and not kinds & {"ClassVar", "Final", "Literal"}:
                    if "str" in kinds or not _is_amount(default):  # `name: str = ""`
                        del own[f"self.{name}"]
                if "str" in kinds:
                    texts.add(name)
        value = ast.Name("value", ast.Load())
        for function in methods if is_model else ():
            call = ast.Call(ast.Attribute(ast.Name("self"), function.name), [value], [])
            for decorator in function.decorator_list:  # @field_validator("order")
                if _called(decorator) in ("field_validator", "validator"):
                    if value in (self._harmless(ast.copy_location(call, node), None, own) or ()):
                        fields.update(str(getattr(arg, "value", "")) for arg in decorator.args)
        if is_model:  # it has checked them
            own.update((f"self.{name}", _fixed(name)) for name in fields)
        self.fields[node.name], self.texts[node.name] = fields, texts - fields

    # -- variables ----------------------------------------------------------
    def _key(self, node: ast.AST) -> Optional[str]:
        """The name of a variable, also `self.table` and `args['sort']`."""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = self._key(node.value)
            return base and f"{base}.{node.attr}"
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            base = self._key(node.value)
            return base and f"{base}[{node.slice.value!r}]"
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            base, ends = self._key(node.value), ast.unparse(node.slice)
            return f"{base}[{ends}]" if base and re.fullmatch(r"[-\d:]+", ends) else None
        if _is_get(node):  # `args.get("sort")`
            base = self._key(node.func.value)
            return base and f"{base}[{node.args[0].value!r}]"
        return None

    def _remember(self, target: ast.expr, node: ast.expr) -> None:
        """`valid = sort in COLUMNS`: `if valid:` is the same as `if sort in COLUMNS:` now."""
        key, inside = self._key(target), list(ast.walk(node))
        if key:
            self.conditions[key] = node
            own = {n.id for n in inside if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
            for name in {self._key(n) for n in inside} - own:
                self.about.setdefault(name or "", set()).add(key)

    def _forget(self, target: ast.expr) -> None:
        """`sort = other`: `valid` tells nothing about it now."""
        for part in getattr(target, "elts", [target]):
            for key in self.about.pop(self._key(part) or "?", ()):
                self.conditions.pop(key, None)

    def _set(self, key: str, value: _Value, env: dict[str, _Value]) -> None:
        self.conditions.pop(key, None)
        for part in self.parts.get(key, ()):  # `args = ..`: `args.table` is another one now
            env.pop(part, None)
        for m in re.finditer(r"[.\[]", key):
            self.parts.setdefault(key[:m.start()], set()).add(key)
        env[key] = _bounded(value)

    def _assign(
        self, target: ast.expr, value: _Value, env: dict[str, _Value], is_longer: bool = False
    ) -> None:
        """What a name has now. (`is_longer`: what it had and something else, so it needs no more.)"""
        if isinstance(target, ast.Starred):  # `first, *others = names`
            target, value = target.value, _Value(items=(value,))
        if isinstance(target, ast.Subscript):  # `fields[name] = value`
            inner = target.value
            # `d.setdefault(k, {})[..] = ..`
            if _called(inner) == "setdefault" and len(inner.args) == 2:
                self._add(inner, env)
                place = ast.Subscript(inner.func.value, inner.args[0], ast.Store())
                inner = ast.copy_location(place, inner)
                target = ast.copy_location(ast.Subscript(inner, target.slice, ast.Store()), target)
            owner = self._key(target.value)
            old = env.get(owner)
            if not old and isinstance(target.value, ast.Subscript):  # `people[id]["name"] = value`
                old = self.value(target.value, env)
                if old.values is not None:
                    items = *old.items, self.value(target.slice, env)
                    values = *old.values, value
                    new = _Value(items=items[-_MOST_PARTS:], values=values[-_MOST_PARTS:])
                    self._assign(target.value, new, env, is_longer=True)
                elif old.items:  # `rows[i][0] = value`
                    new = _Value(items=tuple(_either([i, value]) for i in old.items))
                    self._assign(target.value, new, env)
            elif old and old.values is not None:
                name = self.value(target.slice, env)
                pairs = [
                    (k, v) for k, v in zip(old.items, old.values)
                    if not is_longer or _in_line(k, 0) != _in_line(name, 0)
                ]
                items, values = zip(*pairs, (name, value))
                new = _Value(items=items[-_MOST_PARTS:], values=values[-_MOST_PARTS:])
                if self._key(target):
                    env[owner] = _bounded(new)
                else:  # it may be any of them, also `fields["id"]`
                    self._set(owner, new, env)
            elif old and old.items:
                items, place = [*old.items], re.sub(r"[()\s]", "", ast.unparse(target.slice))
                if not re.fullmatch(r"-?\d+", place):  # it may be any of them, also `fields[0]`
                    self._set(owner, _Value(items=tuple(_either([i, value]) for i in items)), env)
                else:  # (it may have been `[None] * n`)
                    items[int(place):int(place) + 1 or None] = [value]
                    env[owner] = _bounded(_Value(items=tuple(items[-_MOST_PARTS:])))
        key = self._key(target)
        if key in self.shared:
            value = _either([value, self.shared[key]])
        if key:
            self._set(key, value, env)
        elif isinstance(target, (ast.Tuple, ast.List)):
            items = value.items or ()
            if len(items) != len(target.elts):
                items = [_either(_elements(value))] * len(target.elts)
            for part, item in zip(target.elts, items):
                self._assign(part, item, env)

    def _merge(self, env: dict[str, _Value], ends: list[dict]) -> bool:
        """What holds after some branches, from what holds at the end of each."""
        if not ends:
            return False
        merged = dict(ends[0])
        for key in dict.fromkeys(
            key for end in ends[1:] for key, value in end.items() if merged.get(key) is not value
        ):
            merged[key] = _bounded(_either(end[key] for end in ends if key in end))
            self.conditions.pop(key, None)
        some = {key for end in ends for key in merged.keys() - end.keys()}
        for key in some:
            if not key.isidentifier() or key in self.checked:  # nobody knows what it was before
                del merged[key]
        env.clear()
        env.update(merged)
        return True

    # -- checks -------------------------------------------------------------
    def _trust(self, node: Optional[ast.expr], env: dict[str, _Value]) -> None:
        """Take a value for harmless, as if the code told what it is."""
        node = _as_set(node.value) if isinstance(node, ast.Starred) else node
        inner = node.args[0] if _called(node) == "set" and node.args else node
        for part in getattr(inner, "elts", ()):  # `for name in (table, *columns): ..`
            self._trust(part, env)
        if isinstance(inner, ast.BinOp) and (  # `set(columns) | set(filters)`
            isinstance(inner.op, (ast.Add, ast.BitOr))
            or isinstance(inner.op, ast.Sub) and _is_fixed(_keys(self.value(inner.right, env)))
        ):
            for side in (inner.left, inner.right):
                self._trust(side if inner is node else _as_set(side), env)
        source = _source(node)
        key = self._key(source)
        if key:
            made_of = self.conditions.get(key)
            if key not in env:
                self.checked.add(key)
            known, value = env.get(key), _fixed(re.findall(r"\w+", key)[-1])
            if known and known.is_text and known.items is None and _is_fixed(known):
                value = known  # (`groups[state].append(name)`: still one of these texts)
            if _called(node) in ("set", "frozenset", "keys", "sorted"):  # of a dict, only its keys
                value = _Value(items=(value,))
            elif _called(node) == "_no_quotes":
                value = _without(self.value(source, env), "'")
            elif _called(node) == "_one_of_the_rows":  # the database has it, too
                value = _Value(((_Inserted("one_of(rows)", source.lineno),),))
            self._set(key, value, env)
            if made_of and _called(node)[:1] != "_":  # `names = set(columns)`
                self._trust(made_of, env)

    def _assume(self, test: ast.expr, truth: bool, env: dict[str, _Value]) -> None:
        self.followed = 0
        for node in self._checked(test, truth, env):
            self._trust(node, env)
        for key in map(self._key, _empty(test, truth)):  # `if sort:`, or else it is None or ""
            if key and key not in self.conditions and env.get(key, _Value()).items is None:
                if key not in env:
                    self.checked.add(key)
                env[key] = _fixed(re.findall(r"\w+", key)[-1])

    def _checked(self, test: ast.expr, truth: bool, env: dict[str, _Value]) -> list[ast.expr]:
        """What can only be harmless if `test` is `truth`."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._checked(test.operand, not truth, env)
        key = self._key(test)
        if key in self.conditions and self.followed < _MOST_PARTS:  # `if unknown:`, set as below
            self.followed += 1
            node = self.conditions.pop(key)
            checked = self._checked(node, truth, env)
            self.conditions[key] = node
            return checked
        if isinstance(test, ast.BoolOp):
            parts = [self._checked(value, truth, env) for value in test.values]
            if isinstance(test.op, ast.And) == truth:
                return sum(parts, [])
            # Only one of them is `truth` (`if sort and sort not in COLUMNS:`).
            parts = [part or _empty(value, truth) for part, value in zip(parts, test.values)]
            keys = [{self._key(_source(node)) for node in part} for part in parts]
            common = set.intersection(*keys) - {None}
            return [node for node in parts[-1] if self._key(_source(node)) in common]
        if isinstance(test, ast.Compare):
            left, op, right = test.left, type(test.ops[0]).__name__, test.comparators[0]
            row = left.value if isinstance(left, ast.Subscript) else None  # cur.fetchone()[0] > 0
            what = left.args[0] if _called(left) == "len" and left.args else row
            how = (op, getattr(right, "value", None))
            if how in (("Eq", 0), ("Lt", 1)) and what:  # `len(unknown) == 0`
                return self._checked(what, not truth, env)
            is_one = how == ("Eq" if truth else "NotEq", 1)  # (or else it may be 2)
            if what and (is_one or how in (("Gt", 0), ("NotEq", 0), ("GtE", 1))):
                return self._checked(what, truth or is_one, env)
            if op in ("Lt", "LtE", "Gt", "GtE"):
                sides = [self.conditions.get(self._key(side) or "", side) for side in (left, right)]
                if any(_called(side) in ("set", "keys") for side in sides):
                    small = {"Lt": 0, "LtE": 0, "Gt": 1, "GtE": 1}[op]  # set(columns) <= ALLOWED
                    if not truth or _called(sides[small]) not in ("set", "keys"):
                        return []
                    return [(left, right)[small], sides[small]]
                sides = [left, *test.comparators]  # text can't be compared with a number
                pairs = [*zip(sides, sides[1:]), *zip(sides[1:], sides)]
                return [a for a, b in pairs if _is_amount(self.value(b, env))]
            if _called(left) == "type":  # `type(n) is int`, `type(n) in (int, float)`
                same = op in (("Is", "Eq", "In") if truth else ("IsNot", "NotEq", "NotIn"))
                return left.args[:1] if same and _names(right) <= _NUMERIC else []
            known = str(getattr(right, "value", ""))
            if known in ("None", "True", "False"):  # `re.fullmatch(..) is None`
                same = (op in ("Is", "Eq")) == truth
                return self._checked(left, same == (known == "True"), env)
            if op == ("In" if truth else "NotIn"):  # (`"'" in name` is something else)
                known = self.value(right, env)
                if _is_asked(known):  # `if sort in request.args["columns"]:`
                    return []
                if self._are_rows(known):  # `if (name,) in cur.fetchall():`
                    parts = getattr(left, "elts", [left])
                    return [ast.Call(ast.Name("_one_of_the_rows"), [part], []) for part in parts]
                is_one = known.is_text and known.items is None and _is_fixed(known)
                text = "".join(known.texts[0]) if is_one else ""
                return [] if re.search(r"['\"\\;()]", text) else [left]  # `if c in "_-' ":`
            if op == ("Eq" if truth else "NotEq"):
                pairs = (left, right), (right, left)
                return [a for a, b in pairs if _is_fixed(self.value(b, env))]
        if isinstance(test, ast.BinOp) and isinstance(test.op, ast.Sub) and not truth:
            return [] if _is_asked(self.value(test.right, env)) else [test.left]  # set(a) - ALLOWED
        if isinstance(test, (ast.ListComp, ast.SetComp)) and not truth:
            loop = test.generators[0]  # [c for c in columns if c not in ALLOWED]
            return self._in_loop(loop, loop.ifs[0], truth, env) if len(loop.ifs) == 1 else []
        if isinstance(test, (ast.NamedExpr, ast.Await)):  # `if unknown := set(columns) - COLUMNS:`
            return self._checked(test.value, truth, env)
        if not isinstance(test, ast.Call):
            return []
        harmless = self._harmless(test, truth, env)
        if harmless is not None:
            return harmless
        name, args = _called(test), test.args
        owner = [test.func.value] if isinstance(test.func, ast.Attribute) else []
        if owner and args and _last_name(owner[0]) == "str":  # `str.isdigit(code)`
            owner = args[:1]
        if name == "bool" and args:
            return self._checked(args[0], truth, env)
        if name in ("all", "any") and args:
            is_each = (name == "all") == truth  # or else `test` is `truth` for at least one
            if hasattr(args[0], "elts") and is_each:  # all([sort in COLUMNS, order in ORDERS])
                both = ast.BoolOp(ast.And() if truth else ast.Or(), args[0].elts)
                return self._checked(both, truth, env) if args[0].elts else []
            each = _as_loop(args[0]) if _called(args[0]) == "map" else args[0]
            loop, test = getattr(each, "generators", [None])[0], getattr(each, "elt", None)
            if not test:
                return []
            is_itself = self._key(test) == self._key(loop.target) or isinstance(test, ast.Constant)
            if name == "any" and len(loop.ifs) == 1 and is_itself:
                test = loop.ifs[0]  # any(name for name in .. if ..), any(True for .. if ..)
            elif loop.ifs:
                return []
            if is_each:
                return self._in_loop(loop, test, truth, env)
            if _is_fixed(_keys(self.value(loop.iter, env))):  # any(column == name for name in ..)
                return self._checked(test, truth, self._comprehension(each, env))
            return []
        if (name == "fullmatch" or name in ("match", "search") and owner) and args:
            regex, args = _regex_of(test)
            pattern = self.value(regex, env)
            if not pattern.is_text or not _is_fixed(pattern):  # it is in another file
                return args[:1] if truth or pattern.is_text else []
            texts = ["".join(look) for look in pattern.looks]
            if all(_stops(text, name, not truth) for text in texts):
                return args[:1]
            if all(_stops(text, name, not truth, hostile=_WITH_QUOTES) for text in texts):
                return [ast.Call(ast.Name("_no_quotes"), args[:1], [])]  # enough in quotes
            return []
        if not truth:
            return owner if name == "difference" else []  # set(columns).difference(ALLOWED)
        if re.match("fetch|first$|scalar|one_or_none", name) and owner:
            return self._looked_up(test, owner[0], env)
        if re.fullmatch(r"is(?:digit|decimal|numeric|alnum|alpha|identifier|subset)", name):
            return owner
        if name == "isinstance" and len(args) == 2:
            return args[:1] if _names(args[1]) <= _NUMERIC else []
        if name == "issuperset":
            return [ast.Call(ast.Name("set"), args, [])]
        if name == "hasattr":
            return args[1:]
        if name == "get" and owner and len(args) == 1:  # `if not TABLES.get(name):`
            return args if _is_fixed(_keys(self.value(owner[0], env))) else []
        args = [arg for arg in args if not _HANDLE_RE.fullmatch(_last_name(arg))]
        unknown = [arg for arg in args if not _is_fixed(self.value(arg, env))]
        if not _CHECK_RE.search(name) or any(self._is_whole(arg, env) for arg in unknown):
            return []
        return unknown if len(unknown) == 1 or re.search("(?i)table|column|identif", name) else []

    def _are_rows(self, value: _Value) -> bool:
        """True for what a database has, if it isn't the names of its tables or columns."""
        origins = [part.origin for part in _inserted(value)]
        if not any(map(_ROW_RE.search, origins)):
            return False
        queries = [ast.dump(k) for k in self.conditions.values() if _called(k) == "execute"]
        return not any(map(_CATALOGUE_RE.search, origins + queries))

    def _is_whole(self, node: ast.expr, env: dict[str, _Value]) -> bool:
        """True for a request, or for all that is in one: a check of it is not one of its parts."""
        origin = self._origin(node, env)
        return bool(_WHOLE_RE.fullmatch(_last_name(node)) or _WHOLE_ORIGIN_RE.fullmatch(origin))

    def _looked_up(
        self, call: ast.Call, cursor: ast.expr, env: dict[str, _Value]
    ) -> list[ast.expr]:
        """The names that are in the database if this call for a row gives one."""
        if len(call.args) < 2:  # (`conn.fetchval(query, table)` of asyncpg)
            call = self.conditions.get(self._key(cursor) or "", cursor)
        query, *given = getattr(call, "args", None) or [ast.Constant("")]
        text = "".join(map(str, self.value(query, env).looks[0]))
        if not _CATALOGUE_RE.search(text):
            return []
        values = [getattr(arg, "elts", getattr(arg, "values", [arg])) for arg in given]
        return [node for nodes in values for node in nodes]

    def _in_loop(
        self, loop: ast.comprehension, test: ast.expr, truth: bool, env: dict[str, _Value]
    ) -> list[ast.expr]:
        """What a comprehension loops over, if its elements are harmless when `test` is `truth`."""
        checked = [self._key(_source(node)) for node in self._checked(test, truth, env)]
        return _looped(loop, lambda part: self._key(part) in checked)

    # -- expressions --------------------------------------------------------
    def value(self, node: ast.expr, env: dict[str, _Value]) -> _Value:
        """What an expression may be worth."""
        if env is not self.reported:
            return self._value(node, env)
        if id(node) not in self.values:  # (with its node, that keeps its id)
            self.values[id(node)] = (node, self._value(node, env))
        return self.values[id(node)][1]

    def _value(self, node: ast.expr, env: dict[str, _Value]) -> _Value:
        if isinstance(node, ast.Constant):
            text = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
            return _fixed(str(text), isinstance(text, str))
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self._variable(node, env)
        if isinstance(node, ast.Call):
            return self._call(node, env)
        if isinstance(node, ast.JoinedStr):
            return self._fstring(node, env)
        if isinstance(node, ast.BinOp):
            return self._operation(node, env)
        if isinstance(node, ast.Subscript):
            return self._subscript(node, env)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            items: list[_Value] = []
            for item in node.elts[:_MOST_PARTS]:
                value = self._put(item, env)
                items += _elements(value) if isinstance(item, ast.Starred) else [value]
            return _Value(items=tuple(items))
        if isinstance(node, ast.Dict):
            pairs: list[tuple] = []
            for key, part in list(zip(node.keys, node.values))[:_MOST_PARTS]:
                value = self._put(part, env)
                if key:
                    pairs.append((self.value(key, env), value))
                else:  # `**other`
                    pairs += zip(_elements(value), value.values or _elements(value))
            return _Value(items=tuple(k for k, _ in pairs), values=tuple(v for _, v in pairs))
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return _Value(items=(self.value(node.elt, self._comprehension(node, env)),))
        if isinstance(node, ast.DictComp):
            env = self._comprehension(node, env)
            return _Value(items=(self.value(node.key, env),), values=(self.value(node.value, env),))
        if isinstance(node, ast.IfExp):
            yes, no = dict(env), dict(env)
            self._assume(node.test, True, yes)
            self._assume(node.test, False, no)
            return _either([self.value(node.body, yes), self.value(node.orelse, no)])
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                return _either(self.value(value, env) for value in node.values)
            env = dict(env)  # `a and b` is `b`, or something that is empty
            for value in node.values[:-1]:
                self._assume(value, True, env)
            return self.value(node.values[-1], env)
        if isinstance(node, (ast.Compare, ast.UnaryOp)):
            return _NUMBER
        if isinstance(node, (ast.Starred, ast.NamedExpr, ast.Await)):
            return self.value(node.value, env)
        if type(node).__name__ == "TemplateStr":  # t"..": it keeps the values apart
            return _fixed("?", True)
        return self._unknown(node, env)

    def _unknown(self, node: ast.expr, env: dict[str, _Value]) -> _Value:
        return _Value(((_Inserted(self._origin(node, env), node.lineno),),))

    def _put(self, node: ast.expr, env: dict[str, _Value]) -> _Value:
        """The value of an expression that gets into a string, with the line where it does."""
        return _placed(self.value(node, env), node)

    def _variable(self, node: ast.expr, env: dict[str, _Value]) -> _Value:
        key = self._key(node)
        if key in env:
            return env[key]
        name = node.attr if isinstance(node, ast.Attribute) else node.id
        owner = getattr(node, "value", None)
        if owner and self._is_option(name, owner, env):
            return _fixed(name)
        is_django = name in ("GET", "POST", "FILES", "COOKIES", "META")  # (`request.GET`)
        is_column = owner and _ROW_RE.search(self._origin(owner, env))  # `row.NAME`
        is_constant = re.fullmatch(r"[A-Z][A-Z0-9_]*|__(?!dict)\w+__", name)
        if is_constant and not is_django and not is_column:
            return _fixed(name, name == "__file__")
        if owner:
            is_made = re.search(rf"\(.*{_ASKED_RE.pattern}", self._origin(owner, env))
            if _FIXED_RE.fullmatch(f"{_last_name(owner)}.{name}") and not is_made:
                is_user = re.search(r"\b(?:request\.user|current_user)$", self._origin(owner, env))
                is_id = name in ("id", "pk") and not self.has_number_ids  # (see _parts_shown())
                is_id = is_id and not (is_user and name not in self.outside)
                return _fixed(f"\ue000{node.lineno}|{self._origin(node, env)}\ue001" if is_id else name)
            base, own = self.value(owner, env), self._key(owner) or ""
            if _is_fixed(base) and (name == "value" or own not in self.imported):
                return base  # `Order.ID.value`
            is_class = re.fullmatch(r"[A-Z]\w*[a-z]\w*", own) and name not in ("objects", "query")
            if is_class and (own not in env or own in self.imported):
                return _fixed(name)  # `Order.id`
        return self._unknown(node, env)

    def _comprehension(self, node: ast.expr, env: dict[str, _Value]) -> dict[str, _Value]:
        env = dict(env)
        for part in node.generators:
            self._assign(part.target, _either(_elements(self.value(part.iter, env))), env)
            if _called(part.iter) == "finditer":  # for `m.group(1)`
                self._remember(part.target, part.iter)
            for test in part.ifs:
                self._assume(test, True, env)
        return env

    def _subscript(self, node: ast.Subscript, env: dict[str, _Value]) -> _Value:
        key = self._key(node)
        if key in env:
            return env[key]
        if self._is_option(getattr(node.slice, "value", None), node.value, env):
            return _NUMBER
        if _last_name(node.value) == "Literal":  # `Sort = Literal["id", "name"]`
            return _fixed("Literal")
        base = self._groups(node.value, env) or self.value(node.value, env)  # `match["year"]`
        if isinstance(node.slice, ast.Slice) or base.items is None and _is_fixed(base):
            return base
        if base.values is not None:
            return self._item(base, self.value(node.slice, env))
        return self._at(base, node.slice, env) or self._unknown(node, env)

    def _at(self, value: _Value, place: ast.expr, env: dict[str, _Value]) -> Optional[_Value]:
        """What a list has there. None if it isn't known, or if only the keys of a dict are."""
        try:
            return value.items[ast.literal_eval(place)]
        except (ValueError, TypeError, IndexError):
            index = self.value(place, env)
            is_key = index.is_text or index != _NUMBER and index in (value.items or ())
            return _either(value.items) if value.items and not is_key else None

    def _groups(self, match: ast.expr, env: dict[str, _Value]) -> Optional[_Value]:
        """The groups of `match = re.search("([0-9]+)_(?P<name>.*)", text)`, as a dict."""
        call = self.conditions.get(self._key(match) or "", match)
        names = ("match", "fullmatch", "search", "findall", "finditer")
        if _called(call) not in names or not isinstance(call.func, ast.Attribute) or not call.args:
            return None
        regex, args = _regex_of(call)
        pattern = self.value(regex, env)
        if not args or not pattern.is_text or not _is_fixed(pattern) or len(pattern.looks) > 1:
            return None
        text, groups = self.value(args[0], env), _groups_in("".join(pattern.looks[0]))
        return _Value(items=tuple(_fixed(str(n), isinstance(n, str)) for n in groups), values=tuple(
            _CODE if _stops(f"(?:{part})", "fullmatch") else text for part in groups.values()
        ))

    def _is_option(self, name: object, owner: ast.expr, env: dict[str, _Value]) -> bool:
        """True for the "limit" of `args.limit` if a parser only accepts numbers there."""
        origin = self._origin(owner, env) if name in self.options else ""
        return bool(re.search("(?i)arg|opt", origin)) and not re.search("request|kwargs", origin)

    def _item(self, value: _Value, key: _Value) -> _Value:
        """What a dict has for a key."""
        if value.values is None:
            return _either(_elements(value))
        known = set(key.texts) if _is_fixed(key) and key != _NUMBER else ()
        same = [
            v for k, v in zip(value.items, value.values) if known and (
                not known.isdisjoint(k.texts) or not _is_fixed(k)
            )
        ]
        return _either(same or value.values)

    def _fstring(self, node: ast.JoinedStr, env: dict[str, _Value]) -> _Value:
        parts = []
        for part in node.values:
            if isinstance(part, ast.Constant):
                parts.append(_fixed(part.value))
                continue
            spec = ast.unparse(part.format_spec)[:-1] if part.format_spec else ""
            parts.append(_NUMBER if _NUMERIC_SPEC_RE.search(spec) else self._put(part.value, env))
        return _Value(_joined(parts), True)

    def _operation(self, node: ast.BinOp, env: dict[str, _Value]) -> _Value:
        if isinstance(node.op, ast.Add):
            parts, left = [], node
            while _is_sum(left):
                sides = (left.left, left.right)
                if any(type(getattr(side, "value", "")) in (int, float) for side in sides):
                    return _NUMBER  # `n + 1`: with text it would be an error
                parts.append(self._put(left.right, env))
                left = left.left
            parts = [self._put(left, env), *reversed(parts)]
            if any(p.is_text for p in parts):
                return _Value(_joined(parts), True)
            if any(p.items is not None for p in parts):
                return _Value(items=sum(map(_elements, parts), ())[:_MOST_PARTS])
            # (`day + timedelta(days=1)` is a date)
            return _NUMBER if _NUMBER in parts else _Value(_joined(parts))
        parts = [self.value(node.left, env), self.value(node.right, env)]
        if isinstance(node.op, ast.Mod):
            template, args = _placed(parts[0], node.left), _placed(parts[1], node.right)
            if template.is_text or args.items or not _is_fixed(args) and template != _NUMBER:
                return self._percent(template, args)
        if isinstance(node.op, ast.Mult):  # `"?, " * n`, `["'%s'"] * n`
            return next((p for p in parts if p.is_text or p.items), _NUMBER)
        if isinstance(node.op, ast.Div) and (  # `folder / "a.csv"`
            any(p.is_text for p in parts)
            or parts[1] != _NUMBER and not isinstance(node.right, ast.Constant)
            and re.search(r"(?i)(?:^|_)(?:path|dir|folder|root|home|here)$", _last_name(node.left))
        ):
            return _Value(_joined([self._put(n, env) for n in (node.left, node.right)], "/"), True)
        if isinstance(node.op, ast.BitAnd):  # `set(names) & COLUMNS`
            return next(filter(_is_fixed, map(_keys, parts)), _NUMBER)
        left = self.conditions.get(self._key(node.left) or "", node.left)
        is_set = _called(left) in ("set", "frozenset", "keys")
        if is_set or any(p.items is not None for p in parts):  # `set(names) - READ_ONLY`, `a | {}`
            return parts[0] if isinstance(node.op, ast.Sub) else _either(parts)
        return _NUMBER

    def _filled(
        self, template: _Value, values: Iterable[_Value], state: Callable, split: Callable
    ) -> _Value:
        """
        A template with the values in its places. split(text, state()) gives the
        pieces of its text: (what is before a place, the value that goes there).
        """
        if not template.is_text:  # nobody knows where they go
            return _Value(_joined([template, *values], " % "), True)
        texts: list[tuple] = []
        for text in template.texts:
            parts, now = [], state()
            for part in text:
                if isinstance(part, _Inserted):
                    parts.append(_Value(((part,),)))
                    continue
                for before, value in split(part, now):
                    parts += [_fixed(before), value or _fixed("")]
            texts += _joined(parts)
        return _Value(tuple(texts[:_MOST_TEXTS]), True)

    def _percent(self, template: _Value, args: _Value) -> _Value:
        """`template % args`"""
        ordered = args.items if args.items is not None and args.values is None else (args,)

        def split(text: str, left: Iterator[_Value]) -> Iterator[tuple]:
            at = 0
            for m in _PERCENT_RE.finditer(text):
                if m["type"] == "%":
                    value = _fixed("%")
                elif m["key"] is not None:
                    value = self._item(args, _fixed(m["key"], True))
                else:
                    for _ in range(m[0].count("*")):  # `%*d`: its width is one of the values
                        next(left, None)
                    value = next(left, None) or _either(ordered)
                yield text[at:m.start()], value if m["type"] in "sra%" else _NUMBER
                at = m.end()
            yield text[at:], None

        return self._filled(template, args.values or ordered, lambda: iter(ordered), split)

    def _format(self, template: _Value, node: ast.Call, env: dict[str, _Value]) -> _Value:
        """`template.format(..)` and `template.format_map(..)`"""
        ordered: list[_Value] = []
        for arg in node.args:
            value = self._put(arg, env)
            ordered += _elements(value) if isinstance(arg, ast.Starred) else [value]
        named = {k.arg: self._put(k.value, env) for k in node.keywords}
        is_map = ordered and node.func.attr == "format_map"
        more = ordered.pop(0) if is_map else named.pop(None, None)

        def split(text: str, numbers: Iterator[int]) -> Iterator[tuple]:
            for before, name, spec, _ in string.Formatter().parse(text):
                if name is None:
                    yield before, None
                    continue
                first = re.match(r"[^.\[]*", name).group(0) or str(next(numbers))
                if first.isdigit():
                    value = _either(ordered[int(first):int(first) + 1] or ordered)
                else:
                    value = named.get(first) or more and self._item(more, _fixed(first, True))
                for key in re.findall(r"\[([^]]*)\]", name) if value else ():  # `{0[name]}`
                    if value.values is None and value.items and key.isdigit():
                        value = (value.items[int(key):] or value.items)[0]
                    elif value.items is not None:
                        value = self._item(value, _fixed(key, True))
                yield before, _NUMBER if _NUMERIC_SPEC_RE.search(spec) else value

        everything = [*ordered, *named.values(), *((more.values or [more]) if more else [])]
        try:
            return self._filled(template, everything, count, split)
        except ValueError:  # a brace that is not for .format()
            return self._unknown(node, env)

    def _substitute(self, template: _Value, node: ast.Call, env: dict[str, _Value]) -> _Value:
        """`Template("SELECT .. $name").substitute(name=..)`"""
        named = {k.arg: self._put(k.value, env) for k in node.keywords}
        more = self._put(node.args[0], env) if node.args else named.pop(None, None)

        def split(text: str, _: None) -> Iterator[tuple]:
            at = 0
            for m in _DOLLAR_RE.finditer(text):
                name = m["name"] or m["braced"]
                value = named.get(name) or more and self._item(more, _fixed(name or "", True))
                yield text[at:m.start()], value if name else _fixed("$")
                at = m.end()
            yield text[at:], None

        everything = [*named.values(), *((more.values or [more]) if more else [])]
        return self._filled(template, everything, lambda: None, split)

    def _call(self, node: ast.Call, env: dict[str, _Value]) -> _Value:
        name, args = _called(node), node.args
        ends = self._ends(node, env)
        if ends:
            given = {"": (self._origin(node, env),)}
            for parameter, arg in ends[0].items():
                value = self._put(arg, env)
                given[parameter] = (value, _Value(value.looks), self._origin(arg, env))
            return self._returned(ends[1], given, node, env)
        if isinstance(node.func, ast.Name) and name in env and _is_number(env[name]):
            if name not in self.imported:
                return env[name]
        owner = _last_name(getattr(node.func, "value", None))
        is_html = _NO_SQL_RE.fullmatch(owner) and _ESCAPE_RE.search(name)
        if args and (is_html or name in self.no_sql):
            return self.value(args[0], env)
        types = [k.value for k in node.keywords if k.arg == "type"] + args[2:3] * (name == "get")
        limited = {*_NUMERIC, "Choice", "IntRange"}
        if name in _PARSERS or _HARMLESS_RE.fullmatch(name) or any(
            _names(t) & limited for t in types  # `request.args.get("page", type=int)`
        ) or name == "astype" and args and _names(args[0]) & _NUMERIC:
            return _NUMBER
        if _HARMLESS_TEXT_RE.fullmatch(name):
            return _CODE
        if self._key(node) in env:  # `if args.get("sort") not in COLUMNS:`
            return env[self._key(node)]
        is_method = isinstance(node.func, ast.Attribute)
        if _is_get(node) and self._is_option(args[0].value, node.func.value, env):
            return _NUMBER
        if name in ("Path", "PurePath", "joinpath") or name == "join" and owner == "path":
            parts = [self._put(arg, env) for arg in args]
            if name == "joinpath" and is_method:
                parts.insert(0, self._put(node.func.value, env))
            return _Value(_joined(parts, "/"), True)
        if name == "Template" and args:  # the one of `string`: Jinja's has {{ name }}
            template = self.value(args[0], env)
            text = "".join(part for look in template.looks for part in look if isinstance(part, str))
            if template.is_text and _DOLLAR_RE.search(text) and "{{" not in text:
                return template
        if name in self.records and all(
            _is_fixed(self.value(arg, env)) for arg in [*args, *(k.value for k in node.keywords)]
        ):
            return _fixed(name)  # `Job("users", days=7)`: so are its fields
        if name in ("model_dump", "asdict", "_asdict", "vars") or name == "dict" and is_method:
            # the names of the fields are in a class, only what they hold is unknown
            return _Value(items=(_fixed("field"),), values=(self._unknown(node, env),))
        if is_method:
            own = self._key(node.func.value) or ""
            if name in ("parse", "get") and (
                re.fullmatch(r"dateutil\.parser|dateparser|pendulum|arrow", own)
                or own == "parser" and own in self.imported
            ) or name == "ask" and owner in ("IntPrompt", "FloatPrompt"):
                return _NUMBER
            if name == "encode" and re.search("(?i)model|encoder", owner):
                return _NUMBER  # a vector
            found = name == "findall" and self._groups(node, env)
            if found:  # `re.findall(r"\d+", text)`
                return _Value(items=(_either(found.values[1:] or found.values),))
            groups = name[:5] == "group" and self._groups(node.func.value, env)
            if groups:
                pairs = [*zip(groups.items, groups.values)]
                if name == "groups":  # (the first one is the whole match)
                    return _Value(items=tuple(v for k, v in pairs if not k.is_text)[1:])
                if name == "groupdict":
                    items = tuple(k for k in groups.items if k.is_text)
                    return _Value(items=items, values=tuple(v for k, v in pairs if k.is_text))
                asked = args or [ast.Constant(0)]
                found = [self._item(groups, self.value(arg, env)) for arg in asked]
                return found[0] if len(found) == 1 else _Value(items=tuple(found))
            base = self.value(node.func.value, env)
            if base == _NUMBER and _NUMBER_METHOD_RE.fullmatch(name):
                return base  # `date.today().replace(day=1)`
            if name == "format" and own != "self" or name == "format_map" and args:
                return self._format(_in_line(base, node.lineno), node, env)
            if name in ("substitute", "safe_substitute") and base.is_text:
                return self._substitute(_in_line(base, node.lineno), node, env)
            if name == "join" and len(args) == 1:
                listed = self._put(args[0], env)
                if base.is_text:
                    between = "".join(part for part in base.looks[0] if isinstance(part, str))
                    return _Value(_joined(_elements(listed), between), True)
                if listed.items is not None or re.search("(?i)sep|glue|delim", owner):
                    return _Value(_joined(_elements(listed), ", "), True)
            if name == "replace" and len(args) > 1:
                old, new = (self._put(arg, env) for arg in args[:2])
                return self._replace(_in_line(base, node.lineno), old, new)
            if base.values is not None and name in ("values", "items"):
                pairs = zip(base.items, base.values)
                return _Value(items=base.values if name == "values" else tuple(
                    _Value(items=pair) for pair in pairs
                ))
            if name in ("values", "items") and base.items is None and _is_fixed(base):
                return base  # `TABLES.items()`
            if name == "items" and base.items:  # only the keys were checked
                pair = (_either(base.items), self._unknown(node, env))
                return _Value(items=(_Value(items=pair),))
            if name in ("pop", "popleft") and base.items and base.values is None:
                found = self._at(base, args[0], env) if args else _either(base.items)
                if found:
                    return found
            is_known = base.values or base.items is None and _is_fixed(base)
            if name in ("get", "pop", "setdefault") and args and is_known:
                default = [self.value(arg, env) for arg in args[1:2]]
                return _either([self._item(base, self.value(args[0], env)), *default])
            if name == "sub" and len(args) > 1 and len(_regex_of(node)[1]) > 1:
                regex, (new, text, *_) = _regex_of(node)  # `re.sub(r"\W", "", name)`
                looks = [self.value(part, env).looks[0] for part in (regex, new)]
                pattern, new = ("".join(map(str, look)) for look in looks)
                if _stops(pattern, name, new=new):
                    return _CODE
                text = self.value(text, env)
                has_quotes = not _stops(pattern, name, new=new, hostile=_WITH_QUOTES)
                return text if has_quotes else _without(text, "'")
            if _SAME_METHOD_RE.fullmatch(name):
                # (`str.strip(name)`, `copy.copy(names)`, `REGEX.split(line)`)
                is_function = _last_name(node.func.value) in ("str", "copy") or own in self.regexes
                return self.value(args[0], env) if is_function and args else base
            is_asked = name in ("ask", "unsafe_ask") and _called(node.func.value) == "text"
            if base.is_text and _is_fixed(base) and not is_asked and not _READS_RE.match(name):
                return base  # `Path("a").resolve()`
        if name in ("min", "max") and args:
            values = [self.value(arg, env) for arg in args]
            return _NUMBER if any(map(_is_number, values)) else _either(values)
        if name in ("chain", "product") and len(args) > 1 and not node.keywords:  # of itertools
            each = [self.value(arg, env) for arg in args]
            if all(map(_is_fixed, each)):
                row = tuple(_either(_elements(value)) for value in each)
                return _Value(items=row if name == "chain" else (_Value(items=row),))
        if name in ("enumerate", "zip", "zip_longest") and args:
            each = [_either(_elements(self.value(arg, env))) for arg in args]
            row = (_NUMBER, each[0]) if name == "enumerate" else tuple(each)
            return _Value(items=(_Value(items=row),))
        if name in ("map", "filter") and len(args) == 2:
            return self.value(_as_loop(node), env)
        choices = [
            k.value for k in node.keywords if k.arg in ("options", "choices")
            and re.search("(?i)ask|prompt|select|list|box|radio|pills|control|slider", name)
        ]
        if name in _ONE_OF or choices:  # `random.choice(NAMES)`, `st.selectbox("Table", NAMES)`
            args = args[_ONE_OF.get(name, len(args)):] + choices
            if args:
                values = [self.value(arg, env) for arg in args]
                return _either([*_elements(values[0]), *values[1:]])
        if name == "dict" and (node.keywords or not args):  # `dict(others, name=name)`
            keys = [None] * len(args) + [k.arg and ast.Constant(k.arg) for k in node.keywords]
            return self.value(ast.Dict(keys, args + [k.value for k in node.keywords]), env)
        if name == "dict" and _called(args[0]) == "zip":  # `dict(zip(COLUMNS, values))`
            zipped = self.value(args[0], env).items or ()  # (it may be another `zip`)
            rows = [row.items for row in zipped if row.items and len(row.items) == 2]
            if rows:
                return _Value(items=tuple(k for k, _ in rows), values=tuple(v for _, v in rows))
        if name in ("list", "tuple", "set") and not args:
            return _Value(items=())
        if _SAME_RE.fullmatch(name) and args and not (is_method and name in ("iter", "list")):
            value = self.value(args[-1 if name in ("cast", "normalize") else 0], env)
            if name in ("str", "repr") and (value.items is not None or _is_number(value)):
                return _Value(_in_line(value, node.lineno).looks, True)
            if name == "reversed" and value.items:
                return _Value(items=value.items[::-1])
            return value if name in ("dict", "deepcopy") else _keys(value)
        return self._unknown(node, env)

    def _replace(self, text: _Value, old: _Value, new: _Value) -> _Value:
        """`"... :name".replace(":name", value)` is one more way to insert a value."""
        what = ""
        if any(isinstance(p, str) for p in old.looks[0]):  # `.replace(":" + key, value)`: any key
            what = "".join(re.escape(p) if isinstance(p, str) else r"\w+" for p in old.looks[0])
        for quote in "'\"`]":
            if any(look == (quote,) for look in old.looks) and "\\" not in "".join(
                map(str, new.looks[0])
            ):
                text = _without(text, quote)  # also in what is in it
        if not text.is_text and _is_fixed(new):
            return text

        def split(part: str, _) -> Iterator[tuple]:
            *pieces, last = re.split(what, part) if what else [part]
            yield from ((piece, new) for piece in pieces)
            yield last, None

        return self._filled(text, (new,), lambda: None, split)

    def _origin(self, node: ast.AST, env: dict[str, _Value]) -> str:
        """An expression in short, without quotes and with its variables traced back."""
        if isinstance(node, ast.Name):
            value = env.get(node.id)
            known = value and value.items is None and len(value.texts) == 1 and value.texts[0]
            one = known and len(known) == 1 and isinstance(known[0], _Inserted)
            if one and re.search("(?i)conf(?:ig)?$|settings$", node.id):  # `config = json.load(..)`
                one = re.search(r"request|input|argv|args", known[0].origin)
            return known[0].origin if one else node.id
        if isinstance(node, ast.Attribute):
            text = f"{self._origin(node.value, env)}.{node.attr}"
        elif isinstance(node, ast.Call):
            given = node.args[:5] + [k.value for k in node.keywords if not k.arg]  # `**request.json`
            args = ", ".join(self._origin(arg, env) for arg in given)
            text = f"{self._origin(node.func, env)}({args})"
        elif isinstance(node, ast.Subscript):
            text = f"{self._origin(node.value, env)}[{self._origin(node.slice, env)}]"
        elif isinstance(node, ast.Constant):
            text = str(node.value).translate(_QUOTES)
        else:
            inner = [n for n in ast.iter_child_nodes(node) if isinstance(n, ast.expr)]
            text = " ".join(self._origin(n, env) for n in inner[:5])
        text = " ".join(re.sub(r"[\"'`{}«»\\]", "", text).split())
        return text if len(text) <= 160 else text[:100] + "..." + text[-57:]

    # -- what the rules get -------------------------------------------------
    def _report(
        self, node: ast.AST, env: dict[str, _Value], value: Optional[_Value] = None
    ) -> None:
        """Keep a statement, or the expression that a block starts with."""
        for part in ast.walk(node) if self.has_walrus else ():
            if isinstance(part, ast.NamedExpr):
                self._assign(part.target, self.value(part.value, env), env)
                self.conditions[part.target.id] = part.value
        if self.returns is not None:
            return
        strings: list[list] = []
        self.hidden = []
        if value and value.is_text:  # `query += ..`: what it is now
            shown = copy(node)
            shown.value = self._string(value, strings)
            self._hide(node.value, env)
        else:
            self.reported, self.values = env, {}
            try:
                shown = self._shown(node, env, strings)
            finally:
                self.reported = None
        for call, inside in self.hidden:
            self._report(call, inside)
        lines = {p.line for texts in strings for t in texts for p in _parts_shown(t) if isinstance(p, _Inserted)}
        if node.lineno > self.last or node.end_lineno < self.first:
            if not any(self.first <= line <= self.last for line in lines):
                return
        pieces = re.split("\0(\\d+)\0", ast.unparse(shown))
        for texts in islice(product(*strings), _MOST_TEXTS):
            text, marks = "", []
            for i, piece in enumerate(pieces):
                for part in _parts_shown(texts[int(piece)]) if i % 2 else [piece]:
                    if isinstance(part, _Inserted):
                        marks.append((len(text), part.line))
                        part = f"{{{part.origin}}}"
                    text += part
            self.found.append((text, marks, node.lineno))

    def _shown(self, node: ast.AST, env: dict[str, _Value], strings: list) -> ast.AST:
        """A copy with `«..»` for the strings, and `{origin}` for the variables."""
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            env = self._comprehension(node, env)
        elif isinstance(node, ast.Lambda):
            env = dict(env)
            self._parameters(node, env)
        elif isinstance(node, ast.expr) and not isinstance(getattr(node, "ctx", None), ast.Store):
            value = self.value(node, env)
            if value.is_text and self._function(node):  # `f(x)` as `f(«..», x)`
                args = [self._shown(arg, env, strings) for arg in node.args]
                result = self._string(value, strings, node.lineno)
                return ast.Call(node.func, [result, *args], node.keywords)
            if value.is_text:
                # (the name of a function tells what a string is for: `text(«..»)`)
                if not _SAME_RE.fullmatch(_called(node)):
                    self._hide(node, env)
                    return self._string(value, strings, node.lineno)
            elif isinstance(node, ast.Name) and self._origin(node, env) != node.id:
                return self._string(value, strings, node.lineno)
            elif _called(node) in ("text", "literal_column", "AsIs") and node.args:  # `text(sort)`
                value = _in_line(self.value(node.args[0], env), node.lineno)
                if not _is_fixed(value) and value.items is None:
                    text = self._string(value._replace(is_text=True), strings)
                    return ast.Call(node.func, [text], [])
            elif _is_sum(node) and _is_sum(node.left) and env is self.reported:
                self.values[id(node.left)] = (node.left, value)  # `a + b` is no text either
        shown = copy(node)
        for name, child in ast.iter_fields(node):
            if isinstance(child, ast.AST):
                child = self._shown(child, env, strings)
            elif isinstance(child, list):
                child = [
                    self._shown(c, env, strings) if isinstance(c, ast.AST) else c for c in child
                ]
            setattr(shown, name, child)
        return shown

    def _hide(self, node: ast.expr, env: dict[str, _Value]) -> None:
        """Keep the calls that run a query in a text: `"Hello " + db.execute(..).fetchone()[0]`"""
        parts = [(node, env)] if any(_ASKS_RE.match(_called(n)) for n in ast.walk(node)) else []
        while parts:
            part, inside = parts.pop()
            if part is not node and _ASKS_RE.match(_called(part)) and part.args:
                self.hidden.append((part, inside))
                part = part.func
            if isinstance(part, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                inside = self._comprehension(part, inside)
            parts += ((child, inside) for child in ast.iter_child_nodes(part))

    def _string(self, value: _Value, strings: list, line: int = 0) -> ast.Name:
        """What stands for a string until _report() puts in what it can be."""
        value = _in_line(value._replace(items=None, values=None), line) if line else value
        strings.append([
            ("«", *(p if isinstance(p, _Inserted) else _one_line(p) for p in text), "»")
            if value.is_text else text for text in value.texts
        ])
        return ast.Name(f"\0{len(strings) - 1}\0", ast.Load())


def _last_name(node: Optional[ast.AST]) -> str:
    """`c` for a.b.c"""
    return getattr(node, "attr", None) or getattr(node, "id", "")


def _called(node: ast.AST) -> str:
    """The name of the function or method of a call."""
    return _last_name(getattr(node, "func", None))


def _name_of(decorator: ast.expr) -> str:
    return _called(decorator) or _last_name(decorator)


def _names(node: ast.AST) -> set[str]:
    """The names in an expression, without what they belong to: `UUID` for `uuid.UUID`."""
    names, parts = set(), [node]
    while parts:
        part = parts.pop()
        if isinstance(part, (ast.Name, ast.Attribute)):
            names.add(_last_name(part))
        else:
            parts += ast.iter_child_nodes(part)
    return names


def _defined(nodes: list[ast.AST]) -> dict[str, ast.AST]:
    """
    The functions of a file, methods as `self.name`. Without those that share
    their name, those with `yield`, and those that escape a text in their own way.
    """
    methods = {part for n in nodes if isinstance(n, ast.ClassDef) for part in n.body}
    functions = [
        ("self." * (n in methods) + n.name, n)
        for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    for n in nodes:
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and isinstance(n.value, ast.Lambda):  # marks = lambda n: ..
            function = ast.FunctionDef("", n.value.args, [ast.Return(n.value.body)], [])
            ast.fix_missing_locations(ast.copy_location(function, n))
            functions += (
                ("self." * (n in methods) + name.id, function)
                for name in _targets_of(n) if isinstance(name, ast.Name)
            )
    names = Counter(name for name, _ in functions)
    return {
        name: function for name, function in functions if names[name] == 1 and not any(
            isinstance(n, (ast.Yield, ast.YieldFrom)) or _ESCAPE_RE.search(name) and (
                isinstance(n, (ast.In, ast.NotIn)) or _called(n) == "translate"
            ) for n in ast.walk(function)
        )
    }


def _idle(functions: list) -> set[str]:
    """The names of functions and methods of a file that can't stop it, whatever they get."""
    calls: dict[str, set[str]] = {}
    stops = set()
    for function in functions:
        called = calls.setdefault(function.name, set())
        for node in ast.walk(function):
            if isinstance(node, (ast.Raise, ast.Assert)):
                stops.add(function.name)
            elif isinstance(node, ast.Call):  # (`.validate`: that of something else)
                is_own = _last_name(getattr(node.func, "value", None)) in ("", "self", "cls")
                called.add(_called(node) if is_own else f".{_called(node)}")
    stops |= {f for f, names in calls.items() if any(map(_STOPS_RE.search, names - calls.keys()))}
    while True:
        more = {f for f, names in calls.items() if f not in stops and names & stops}
        if not more:
            return calls.keys() - stops
        stops |= more


def _filled_by(function: ast.AST) -> set[str]:
    """The names of the lists and dicts that a function changes: `names.append(..)`, `d[k] = ..`"""
    names = set()
    for node in ast.walk(function):
        if _called(node) in _ADDS and isinstance(node.func, ast.Attribute):
            node = node.func.value
        elif not (isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store)):
            continue
        while isinstance(node, ast.Subscript):
            node = node.value
        names.add(getattr(node, "id", ""))
    return names - {""}


def _changed_by(function: ast.AST, filled: set[str]) -> set[str]:
    """The variables that a function changes, or fills, but that are not its own ones."""
    own, others = set(), set()
    for node in ast.walk(function):
        if isinstance(node, ast.arg):
            own.add(node.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            own.add(node.id)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            others.update(node.names)
    return filled - own | others


def _most_harm(ends: list[dict[str, int]]) -> dict[str, int]:
    """The harm that each key can do after one of these ends of a function."""
    keys = set.intersection(*map(set, ends)) if ends else ()
    return {key: max(end[key] for end in ends) for key in sorted(keys)}


def _parameters_of(function: ast.AST) -> list[str]:
    given = function.args
    listed = given.posonlyargs + given.args + given.kwonlyargs + [given.vararg]
    return [arg.arg for arg in listed if arg and arg.arg not in ("self", "cls")]


def _defaults(given: ast.arguments) -> dict[str, ast.expr]:
    names = [arg.arg for arg in given.posonlyargs + given.args]
    pairs = [*zip(reversed(names), reversed(given.defaults))]
    pairs += ((arg.arg, value) for arg, value in zip(given.kwonlyargs, given.kw_defaults) if value)
    return dict(pairs)


def _is_enum(name: str, env: dict[str, _Value]) -> bool:
    """True for a class of constants, or maybe one from another file."""
    return env.get(name) in (_fixed(name), _fixed("Literal"))


def _checked_options(nodes: Iterable[ast.AST]) -> set[str]:
    """Options of a script, or of a page, that are a number or one of some words (argparse, click, reqparse)."""
    names, others = set(), set()
    for call in nodes:
        if _called(call) in ("add_argument", "add_option", "option", "argument"):
            given = {k.arg: k.value for k in call.keywords}
            kinds = _names(given["type"]) if "type" in given else set()
            kinds.add(str(getattr(given.get("type"), "value", "")))  # optparse: type="int"
            default = getattr(given.get("default"), "value", None)  # click takes its type
            is_checked = "choices" in given or kinds & {*_NUMERIC, *_PARSERS, "Choice", "IntRange"} or (
                _called(call) == "option" and type(default) in (int, float)
                or any(re.search("(?i)date|int|num|bool|positive|natural", kind) for kind in kinds)
            )
            flags = [getattr(arg, "value", "") for arg in (given.get("dest"), *call.args)]
            # its name is the one without dashes, or the first long one, or the short one
            by_dashes = {str(f).count("-", 0, 2): str(f) for f in reversed(flags) if f}
            name = by_dashes.get(0) or by_dashes.get(2) or by_dashes.get(1, "")
            (names if is_checked else others).add(name.lstrip("-").replace("-", "_"))
    return names - others


def _numbers_in_urls(nodes: list[ast.AST]) -> set[str]:
    """`user_id` of "/users/<int:user_id>": the framework checks it for every function."""
    names = set()
    for node in nodes:
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and "/" in node.value:
            for pair in re.findall(
                r"<(?:int|float|uuid):(\w+)>|[<{](\w+):(?:int|float|uuid|\\d\+)[>}]", node.value
            ):
                names |= set(pair) - {""}
    return names


def _is_get(node: ast.AST) -> bool:
    """True for `args.get("sort")`."""
    return _called(node) == "get" and isinstance(node.func, ast.Attribute) and bool(
        node.args and isinstance(node.args[0], ast.Constant)
    )


def _source(node: Optional[ast.expr]) -> Optional[ast.expr]:
    """What is checked with `str(name).lower()`, `code[1:]`, `set(columns)` or `int(page)`."""
    while isinstance(node, (ast.Call, ast.Subscript, ast.NamedExpr)) and not _is_get(node):
        name, args = _called(node), getattr(node, "args", ())
        if isinstance(node, ast.NamedExpr):  # `(sort := args["sort"]) in COLUMNS`
            node = node.target
        elif isinstance(node, ast.Subscript):
            part = node.slice
            if not isinstance(part, ast.Slice) or part.upper:
                break
            if getattr(part.lower, "value", 0) != 1:  # (`name[1:]` is most of it)
                break
            node = node.value
        elif name in ("replace", "split") and isinstance(node.func, ast.Attribute):
            what = args and getattr(args[0], "value", None)  # `name.replace("_", "").isalnum()`
            node = node.func.value if re.fullmatch(r"[\w .,-]+", str(what)) and what else None
        elif isinstance(node.func, ast.Attribute) and _SAME_METHOD_RE.fullmatch(name):
            node = node.func.value
        else:
            is_same = name in _PARSERS or name[:1] == "_" or _SAME_RE.fullmatch(name)
            node = args[0] if args and is_same and name not in ("basename", "dirname") else None
    return node


def _is_sum(node: ast.AST) -> bool:
    return isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)


def _additions(node: ast.stmt) -> list[ast.expr]:
    """What is added to a variable: `a` of `query += a`, `query = query + a`, `query = f"{query}{a}"`."""
    if isinstance(node, ast.AugAssign):
        return [node.value] if isinstance(node.op, ast.Add) else []
    if not isinstance(node, ast.Assign):
        return []
    first, added = node.value, []
    while _is_sum(first):
        added.append(first.right)
        first = first.left
    if isinstance(first, ast.JoinedStr) and first.values:
        added.append(ast.copy_location(ast.JoinedStr(first.values[1:]), first))
        first = getattr(first.values[0], "value", None)
    name = getattr(node.targets[0], "id", None)
    return added if name and getattr(first, "id", None) == name else []


def _always(node: ast.expr) -> Iterator[ast.expr]:
    """The parts of an expression that are read in any case: not `int(n)` of `n and int(n)`."""
    parts = [node]
    while parts:
        part = parts.pop()
        yield part
        if isinstance(part, ast.BoolOp):
            parts.append(part.values[0])
        elif isinstance(part, ast.Compare):
            parts += [part.left, part.comparators[0]]
        elif isinstance(part, ast.IfExp):
            parts.append(part.test)
        elif hasattr(part, "generators"):
            parts.append(part.generators[0].iter)
        elif not isinstance(part, ast.Lambda):
            parts += (n for n in ast.iter_child_nodes(part) if isinstance(n, (ast.expr, ast.keyword)))


def _empty(test: ast.expr, truth: bool) -> list[ast.expr]:
    """What is None or empty if `test` is `truth`."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _empty(test.operand, not truth)
    if isinstance(test, ast.Compare) and isinstance(test.ops[0], (ast.Is, ast.IsNot)):
        return [test.left] if isinstance(test.ops[0], ast.Is) == truth else []
    if isinstance(test, ast.Compare) and isinstance(test.left, ast.Constant):  # `"sort" in data`
        if isinstance(test.ops[0], ast.In) != truth:
            return [ast.Subscript(test.comparators[0], test.left, ast.Load())]
    return [] if truth else [test]


def _looped(loop: ast.AST, is_checked: Callable) -> list[ast.expr]:
    """What a loop goes over, as `set(names)`, if all of its elements (or keys) are checked."""
    source, parts = loop.iter, getattr(loop.target, "elts", [loop.target])
    owner = getattr(getattr(source, "func", None), "value", None)
    if owner and _called(source) in ("items", "keys"):
        source, parts = owner, parts[:1]
    if _called(source) == "enumerate" and source.args:
        source, parts = source.args[0], parts[1:]
    is_part = isinstance(source, ast.Subscript) and isinstance(source.slice, ast.Slice)
    return [_as_set(source)] if all(map(is_checked, parts)) and not is_part else []


def _as_set(node: ast.expr) -> ast.expr:
    """`set(names)`: its elements, not what a dict has for them."""
    return ast.copy_location(ast.Call(ast.Name("set", ast.Load()), [node], []), node)


def _as_loop(call: ast.Call) -> ast.expr:
    """`(f(x) for x in items)` for map(f, items), `(x for x in items if f(x))` for filter()."""
    function, items = call.args
    is_lambda = isinstance(function, ast.Lambda) and function.args.args
    x = ast.Name(function.args.args[0].arg if is_lambda else "x", ast.Load())
    done = function.body if is_lambda else ast.Call(function, [x], [])
    if _called(call) == "map":
        node = ast.GeneratorExp(done, [ast.comprehension(x, items, [], 0)])
    else:
        node = ast.GeneratorExp(x, [ast.comprehension(x, items, [done], 0)])
    return ast.fix_missing_locations(ast.copy_location(node, call))


def _regex_of(call: ast.Call) -> tuple[ast.expr, list[ast.expr]]:
    """The regex that a call uses, and what it gets: `re.sub(REGEX, ..)`, `REGEX.sub(..)`."""
    size = len(call.args) + len(call.keywords) - (_called(call) in ("sub", "subn"))
    given = {k.arg: k.value for k in call.keywords}
    args = [*call.args, *(given[name] for name in ("pattern", "repl", "string") if name in given)]
    if isinstance(call.func, ast.Name) or _last_name(call.func.value) in ("re", "regex") and size > 1:
        return (args[0], args[1:]) if args else (call.func, [])
    return call.func.value, args


def _groups_in(pattern: str) -> dict:
    """The parts of a regex that are in its groups, by number and by name."""
    found, open_at = {0: pattern}, []
    brackets = r"\\.|\[\^?\]?(?:\\.|[^\\\]])*\]|\((?:\?P<(?P<name>\w+)>|\?)?|\)"
    for m in re.finditer(brackets, pattern, re.DOTALL):
        if m[0][0] == "(":
            names = [] if m[0] == "(?" else [len(found) - sum(isinstance(n, str) for n in found)]
            names += [m["name"]] if m["name"] else []
            found.update(dict.fromkeys(names, ""))
            open_at.append((m.end(), names))
        elif m[0] == ")" and open_at:
            start, names = open_at.pop()
            found.update(dict.fromkeys(names, pattern[start:m.start()]))
    return found


def _stops(
    pattern: str, how: str, finds: bool = False, new: str = "", hostile: tuple = _HOSTILE
) -> bool:
    """True if a regex refuses (or finds, or replaces) all that can do harm in a query."""
    with warnings.catch_warnings():  # (`[[a-z]` in the program)
        warnings.simplefilter("ignore")
        return _stops_all(pattern, how, finds, new, hostile)


def _stops_all(pattern: str, how: str, finds: bool, new: str, hostile: tuple) -> bool:
    try:
        if how == "sub":
            bad = "'" if hostile is _WITH_QUOTES else r"[^\w .-]" if hostile is _HOSTILE_VALUES else r"[^\w.-]"
            return not any(re.search(bad, re.sub(pattern, new, text)) for text in hostile)
        bare = re.sub(r"\\[^ADSWZz]|\[(?:\\.|[^\\\]])+\]", "x", pattern)
        whole = re.sub(r"\((?:[^()]|\([^()]*\))*\)", "x", bare).split("|")  # `^asc|desc$` is two
        if not finds and (  # anything can follow what `\d{4}-\d\d` and `user_.*` need at the start
            any(
                how != "fullmatch" and not re.search(r"(?:\$|\\[Zz])[)\s]*$", part)
                or how == "search" and not re.match(r"[(?:\s]*(?:\^|\\A)", part)
                for part in (whole if len(whole) > 1 else [bare])
            )
            or re.search(r"(?:\.|\\[DSW])[*+{]", bare)
        ):
            return False
        return all(bool(getattr(re, how)(pattern, text)) == finds for text in hostile)
    except (re.error, IndexError, RecursionError, OverflowError):
        return False


def _gives_number_ids(node: ast.AST) -> bool:
    """True for the import of a library for bots, and for `id = Column(Integer, primary_key=True)`."""
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return any(map(_BOTS_RE.match, [getattr(node, "module", None) or "", *(name.name for name in node.names)]))
    targets = getattr(node, "targets", None) or [getattr(node, "target", None)]
    if not isinstance(node, (ast.Assign, ast.AnnAssign)) or getattr(targets[0], "id", "") != "id":
        return False
    about = (getattr(node, "annotation", None), node.value)
    names = {_last_name(part) for one in about if one is not None for part in ast.walk(one)}
    return any(re.fullmatch(r"int|(?:Big|Small)?Integer|(?:Big|Small)?(?:Auto|Integer)Field", name) for name in names)


def _parts_shown(text: tuple) -> Iterator:
    """
    The parts of a text, with `id` for `user.id`. It is a number, but not for who writes
    `'` around it: there it is a text like any other.
    """
    for i, part in enumerate(text):
        if isinstance(part, _Inserted) or "\ue000" not in part:
            yield part
            continue
        pieces = re.split("\ue000(\\d*\\|?[^\ue001]*)\ue001?", part)
        for j, piece in enumerate(pieces):
            row, _, origin = piece.partition("|")
            is_in_quotes = j % 2 and pieces[j - 1][-1:] in tuple("'\"") and pieces[j + 1][:1] in tuple("'\"")
            is_in_quotes = is_in_quotes and row.isdecimal()  # (if the text wasn't cut in it)
            yield _Inserted(origin, int(row)) if is_in_quotes else origin.rpartition(".")[2] if j % 2 else piece


def _one_line(text: str) -> str:
    """Fixed text on one line, without what is only for inserted values and strings."""
    text = _cut(_SQL_COMMENT_RE.sub(" ", text), 3000)
    return re.sub(r"\s+", " ", text).translate(_BRACKETS)


_SQL_COMMENT_RE = _Regex(r"(?<!\S)--[^\n]*(?=\n)|/\*.{0,500}?\*/", re.DOTALL)
_QUOTES = str.maketrans({"'": "apostrophe", '"': "quotation", "`": "backtick"})
_BRACKETS = str.maketrans("{}«»\0", "()\"\" ")
_CURLY = str.maketrans("\u201c\u201d\u201e\u2018\u2019", "\"\"\"''")
_CURLY_ROW_RE = _Regex("(?m)^(?!.*(?:'''|\"\"\")).*[\u201c\u201d\u201e\u2018\u2019].*$")
_CURLY_RE = _Regex("'[^'\\n]*'|\"[^\"\\n]*\"|[\u201c\u201d\u201e\u2018\u2019]")
_BLANK_RE = _Regex(r"[^\S\n\r\t\f ]")
_UNSEEN_RE = _Regex("[\u00ad\u200b-\u200f\u2060\ufeff]|(?<!\\\\)\\\\(?=_)")  # (and `my\\_name`)
# Rows of an interactive session, of a quoted mail or with their numbers.
_PROMPT = r"[ \t]*(?:>>>(?!>).*|In ?\[[\d* ]*\]:(?:[ \t].*)?)"
_MORE = r"[ \t]*\.{3,}:?(?:[ \t].*)?"  # (its first row may be missing)
_MARK = (
    r"[ \t]*(?:>>?(?!>).*|(?:\||\d+(?:\.|[ \t]*\|)?)(?:[ \t].*)?|\d+[:a-zA-Z_@#\"'(\[{].*"
    r"|-+> *\d+[ \t].*)"  # (where a debugger is)
)
_MARKED_RE = _Regex(
    rf"(?m)^(?:(?:{_PROMPT}|(?=[ \t.:]*[^\s.:]){_MORE})(?:\n(?:{_PROMPT}|{_MORE}))*"
    rf"|{_MARK}(?:\n(?:[ \t]*\n)*{_MARK})+)$"  # (`nl` gives no number to blank rows)
)
# The row that a traceback quotes: it can be in the code below, too.
_TRACE_RE = _Regex(r'(?m)^(([ \t]*)File "[^"\n]+", line \d+.*\n)\2  (\S.*)$')
_MARK_RE = _Regex(
    r"[ \t]*(?:>{1,3}|\||In ?\[[\d* ]*\]:|\.{3,}:?"
    r"|(?:-+> *)?\d+(?::|\.(?!\S)|[ \t]*\||[ \t]+->(?=[ \t]))?)"
)
# The end of a row in a program on one row: `\n`, but not in `{name.strip("\n")}` of a string.
_ROW_END_RE = _Regex(
    r"\"\"\".*?\"\"\"|'''.*?'''|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|#(?:(?!\\n).)*"
    r"|(?<=\")\\n(?=\")|(?<=')\\n(?=')|((?:\\r)?\\n)"
)
# `%sql SELECT ..`, `rows = %sql SELECT ..` and `%sql rows << SELECT ..` of a notebook.
_SQL_MAGIC_RE = _Regex(
    r"(?m)^([ \t]*(?:\w+[ \t]*=[ \t]*)?)%sql[ \t]+(?:\w+[ \t]*<<[ \t]*)?"
    r"(?=[a-zA-Z]+[ \t])((?:.*\\\n)*.+)$"
)
# What a page has around its code.
_TAG_RE = _Regex(r"`+|</?(?:b|br|code|div|li|p|pre|span|strong|td)\b[^<>\n]*>")
_SQL_ROW_RE = _Regex(
    r"(?i)(?:(?<!\w)[frbu]{1,2})?[\"'][ \t(]*(?:select|insert|update|delete|replace|with)\b"
)
# `print "INSERT INTO ..%s" % x` of Python 2, also with `>>f, ` and up to a `;`
_PRINT_RE = _Regex(
    r"^(\s*(?:(?:if|elif|else|for|while|try|except|finally)\b[^\"'\n]*: *)?print)\b *"
    r"(?:>> *[\w.]+ *,? *)?(?![ =(.,>)])((?:'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|[^'\";#])+)"
)
_TAB_OF_8_RE = _Regex(r"(?m)^ {4}[^ \t\n].*:[ \t]*(?:#.*)?\n(?:[ \t]*\n)*\t[^ \t\n]")
# `cur.execute(query)  // why?`
_TAIL_RE = _Regex(r"(?<=[)\]\"'\w:])\s*(?:\.{3,}|\u2026|//|<-).*$")
_WORD_AS_NAME_RE = _Regex(  # a word of the language as the name of a variable: `pass = request.form["pass"]`
    r"(?m)(^[ \t]*(?=\w+[ \t]*=(?!=))|[(,+%=\[{][ \t]*)(pass|class|from|import|global|def|del|with|as)"
    r"(?=[ \t]*(?:[),+%.\]}\[]|=(?!=)|$))"
)
_NO_COMMA_RE = _Regex(  # `"name": "u.name"` and then `"date": "u.date"`
    r"""([\w"')\]}])([ \t]*(?:\#.*)?\n[ \t]*)(?=(?:"[^"\n]*"|'[^'\n]*'|\w+)[ \t]*:)"""
)
# f"{{name}", f"{name}}"
_BRACES_RE = _Regex(r"\{+([a-zA-Z_][\w.]*)(?![\w.\[(:!])\}*|\{*\b([a-zA-Z_][\w.]*)\}+")
# Where a query starts without its first quote: `execute(SELECT ..`.
_UNQUOTED_RE = _Regex(r"[(=,][ \t]*[fFrR]{0,2}(?=(?i:select|insert|update|delete)[ \t])")
_FAR = 200  # columns: more than any indentation
# The first word of what opens a block, and the colon at its end (or before a comment).
_HEAD_RE = _Regex(
    r"\s*(?:if|elif|else|for|while|with|try|except|finally|def|class|async|match|case)\b"
)
_LEAVES_RE = _Regex(r"\s*(?:(?:raise|return|continue|break)\b|(?:\w+\.)*(?:abort|exit|quit)\()")
_DEF_RE = _Regex(r"\s*(?:async +)?(?:def|class)\b")
_COLON_RE = _Regex(r":(\s*(?:#.*)?)$")
# The first row of `COLUMNS = {` or of `def find(`, if each entry has its own.
_ENTRIES_RE = _Regex(r"\s*(?:[\w.]+ *(?::[^=]*)?=.*[(\[{]|(?:async +)?def +\w+\()$")
_BEFORE = {  # what comes before a part of a statement
    "elif": ("if", "elif"),
    "else": ("if", "elif", "for", "while", "async", "except"),
    "except": ("try", "except"),
    "finally": ("try", "except", "else"),
}
_CLOSING = {"(": ")", "[": "]", "{": "}"}
_TOKEN_RE = _Regex(_LITERAL_RE.pattern + r"|[()\[\]{}]", re.DOTALL)
_WORD_RE = _Regex(_LITERAL_RE.pattern + r"|[)\]}]|[\w.]*\w", re.DOTALL)
_VALUE_RE = _Regex(
    r"(?!(?:and|as|elif|else|exec|for|if|in|is|lambda|not|or|print|raise|return|yield)\b)"
    r"[a-zA-Z_][\w.]*$"
)
_CLOSED_RE = _Regex(r"\w*('''|\"\"\"|['\"])(?:\\.|(?!\1)[^\\])*\1", re.DOTALL)


def _tree(source: str) -> tuple[ast.Module, Sequence[int]]:
    """
    The program, as far as it can be read: it may be only a part, or not finished.
    And the row of the source for each line of the program.
    """
    tree = _parsed(source)
    if tree and (tree.body or "\\n" not in source):  # (or all is on one row, after a `#`)
        return tree, range(sys.maxsize)
    rows, numbers = [], [0]
    lines = re.split(r"\r\n?|\n", _typed(source))
    is_one = source.count("\\n") >= len(lines)  # (else `\n` can be in a comment)
    for number, row in enumerate(lines, 1):
        parts = _parts(row) if "\\n" in row and (is_one or "#" not in row) else _head_and_body(row, lines[number:])
        far = min((len(p) - len(p.lstrip(" ")) for p in parts[1:] if p.strip()), default=0)
        rows += parts[:1] + [part[far % 2:] for part in parts[1:]]  # (or `\n` and a blank)
        numbers += [number] * len(parts)
    return _in_parts("\n".join(rows)), numbers + [number]  # (one more, for a `pass`)


def _head_and_body(row: str, below: list[str]) -> list[str]:
    """`def find(name): path = ..` in two rows, if what is `below` is further to the right."""
    level = _indent(next(filter(str.strip, below[:3]), ""))
    if not _DEF_RE.match(row) or len(level) <= len(_indent(row)):
        return [row]
    tree = _parsed(row.lstrip())
    if tree is None or tree.body[0].body[0].lineno > 1:
        return [row]
    at = len(row.lstrip().encode()[:tree.body[0].body[0].col_offset].decode()) + len(_indent(row))
    return [row[:at].rstrip(), level + row[at:]]


def _parts(row: str) -> list[str]:
    """The rows of code that is all on one, with `\\n` between them (some datasets keep it so)."""
    if '\\"' in row:  # maybe it is the string of a JSON file
        try:
            return json.loads(f'"{row}"', strict=False).replace("\r", "").split("\n")
        except ValueError:
            pass
    ends = [m.span() for m in _ROW_END_RE.finditer(row) if m[1]]
    parts = [row[at:end] for (_, at), (end, _) in zip([(0, 0), *ends], [*ends, (None, 0)])]
    return [re.sub(r"^(?:\\t)+", lambda m: "\t" * (len(m[0]) // 2), part) for part in parts]


def _in_parts(source: str) -> ast.Module:
    """The statements that can be read, without the others."""
    rows = [row.rstrip() for row in _SQL_MAGIC_RE.sub(_sql_call, source).split("\n")]
    kept, last = [], ""
    alone = {}  # the statements that can be read, by their row
    spare = 3 * len(rows)  # rows to read in vain: a bracket may never be closed
    spans = []  # their first rows, and the ones after them
    while len(kept) < len(rows):
        at = len(kept)
        size, texts, seen = _readable(rows, at, max(30, spare))
        spare -= seen - size
        text = "; ".join(texts)
        if not texts and _is_head(rows[at]):
            text = f"{_indent(rows[at])}if 1:"
        elif not texts and _LEAVES_RE.match(rows[at]):  # `raise ValueError("no" name)`
            text = f"{_indent(rows[at])}raise"
        elif not texts and _is_head(last) and len(_indent(rows[at])) > len(_indent(last)):
            text = f"{_indent(rows[at])}pass"
        if text and not text.lstrip().startswith("#"):
            alone[at], last = texts, text
            spans.append((at, at + size))
        kept += (text.split("\n") + [""] * size)[:size]
    return ast.Module(body=_blocks(_closed(kept, spans), spans, alone), type_ignores=[])


def _blocks(
    rows: list[str], spans: list[tuple[int, int]], alone: dict[int, list[str]]
) -> list[ast.stmt]:
    """
    The statements at `spans`. If they can't be parsed together, each function and
    class is read by itself, and what is wrong in there as if it had no blocks.
    """
    if not spans:
        return []
    first, end = spans[0][0], spans[-1][1]
    margin = _indent(rows[first])
    tree = _parsed("\n".join(["if 1:"] * bool(margin) + rows[first:end]))
    if tree:
        nodes = tree.body[0].body if margin else tree.body
        return [ast.increment_lineno(node, first - bool(margin)) for node in nodes]
    parts: list[list[tuple[int, int]]] = []  # each statement with its decorators and its block
    for span in spans:
        row = rows[span[0]]
        if not parts or _indent(row) == margin and not (
            rows[parts[-1][-1][0]].startswith(f"{margin}@")
            or re.match(r"\s*(?:elif|else|except|finally)\b", row)
        ):
            parts.append([])
        parts[-1].append(span)
    if len(parts) > 1:
        return [node for part in parts for node in _blocks(rows, part, alone)]
    head = next((n for n, (at, _) in enumerate(spans) if rows[at].lstrip()[:1] != "@"), 0)
    if _DEF_RE.match(rows[spans[head][0]]) and len(margin) < 40:
        # (_alone() moves the first row by one blank, and the decorators need the same)
        below = {at for at, _ in spans[1:head + 1]}
        tree = _alone("\n".join(
            " " * (at in below) + rows[at] for at in range(first, spans[head][1])
        ))
        if tree:
            node = ast.increment_lineno(tree.body[0].body[0], first - 1)
            node.body = _blocks(rows, spans[head + 1:], alone) or node.body
            return [node]
    return _flat([(at, text) for at, _ in spans for text in alone.get(at, ())])


def _flat(alone: list[tuple[int, str]]) -> list[ast.stmt]:
    """One statement after the other (their rows, and them): the indentation is wrong."""
    body: list[ast.stmt] = []
    block, left = body, 0
    for n, (at, text) in enumerate(alone, 1):
        tree = _alone(text)
        nodes = tree.body[0].body if tree else ast.parse("pass").body
        block += (ast.increment_lineno(node, at - 1) for node in nodes)
        is_if = isinstance(nodes[-1], ast.If) and nodes[-1].body[0].col_offset == _FAR
        left -= 1
        if left < 1:
            block = body
        if is_if:  # the next one belongs to it, or more
            block = nodes[-1].body = []
            left = max(1, _body_size([text for _, text in alone[n:n + 5]]))
    return body


def _closed(rows: list[str], spans: list[tuple[int, int]]) -> list[str]:
    """
    The rows with what their blocks need, if a part of them is missing: a body,
    an `except` for `try:`, an `if` for `else:`, or a row above the indented ones.
    """
    new = rows[:]
    empty = []  # the headers without a body
    # The statements above, one for each block: indentation, the one it needs, first word, row
    above: list[tuple[str, str, str, int]] = []
    # Each statement, and the one above it. The last one is the end, which closes all blocks.
    levels = [*_levels(["\n".join(rows[first:end]) for first, end in spans]), ""]
    ends = (len(rows), len(rows))
    for indent, (first, end), (start, done) in zip(levels, [*spans, ends], [(0, 0), *spans]):
        own, word = re.match(r"(\s*)(\w*)", "".join(rows[first:first + 1])).groups()
        right, before = "", ""  # (it can start inside a block)
        is_body = _is_head("\n".join(rows[start:done]))
        if above and len(indent) > len(above[-1][0]):
            right = max(indent, f"{above[-1][1]} ", key=len) if is_body else above[-1][1]
        elif is_body:
            empty.append(done - 1)
        other = ""
        while above and len(indent) - len(above[-1][0]) < max(1, len(other) - len(indent)):
            other, right, before, at = above.pop()  # (the nearest, if it is between two of them)
            if before == "try" and (len(indent) < len(other) or word not in ("except", "finally")):
                new[at], before = new[at].replace("try", "with 1", 1), "with"
        text = "\n".join(rows[first:end])
        if before not in _BEFORE.get(word, before):
            text, word = _by_itself(text), "if"
        texts = f"{right}{text[len(own):]}".split("\n")
        new[first:end] = (texts + [""] * (end - first))[:end - first]
        above.append((indent, right, word, first))
    for at in empty:
        new[at] = _COLON_RE.sub(r": pass\1", new[at])
    return new


def _levels(texts: list[str]) -> list[str]:
    """The indentation of the statements, or the one they had: some are too far to the left."""
    levels = [_indent(text) for text in texts]
    for n, (above, text, right) in enumerate(zip(levels, texts[1:], levels[2:]), 1):
        if len(above) < len(right) < len(levels[n]) and text.strip() == "pass":
            levels[n] = right  # (a row that can't be read, further to the right than its block)
    around: list[str] = []  # those of the blocks that are open
    before, ended = "", ""  # the statement above, and the block that it ends
    for n, text in enumerate(texts):
        level, right, below = levels[n], "", levels[n + 1:n + 200]
        if not _is_head(text):  # (only a header can have something further to the right below it)
            for other, after in zip(below[:3], texts[n + 1:]):
                if other != level or _is_head(after):
                    right = other
                    break
        elif len("".join(below[:1])) <= len(level):
            size = _body_size(texts[n + 1:n + 6]) if text.strip() != "if 1:" else 0
            for at in range(n + 1, n + 1 + size):
                levels[at] = f"{level} "
        elif not _DEF_RE.match(text):  # it goes on there after its body
            right = next((other for other in below if len(other) < len(below[0])), "")
        if len(right) > len(level) and right != ended and (
            right in around or not n or _is_head(before) and len(level) <= len(levels[n - 1])
        ):
            level = levels[n] = right
        around = [other for other in around if len(other) < len(level)] + [level]
        before, ended = text, level if _LEAVES_RE.match(text) else ""
    return levels


def _body_size(texts: list[str]) -> int:
    """How many of the statements below a header are its body: up to a `return` or the like."""
    for size, text in enumerate(texts, 1):
        if _HEAD_RE.match(text):
            break
        if _LEAVES_RE.match(text):  # (what follows would never run)
            return size
    return 0


def _is_head(text: str) -> bool:
    """True for `if x:`, `def f():` and the like: their body has to follow."""
    return bool(_HEAD_RE.match(text) and _COLON_RE.search(text))


def _by_itself(text: str) -> str:
    """`else:`, `except ..:` or the like as a statement that can be read alone."""
    text = re.sub(r"^(\s*)elif\b", r"\1if", text)
    text = re.sub(r"^(\s*)(?:try|finally|match (?!=).*(?=:$))\s*:", r"\1with 1:", text)
    return re.sub(r"^(\s*)(?:else|except\b[^:]*|case (?:.*(?=:$)|[^:]*))\s*:", r"\1if _:", text)


def _indent(row: str) -> str:
    return re.match(r"\s*", row)[0]


_OLD_PREFIX_RE = _Regex(r"(?<![\w\"'])[uU][rR](?=[\"'])")  # ur"..", of Python 2
_BACKSLASH_RE = _Regex(r"(?<![\w\"'\\])([\"'])\\\1(?=[ \t]*(?:(?:not +)?in\b|[,)\]]))")  # '\' for '\\'


def _typed(source: str) -> str:
    """Code as it was before a page, a terminal or a mail changed it."""
    def straight(row: re.Match) -> str:
        return _CURLY_RE.sub(lambda m: m[0].translate(_CURLY) if len(m[0]) == 1 else m[0], row[0])

    def unmarked(m: re.Match) -> str:
        rows = m[0].split("\n")
        marks = [mark.end() if mark else 0 for mark in map(_MARK_RE.match, rows)]
        first, start = m[0].lstrip()[0], source.rfind("\n", 0, max(m.start() - 1, 0)) + 1
        above = source[start:m.start()].rstrip()[-1:]
        if first.isdigit() and above in tuple("{[(,+-*/%|&=<>\\") or (  # `1: "id",` in a dict
            first == "|" and 2 * len(rows) < size  # `| Q(..)`
        ):
            return m[0]
        if not any(row[end:max(marks) + 1].strip(" ") for row, end in zip(rows, marks) if end):
            marks = [max(marks)] * len(rows)  # (they are in a column)
        return "\n".join(row[end:] for row, end in zip(rows, marks))

    source = _CURLY_ROW_RE.sub(straight, _BLANK_RE.sub(" ", _UNSEEN_RE.sub("", source)))
    source = _BACKSLASH_RE.sub(r"\1\\\\\1", _OLD_PREFIX_RE.sub(" r", source))
    if "\\n" not in source and source.count('\\"') == source.count('"'):  # (it was in a string)
        source = source.replace('\\"', '"')
    size, rows = source.count("\n") + 1, Counter(map(str.strip, source.split("\n")))
    rows.subtract(m[3].strip() for m in _TRACE_RE.finditer(source))  # (now those of the code)
    source = _TRACE_RE.sub(lambda m: m[1] if rows[m[3].strip()] > 0 else m[0], source)
    for _ in range(3):  # (an answer to an answer to a mail)
        source = _MARKED_RE.sub(unmarked, source)
    blanks = set("".join(re.findall(r"(?m)^[ \t]+", source)))
    # A tab is eight blanks for Python 2, and four for most of the editors.
    return source.expandtabs(8 if _TAB_OF_8_RE.search(source) else 4) if len(blanks) > 1 else source


def _sql_call(m: re.Match) -> str:
    """`%sql SELECT .. '{name}'` of a notebook as a call: `{name}` and `$name` are put into it."""
    text = m[2].replace("\\\n", "\n")
    text = re.sub(r"\{\{ *(\w+) *\}\}|\$\{?([a-zA-Z_]\w*)\}?", r"{\1\2}", text)
    return f'{m[1]}execute(rf"""{text} """)'


def _parsed(text: str) -> Optional[ast.Module]:
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _alone(text: str) -> Optional[ast.Module]:
    """A statement as the body of an `if`, whatever its indentation is."""
    text = _by_itself(text)
    indent = _indent(text)
    more = ["", f"\n{' ' * _FAR}pass"]  # (it can open a block)
    if text[len(indent):][:1] == "@":
        more.append(f"\n {indent}def _(): pass")
    return next(filter(None, (_parsed(f"if 1:\n {text}{end}") for end in more)), None)


def _readable(rows: list[str], at: int, most: int) -> tuple[int, list[str], int]:
    """
    How many rows the statement at this row has, what can be parsed of it, and
    how many rows it took to know (`most`: not more than these).
    """
    row = re.sub(r"^(\s*(?:\w.*: *)?raise +[\w.]+) *,.*", r"\1", rows[at])  # (Python 2)
    row = re.sub(r"^(\s*except\b.*), *(\w+) *:", r"\1 as \2:", row)  # (Python 2)
    row = _PRINT_RE.sub(lambda m: f"{m[1]}({m[2].rstrip(', ')})", row) if not _missing(row) else row
    if row.lstrip()[:1] in ("", "#"):
        return 1, [row], 1
    if row.strip() == "...":  # something was left out here, and it can be at the left
        return 1, [], 1
    size, text = _over_rows(rows[at:at + 30])
    if size > 1:
        return size, [text], size
    size, missing = 1, _missing(row)
    short, lacks = 0, ""  # up to the first row that is not further to the right
    while at + size < len(rows) and size < most and (
        _bare(rows[at + size - 1])[-1:] == "\\" or missing[:1] in tuple(")]}")
        or missing[:3] in ("'''", '"""')
    ):
        if missing[:3] in ("'''", '"""'):
            ends = (n for n in range(at + size, len(rows)) if missing[:3] in rows[n])
            end = next(ends, None)
            if end is None:
                size = min(len(rows) - at, max(size, 30))
                break
            size = end - at
        elif not short and rows[at + size] and _indent(rows[at + size]) <= _indent(row):
            short, lacks = size, missing
        missing = _missing(rows[at + size], missing)
        size += 1

    def tries() -> Iterator[tuple[str, int]]:
        """What it can have been, the likeliest first, and how many rows that is."""
        text = "\n".join([row, *rows[at + 1:at + size]])
        if size == 1:
            yield from ((new, 1) for new in _requoted(row))
        whole = until = _ended(text, missing), size  # (maybe it was cut)
        if short:
            until = _ended("\n".join([row, *rows[at + 1:at + short]]), lacks), short
        yield from (until, whole) if missing else (whole, until)
        named = _WORD_AS_NAME_RE.sub(lambda m: f"{m[1]}{m[2][:-1]}_", text)  # login(user, pass)
        yield _ended(named, missing), size
        yield text.replace("<>", "!=") + missing, size  # (Python 2)
        yield _TAIL_RE.sub("", row), 1
        if size > 2 and _ENTRIES_RE.match(_bare(row)) and _bare(rows[at + 1])[-1:] == ",":
            end = short if missing or not _HEAD_RE.match(row) else size  # (up to its `):`)
            yield from _entries([row, *rows[at + 1:at + (end or size)]])
        yield from ((new, size) for new in _mended(text))
        end, up_to_there = _long_string(rows, at)
        yield (up_to_there, end) if end > 1 else (_ended(row.rstrip("\\,"), _missing(row)), 1)
        if size > 1 and _HEAD_RE.match(row):  # `def find(self, name: str`
            yield from ((new, 1) for new in _mended(row))

    for new, count in tries():
        if _alone(new):
            return count, [new], size
    texts = _apart(row, len(rows) < 100 and sum(map(len, rows)) < 10_000)
    return _long_string(rows, at)[0], texts, size


def _bare(row: str) -> str:
    """A row without its comment."""
    comments = (m.start() for m in _TOKEN_RE.finditer(row) if m[0][0] == "#")
    return row[:next(comments, None) if "#" in row else None].rstrip()


def _ended(text: str, missing: str) -> str:
    """A statement with what closes it, and without the comment at its end."""
    if missing and "#" in text[text.rfind("\n") + 1:]:
        *_, last = _TOKEN_RE.finditer(text)
        if last[0][0] == "#" and last.end() == len(text):
            text = text[:last.start()].rstrip()
    return text + missing


def _over_rows(rows: list[str]) -> tuple[int, str]:
    """
    A statement that goes on in the next rows, but not as Python wants it: they are
    in a string with only one quote, or before or after a `+`. And how many rows it has.
    """
    read, missing, is_broken = [], "", False
    for row, below in zip_longest(rows, rows[1:], fillvalue=""):
        missing, bare = _missing(row, missing), _bare(row)
        in_string = missing[:1] in ("'", '"') and missing[:3] not in ("'''", '"""')
        is_right = len(_indent(below)) > len(_indent(rows[0]))
        in_sum = not missing and (
            re.search(r"[\w\"')\]}][ \t]*[+%]$", bare)
            and (is_right or re.match(r"\s*\w{0,2}[\"']", below))
            or is_right and re.match(r"\s+(?:\+ *[\w\"'(]|% *[\w\"'(]|\.\w+\()", below)
        )
        if bare[-1:] != "\\" and (in_string or in_sum):
            is_broken = True
            row = f"{bare} \\"
        read.append(row)
        if not missing and row[-1:] != "\\":
            text = "\n".join(read)
            return (len(read), text) if is_broken and _alone(text) else (1, "")
    return 1, ""


def _long_string(rows: list[str], at: int) -> tuple[int, str]:
    """
    How many rows there are up to the end of the string that goes on below this
    row, and what they have up to there. 1 if there is none, or if it isn't sure.
    """
    end, quotes = at, _missing(rows[at])[:3]
    if quotes not in ("'''", '"""') or sum(row.count(quotes) for row in rows[at:]) % 2:
        return 1, ""
    while quotes in ("'''", '"""'):  # (another one can start where it ends)
        end = next((n for n in range(end + 1, len(rows)) if quotes in rows[n]), 0)
        if not end:
            return 1, ""
        last, quotes = quotes, _missing(rows[end], quotes)[:3]
    text = "\n".join([*rows[at:end], rows[end][:rows[end].rindex(last) + 3]])
    return end - at + 1, text + _missing(text)


def _entries(rows: list[str]) -> list[tuple[str, int]]:
    """
    A list, a dict or a header without the entries that can't be read, or without
    all that is below them if they are too many. And how many rows it has.
    """
    def wrong(rows: list[str]) -> int:
        """The row that the parser complains about (it can be the one above), or 0."""
        text = "\n".join(rows)
        body = f"\n{' ' * _FAR}pass" if _is_head(text) else ""
        try:
            ast.parse(f"if 1:\n {text}{_missing(text)}{body}")
        except SyntaxError as error:
            return max(1, min((error.lineno or 0) - 2, len(rows) - 1))
        except (ValueError, RecursionError, MemoryError):
            return 1
        return 0

    first = wrong(rows)
    for is_cut in (False, True):
        new, at = rows, first
        for _ in range(4 if len(rows) < 1000 else 2):
            ways = [new[:at]] if is_cut else [
                [*new[:n], "", *new[n + 1:]] for n in (at, at - 1) if n
            ]
            ends = [wrong(way) for way in ways]
            best = ends.index(0 if 0 in ends else max(ends))
            new, at = ways[best], ends[best]
            if not at:
                text = "\n".join(new)
                return [(text + _missing(text), len(new))]
    return []


def _mended(text: str) -> Iterator[str]:
    """What a statement can have been before somebody broke it."""
    texts = [text, _TAG_RE.sub(" ", text), _BRACES_RE.sub(r"{\1\2}", text)]
    if "\n" not in text or not _HEAD_RE.match(text):  # (else its body can get into it)
        texts.append(_with_plus(text))
    texts.append(_NO_COMMA_RE.sub(r"\1,\2", text))
    texts.append(re.sub(r"\{[ \t]*(?:\}|\Z)", "0", text))  # f"SELECT .. '{name}' AND id = {}"
    # `[a, b + ]`, `"..%s", % name`
    texts.append(re.sub(r"[+%*/|&=.-]{1,3}(?=\s*(?:#.*\s*)?(?:[)\]}]|\Z))", "", text))
    texts.append(re.sub(r",(?=[ \t]*(?:[%+][ \t(\w]|\.format\())", "", text))
    # f'.. name = '{name}''
    texts.append(re.sub(r"(['\"])(\{[^{}'\"]*\}|%s|%\(\w+\)s)\1", r"\\\1\2\\\1", text))
    for quote, other in ('"', "'"), ("'", '"'):  # f"{row["name"]}" needs Python 3.12
        texts.append(re.sub(
            r"\{[^{}\n]*\}", lambda m: m[0].replace(quote, other).replace("\\", ""), text
        ))
        texts.append(_UNQUOTED_RE.sub(rf"\g<0>{quote}", text, count=1))
    for new in dict.fromkeys(texts):
        new = _balanced(new)
        if _HEAD_RE.match(new):  # (its brackets are closed before the `:`)
            bare = _COLON_RE.sub("", new)
            yield f"{_ended(bare, _missing(bare) or ' ')}:"
        new = _ended(new, _missing(new))
        if new != text:
            yield new


def _balanced(text: str) -> str:
    """Without the brackets that close nothing, and with those that have to come before others."""
    new, end, opened = "", 0, ""  # (`opened`: what closes the ones that are open)
    for m in _TOKEN_RE.finditer(f"{text}\n"):
        if m[0] in _CLOSING:
            opened = _CLOSING[m[0]] + opened
        elif m[0] in tuple(")]}"):
            lacks, is_open, others = opened.partition(m[0])
            new += text[end:m.start()] + (lacks + m[0] if is_open else "")
            end, opened = m.end(), others if is_open else opened
    return new + text[end:]


def _requoted(row: str) -> Iterator[str]:
    """
    What a row whose last string stays open can be, with one quote less or more:
    `"SELECT .. '"" + name + "'"`, `"SELECT .. = + uid`. (It wasn't cut if one of them is whole.)
    """
    if _missing(row)[:1] not in ("'", '"') or _missing(row)[:3] in ("'''", '"""') or len(row) > 400:
        return
    for m in re.finditer(r"([\"'])\1(?!\1)", row):
        yield row[:m.start()] + row[m.end() - 1:]
    quote = re.search("[\"']", row)[0]
    for m in re.finditer(rf"(?<=[\[({{,:=])[ \t]*(?=\w{{3,}}{quote})", row):  # `["rome", milan"]`
        yield row[:m.end()] + quote + row[m.end():]
    for m in re.finditer(r"[ \t]*(?:[+,)]|%[ \t(]|\.format\()|(?<=\+)(?=[ \t]*[\"'])", row):
        if quote not in row[max(m.start() - 1, 0):m.start() + 1]:  # (or a name gets into a string)
            yield row[:m.start()] + quote + row[m.start():]


def _with_plus(text: str) -> str:
    """With the `+` or `%` that is missing between a string and a name."""
    new, end, last = "", 0, ""
    for m in _WORD_RE.finditer(text):
        word, gap = m[0], text[end:m.start()]
        is_missing = not gap.strip() and (
            _VALUE_RE.match(word) and re.search(r"[\s'\"=(%,<>.][\"']$", last)
            or (_VALUE_RE.match(last) or last == ")") and re.match(r"[a-zA-Z]?[\"'][^\w{]", word)
        )
        operator = " % " if "'%s'" in last else " + "
        new += (operator if is_missing else "") + gap + word  # (the gap can be a line break)
        end, last = m.end(), word
    return new + text[end:]


def _missing(row: str, before: str = "") -> str:
    """
    What would close the string and the brackets that are open at the end of a
    row (`before`: at the end of the one above).
    """
    quotes = re.match(r"(?:'''|\"\"\"|['\"])?", before).group(0)
    missing = before[len(quotes):]
    for m in _TOKEN_RE.finditer(f"{quotes}{row}\n"):
        text = m.group(0)
        if text in _CLOSING:
            missing = _CLOSING[text] + missing
        elif text in tuple(")]}"):
            missing = missing[1:]
        elif text[0] != "#" and not _CLOSED_RE.fullmatch(text):
            missing = re.search(r"'''|\"\"\"|['\"]", text).group(0) + missing
    return missing


def _apart(row: str, is_all: bool) -> list[str]:
    """
    The statements of a row that has lost its line breaks, or that has something
    else around them or in them. (Not `is_all`: only the one with a query.)
    """
    row = _TAG_RE.sub(lambda m: " " * len(m[0]), row)
    query = _SQL_ROW_RE.search(row)
    starts = [m.start() for m in re.finditer(r"(?<!\S)\S", row)]
    ends = [m.end() for m in _WORD_RE.finditer(row)][::-1]
    if len(starts) > 200 or not query and not (is_all and re.match(r"[^(]*\(.*[\"']", row)):
        return []
    if query:
        starts = [*starts, query.start()] if is_all else [
            *[at for at in starts if at < query.start()][-5:], query.start()
        ]
    pieces, at = [], 0
    for start in sorted(starts):
        most, tries = len(row) if start >= at else 0, 0
        for end in ends:  # as long as possible
            if not start < end <= most or tries > 100:
                continue
            piece, tries = row[start:end] + _missing(row[start:end]), tries + 1
            try:
                ast.parse(piece)
            except SyntaxError as error:  # (what goes on up to there can't be right)
                if re.match("invalid syntax$|unmatched|closing", error.msg):
                    most = start + error.offset - 1
                elif re.match("invalid syntax. Perhaps|expected 'else'", error.msg):
                    most = min(start + error.end_offset, end) - 1
            except (ValueError, RecursionError, MemoryError):
                break
            else:
                pieces.append(piece)
                at = end
                break
    return [_indent(row) + piece for piece in pieces[:1]] + pieces[1:]


def _without_start(source: str) -> str:
    """
    The same code, if its triple quotes are in pairs. If not, it may start in a
    docstring that began above it: the code that follows, with spaces before it.
    """
    triple = re.compile(r"\w*('''|\"\"\")")
    strings = [(m, quotes) for m in _LITERAL_RE.finditer(source) if (quotes := triple.match(m.group(0)))]
    if not strings or strings[-1][0].group(0).endswith(strings[-1][1].group(1), strings[-1][1].end()):
        return source
    end = strings[0][0].start() + strings[0][1].end()
    return re.sub(r"\S", " ", source[:end]) + source[end:]


_TRIPLE_RE = _Regex(r"\'\'\'|\"\"\"")
_BEFORE_TEXT_RE = _Regex(r"(?:[=(,+%\[{:\\]|\b(?:return|yield|in|and|or|not|print))[ \t]*$")  # what may be before a string
_CODE_ROW_RE = _Regex(r"(?m)^[ \t]*(?:(?:import|from|def|class|return|print|if|for|while|try|with)\b|@|[\w.]+[ \t]*=|[\w.]+\()")
_SQL_END_RE = _Regex(r"\b(?:WHERE|FROM|VALUES|SET|JOIN|LIMIT|(?:ORDER|GROUP) BY)\b")


@lru_cache(maxsize=2)
def _cut_string(source: str) -> Optional[re.Match]:
    """
    The quotes that close a long string, if a piece of code begins inside of it:
    `you know it.\"\"\"`, or `WHERE id = %s\'\'\' % id`. None for code that is whole, or that
    ends in a string.
    """
    m = _TRIPLE_RE.search(source)
    if m is None or _parsed(source) is not None:
        return None
    above, _, row = source[:m.start()].rstrip(_LETTERS).rpartition("\n")
    others = [string for string in _LITERAL_RE.finditer(source, m.end()) if m.group(0) in string.group(0)[:5]]
    is_even = all(re.search(rf"^\w*{m.group(0)}[\s\S]*{m.group(0)}$", string.group(0)) for string in others)
    is_open = _BEFORE_TEXT_RE.search(row if row.strip() else above.rstrip()) or not (above + row).strip()
    if is_open or _parsed(textwrap.dedent(source[:m.start()])) is not None:
        return None
    return m if is_even or _CODE_ROW_RE.search(source, 0, m.start()) is None else None  # (it may end in another one)


_LETTERS = "bBfFrRuU"  # r"..", f".."


def _with_start(source: str) -> str:
    """The same code, if it doesn't begin in the text of a query: `WHERE id = %s\'\'\' % id`. If it does, with its start."""
    m = _cut_string(source)
    goes_on = m and re.match(r"[ \t]*(?:%|\.format\(|(?P<end>\)))", source[m.end():])
    if not goes_on or _SQL_END_RE.search(source, 0, m.start()) is None:
        return source
    return ("_(f" if goes_on["end"] else "_ = ") + m.group(0) + "SELECT " + source


def _statements(code: str, before: str = "", after: str = "") -> list[tuple[str, list, int]]:
    """
    The statements of `code` as the "scan": "statements" rules get them: (text,
    [(position, line) of what is inserted], line). `before` and `after` are the
    rest of the file, and what is in there has no line.
    """
    if not code or not hasattr(ast, "unparse"):  # Python 3.8
        return []
    first = len(_LINE_END_RE.findall(before)) + 1
    last = first + len(_LINE_END_RE.findall(code)) - code.endswith(("\n", "\r"))
    found: list[tuple[str, list, int]] = []
    whole = before + code + after
    for source in dict.fromkeys((whole, _without_start(whole), _with_start(whole))):
        with warnings.catch_warnings():  # about the strings of the code, and its regexes
            warnings.simplefilter("ignore")
            tree, rows = _tree(source)
            reader = _Reader(bisect_left(rows, first), bisect_right(rows, last) - 1, tree)
            reader.scope(tree.body, reader.module)

        def number(line: int) -> Optional[int]:
            return rows[line] - first + 1 if first <= rows[line] <= last else None

        read = [
            (text, [(at, number(line)) for at, line in marks], number(line))
            for text, marks, line in reader.found
        ]
        found += read if source == whole else [statement for statement in read if statement not in found]
    return found


# ---------------------------------------------------------------------------
# Uses of a value, for the rules with "scan": "uses"
# ---------------------------------------------------------------------------
# These rules are about values that come from outside. In most programs most uses of
# them do no harm: they are compared, shown, stored. What follows tells which ones may
# do some, as far as the file does: where a way that the value takes doesn't end in one
# of the places below. It is followed through other variables, through fields and
# through the functions of the file.

# What the code makes sure of: that a value can do no harm as (part of) the name of a file,
# as an address (`if urlparse(url).netloc not in HOSTS: return`), in a page (`escape(name)`)
# in a command (`shlex.quote(name)`), in one row (`repr(name)`), or in a regex (`re.escape(name)`).
# That the variable has another value by then, or that it can do no harm at all. And that it may
# have a new one, which can.
_GOOD_PATH, _GOOD_HOST, _GOOD_TEXT, _GOOD_WORD, _GOOD_LINE, _GOOD_REGEX = 1, 2, 4, 8, 16, 32
_SAFE_NAME, _OTHER, _SAFE, _NEW = _GOOD_PATH | _GOOD_HOST, 63, 127, 128
# Functions that show a value,
_SHOWS_RE = _Regex(
    r"print|input|getpass|s?echo|flash|abort|jsonify|json_response|JsonResponse|\w*JSONResponse|Http404"
    r"|PlainTextResponse|exit|quit|confirm|emit|show(?:info|warning|error|message)|json"
)
# ... that make something harmless of it,
_CLEANS_RE = _Regex(
    r"secure_filename|get_valid_(?:file)?name|slugify|escape_(?:filter_chars|rdn|dn_chars|bytes)"
    r"|(?:\w+_)?(?:clear|clean|safe|secure)_?file_?name"
    r"|saniti[sz]e_?(?!html)\w*"
    r"|(?:generate|check|verify|make|hash|set)_password(?:_hash)?|(?:hash|check)pw|authenticate"
    r"|md5|sha\d+|pbkdf2_hmac|(?:hmac|hashlib)\.(?:new|digest)|encrypt(?:_\w+)?|jwt\.encode"
    r"|urlsafe_b64encode|b32encode|hexlify"
)
# ... or something good for one use: in a page, in a command, in an address
_CLEANS_FOR = (
    (_GOOD_REGEX, _Regex(r"(?:re|regex)\.escape")),
    (_GOOD_TEXT, _Regex(
        r"(?:\w+\.)?(?:html_?)?(?:conditional_)?(?:x?html_)?escape(?:_html|_silent)?"
        r"|(?:\w+\.)?(?:strip_?tags|sanitize_?html|clean_html|linkify|quoteattr|urlencode)"
        r"|(?:bleach|nh3|\w*cleaner)\.clean"
        # (these make a part of a page, and escape what they put into it)
        r"|(?:\w+\.)?(?:format_html(?:_join)?|as_(?:p|ul|table|div)|to_html|highlight|html_params|flatatt"
        r"|get_token|generate_csrf|get_style_defs|get_\w+_display|static|b64encode|formatmonth|json_script)"
    )),
    (_GOOD_WORD, _Regex(
        r"(?:shlex|pipes)\.\w*quote|shellescape\.quote|shlex\.join|(?:\w+\.)*list2cmdline"
        r"|(?:\w+\.)*(?:\w+_)?(?:shlex|shell|sh|cmd|args?|win)_?(?:quote|escape)|(?:\w+\.)*_?(?:quote|escape)_(?:shell|cmd|arg)\w*"
    )),
    (_GOOD_HOST | _GOOD_TEXT | _GOOD_WORD, _Regex(r"(?:\w+\.)?_?(?:url_?)?quote(?:_plus)?")),
)
# ... that make a number or a date of it, or only tell something about it,
_MEASURES_RE = _Regex(
    r"c?int|float|flt|len|bool|complex|round|abs|sum|ord|hash|id|range|Decimal|UUID|type|callable"
    r"|Fraction|ZoneInfo|ObjectId|crc32|seed|shuffle|bisect\w*|getaddrinfo|gethostbyname"
    r"|isinstance|issubclass|hasattr|startswith|endswith|date|datetime|timedelta"
    r"|compare_digest|constant_time_compare|safe_str_cmp"
    r"|fromisoformat|fromtimestamp|strptime|to_datetime|parse_date(?:time)?|isoparse|get(?:int|float|boolean)"
    r"|ip_(?:address|network)|Identifier|Literal|Placeholder|bindparam|Value|Search(?:Query|Vector)"
    r"|Trigram\w*"
    r"|\w*QueryParameter"
)
_NUMBERS_RE = _Regex(r"c?int|float|flt|len|round|abs|sum|ord|Decimal|getint|getfloat|count|UUID|exists|(?:in|de)cr(?:by)?")
_MAKE_SETS = ("set", "frozenset", "keys", "union", "difference", "symmetric_difference", "intersection")
# (these raise an exception for bad ones)
_RAISES_RE = _Regex(
    r"int|float|Decimal|Fraction|UUID|ObjectId|ip_(?:address|network)|strptime|fromisoformat"
)
# ... that check it, going by the words of their names: `is_valid(name)`, not `checkout(name)`,
_CHECKS = frozenset(
    "is has can valid validate validates validated check checks checked verify verifies allow allows"
    " allowed permit permits permitted ensure exists isfile isdir isabs isvalid isallowed issafe".split()
)
_DOES_MORE = frozenset(
    "run call do exec execute eval load loads output open send fetch system shell then or save".split()
)
# ... or whose result is what they get, more or less.
_SAME_VALUE_RE = _Regex(
    r"str|repr|ascii|bytes|bytearray|list|tuple|set|frozenset|dict|sorted|reversed|iter|next|zip|enumerate"
    r"|max|min|any|all|deepcopy|copy|dumps|loads|safe_load|format|join|replace|cast|dedent|text|unquote"
    r"|unquote_plus|urlparse|urlsplit|urljoin|urlencode|parse_qsl?|\w*b64(?:en|de)code|(?:un)?hexlify"
    r"|Path|PurePath|abspath|realpath|normpath|expanduser|dirname|basename|splitext|relpath|fspath"
    r"|common(?:path|prefix)|literal_eval|markdown|parseString|fromstring|chr|choices?|sample|Counter"
    r"|deque|OrderedDict|permutations|combinations|product|chain|cycle|islice|groupby|heappop|normalize"
    r"|(?:de)?compress"
    r"|wrap|fill|shorten|indent|StringIO|BytesIO|TextIOWrapper|ContentFile"
    r"|(?:safe_)?substitute|asdict|astuple"
)
_NO_COPY_RE = _Regex(r"os|shutil|marshal|shelve|dill|torch|\w*pickle")  # shutil.copy(), pickle.loads()
# These may make `../` of what had none, so that a check of it before says nothing
_DECODES_RE = _Regex(
    r"unquote(?:_plus|_to_bytes)?|\w*b64decode|unhexlify|a2b_\w+|fromhex|decompress|unescape"
)
# Parts of a request that only have texts, and what asks a database with a dictionary
_GIVES_TEXT_RE = _Regex(
    r"input\(|(?:\w+\.)*(?:args|kwargs|form|values|cookies|headers|GET|POST|COOKIES|META|query_params|session)\b"
)
_RUNS_CODE = {"$where", "$function", "$accumulator", "$expr"}
_QUERY_RE = _Regex(r"(?i)q|\w*(?:query|sql|statement|stmt|command)|text")  # `query(sql=text)`
_FINDS_RE = _Regex(r"find(?:_\w+)?|count_\w+|(?:delete|update|replace)_(?:one|many)|distinct")
# These put it into a page, an address or a path, if what is before it is fixed,
_PAGES = (
    "render", "render_template", "render_template_string", "render_to_string", "TemplateResponse",
    "template", "format_html", "url_for", "reverse", "redirect", "send_from_directory", "safe_join",
    "route_url", "route_path", "reverse_url", "url_path_for",
)
_NAMED_PAGES = ("url_for", "reverse", "route_url", "route_path", "reverse_url", "url_path_for")
# ... also an address, if its beginning is in the code
_OPENS_RE = _Regex(r"\w*[Rr]edirect\w*|HTTPFound|HTTPSeeOther|seeother")
_ASKS_SITE_RE = _Regex(r"get|post|put|patch|delete|head|request|urlopen")
_SITES_RE = _Regex(r"requests|httpx|urllib\.request|(?:self\.)?(?:http|session|client)|")
_BEGINS_RE = _Regex(r"/\w|https?://[\w.:-]+/")
_NO_ESCAPE_RE = _Regex(r"\|\s*safe\b|autoescape\s+(?:false|off)")
# ... these are raised with a message, or with an answer: `raise HTTPFound(location=url)`,
_ERROR_RE = _Regex(
    r"\w*(?:Error|Exception|Exit|Abort|NotFound|404|BadRequest|Forbidden|Unauthorized|Denied|DoesNotExist)"
    r"|Invalid\w*"
)
_FORM_FIELD_RE = _Regex(r"(?:\w+\.)*\w*[fF]orm\.(?:\w+\.data|cleaned_data)")
_FILE_FIELD_RE = _Regex(  # .. that has an uploaded file, by its name
    r"(?i)(?:\w*_)?(?:file|image|photo|picture|avatar|upload|logo|attachment|resume|csv|xlsx?|excel|pdf|video|audio"
    r"|workbook|spreadsheet|archive)s?(?:_(?:field|upload|data|input))?"
)
_TAKES_UPLOAD_RE = _Regex(  # .. and by the function that gets it
    r"(?:\w+\.)*(?:read_(?:csv|excel|json|table|parquet)|load_workbook|(?:Zip|Tar)File|is_zipfile|Pdf(?:File)?Reader"
    r"|TextIOWrapper|(?:handle|save|store|process|parse|import)_\w*(?:file|upload|image|picture|photo)\w*)|Image\.open"
)
_NO_TEXT_FIELD_RE = _Regex(  # .. whose value isn't any text
    r"\w*(?:File|Image|Integer|Decimal|Float|Boolean|Date|Time|Month|Duration|UUID|Select|Radio|Choice|IPAddress)\w*Field|SlugField"
)
# Functions that only make the name of a file, and names of templates in files, which escape what they get
_MAKES_NAME_RE = _Regex(  # (get_file_by_name() reads it)
    r"_*(?:get|find|build|make|resolve|compute|generate|format|to|as)_(?!\w*(?:by|from|of|at)_)(?:\w+_)?(?:path|file_?name|name)"
)
_KEEPS_PAGE_RE = _Regex(r"(?i)_*(?:save|update|write|set|create|store|edit|put|add|import|upload)_?.*")
_TEMPLATE_FILE_RE = _Regex(r"[\w./-]+\.(?:x?html?|jinja2?|tpl|pt)")  # (Mako escapes nothing, Flask only in .html)
# Classes for the data of a request, which say what it can be
_CHECKED_DATA_RE = _Regex(r"\w+(?:Form|FormSet|Serializer|Schema|Request|Query|Params|Payload|Input)")
_NAMESPACES = ("globals", "locals", "vars", "__dict__", "__builtins__")
_ANSWERS = ("headers", "location", "response", "body", "text", "html", "content_type")
# ... the headers of an answer that do something
_HEADERS_RE = _Regex(
    r"(?i)location|set-cookie|content-(?:type|security-policy)|access-control-allow-origin|refresh|link"
)
# ... these make an e-mail (that of `sendmail()` is a text, with its headers)
_MAILS_RE = _Regex(
    r"send_mail|mail_(?:admins|managers)|Email(?:Message|MultiAlternatives)|MIMEText|Message|Mail"
    r"|set_content|attach|send_message"
)
_MESSAGES_RE = _Regex(r"(?:Email)?Message|MIME\w+")
# ... a value in the condition of an XPath expression, "//user[@name='" + name + "']"
_IN_XPATH_RE = _Regex(r"\.{0,2}/[^\n]*\[[^\]\n]*[\"'](?:\?|\{\w*\}|%s|%\()")
# ... these can do harm with it: what does it have to be good for, and what is it if it isn't?
# (one of _WEAKNESSES or, if the name of the function doesn't tell which, the code of its category)
_DOES_HARM = (
    (_GOOD_TEXT, "CWE-079", _Regex(
        r"(?!File|\w*Redirect)\w*[Rr]esponse\w*|Markup|mark_safe|Safe(?:String|Text)|\w*[Tt]emplate\w*"
        r"|from_string|HTTPOk|Finish"
    )),
    (_GOOD_TEXT, "INJC", _Regex(r"write|format(?:_map)?")),
    (_GOOD_WORD, "CWE-078", _Regex(
        r"system|popen\d?|check_(?:call|output)|Popen|create_subprocess_\w+|exec_command"
        r"|get(?:status)?output|spawn\w*|startfile|send_command\w*"
    )),
    (_GOOD_WORD, "CWE-094", _Regex(
        r"eval|exec|compile|run_(?:path|module)|sympify|parse_expr|Code|load_extension"
    )),
    (_GOOD_WORD, "CWE-470", _Regex(r"import_module|__import__|import_string|getattr|delattr")),
    (_GOOD_WORD, "CWE-643", _Regex(r"xpath|XPath|iterfind|findall")),
    (_GOOD_WORD, "CWE-090", _Regex(r"search(?:_ext)?_st?|search_ext|simple_bind\w*")),
    (_GOOD_WORD, "CWE-943", _Regex(
        r"find_one\w*|aggregate|count_documents|(?:delete|update)_(?:one|many)|filter|where|having|expr|extra"
        r"|query|set_?[Qq]uery"
    )),
    (_GOOD_WORD, "INJC", _Regex(r"run|call|find|count|search_\w+")),
    (_GOOD_PATH, "CWE-022", _Regex(
        r"open|unlink|rmtree|rmdir|make_?dirs?|mkdir|rename|send_file|FileResponse|save\w*|extract\w*|listdir"
        r"|scandir|(?:read|write)_(?:text|bytes)|chmod|chown|chdir|symlink|touch|ZipFile|TarFile|\w+_archive"
        r"|read_(?:csv|excel|json|parquet|table|pickle|xml)|load_(?:workbook|source|module)|i?glob"
        r"|im(?:read|write)"
        r"|to_(?:csv|excel|parquet|pickle)|FileHandler"
    )),
    (_GOOD_HOST, "CWE-601", _Regex(r"\w*[Rr]edirect\w*|HTTP(?:Found|SeeOther|Moved\w*)|seeother")),
    (_GOOD_HOST, "CWE-918", _Regex(
        r"urlopen|urlretrieve|Request|connect|create_connection|goto|ws_connect"
    )),
)
# ... if they are called on something of this kind
_DOES_HARM_ON = (
    (_GOOD_TEXT, "CWE-079", _Regex("finish"), _Regex("self|handler")),  # (of Tornado)
    (_GOOD_HOST, "CWE-918", _Regex(
        r"get|post|put|patch|delete|head|options|request|stream"
    ), _Regex(
        r"(?i).*(?:request|http|client|sess|api|browser|driver|url|scrap|web).*"
    )),
    (_GOOD_PATH, "CWE-022", _Regex(
        r"remove|copy\w*|move|replace|link|walk|delete|get|put"
    ), _Regex(
        r"(?i)os|.*(?:shutil|fs|ftp|file|path|dir|stor|disk|bucket|blob).*"
    )),
    (_GOOD_WORD, "CWE-090", _Regex("search"), _Regex(r"(?i).*(?:ldap|conn).*")),
    (_GOOD_WORD, "CWE-078", _Regex("run|call"), _Regex(r"(?i)subprocess|sp|.*(?:conn|ssh|shell).*")),
    (_GOOD_WORD, "CWE-078", _Regex("execute|write|send"), _Regex(
        r"(?i)tn|.*(?:ssh|telnet|shell).*"
    )),
    (_GOOD_WORD, "INJC", _Regex(r"search|execute|write|send"), _Regex(
        r"(?i).*(?:ldap|conn|ssh|telnet|tn|shell|serial).*"
    )),
    (_GOOD_WORD, "INJC", _Regex(r"\w+"), _Regex("git")),
    (_GOOD_REGEX, "CWE-1333", _Regex(
        "compile|(?:full)?match|search|find(?:all|iter)|subn?|split"
    ), _Regex("re|regex")),
    (_GOOD_TEXT, "CWE-079", _Regex("write"), _Regex(
        r"(?i)self|out|.*(?:resp|request|handler|wfile).*"
    )),
)
# Functions that the file says nothing about can also have one of these words in their names, or
# in that of an argument (`command=`). All the others only give back what they make of a value.
_HARM_OF_WORDS = {
    word: (need, what) for need, what, words in (
        (_GOOD_WORD, "CWE-078", "command commands cmd shell popen spawn ssh"),
        (_GOOD_WORD, "CWE-094", "eval"),
        (_GOOD_WORD, "CWE-470", "import"),
        (_GOOD_WORD, "CWE-643", "xpath"),
        (_GOOD_WORD, "CWE-090", "ldap"),
        (_GOOD_WORD, "CWE-943", "sql"),
        (_GOOD_WORD, "INJC", "exec execute script raw"),
        (_GOOD_TEXT, "CWE-079", "template html markup"),
        (_GOOD_HOST, "CWE-918", "url uri download fetch scrape crawl"),
        (_GOOD_HOST, "CWE-601", "redirect"),
        (_GOOD_PATH, "CWE-022", "file filename path folder directory archive"),
        (_OTHER, "CWE-502", "pickle unpickle deserialize"),
        (_OTHER, "SDIF", "unsafe"),
    ) for word in words.split()
}
_HARMFUL_WORDS = frozenset(_HARM_OF_WORDS)
# The weaknesses that a value from outside can lead to, and the codes of their categories (see
# OWASP_CODE_MAP). The rules have the same ones in "cwe".
_WEAKNESSES = {
    "CWE-022": "BRAC", "CWE-601": "BRAC", "CWE-918": "BRAC",
    "CWE-078": "INJC", "CWE-079": "INJC", "CWE-090": "INJC", "CWE-094": "INJC", "CWE-113": "INJC",
    "CWE-470": "INJC", "CWE-643": "INJC", "CWE-943": "INJC",
    "CWE-434": "INSD", "CWE-1333": "INSD", "CWE-502": "SDIF", "CWE-915": "SDIF",
    "CWE-117": "SLMF", "CWE-611": "SECM",
}
_CLEANS_WORDS = frozenset("sanitize sanitise clean escape normalize normalise strip slugify".split())
# Methods of a path, `Path(name).read_text()`,
_OF_PATHS_RE = _Regex(
    r"(?:read|write)_(?:text|bytes)|open|unlink|mkdir|rmdir|touch|rename|iterdir|r?glob|chmod"
    r"|(?:sym|hard)link_to"
)
# ... and the variables of the system that change what other programs do
_SYSTEM_RE = _Regex(r"(?:LD|DYLD|PYTHON|GIT)_?\w*|PATH|\w*FLAGS|IFS|\w*ENV|EDITOR|PAGER")
# ... and these run a program, with its arguments in a list.
_STARTS_RE = _Regex(r"run|call|check_call|check_output|Popen|create_subprocess_exec")
_SHELL_RE = _Regex(
    r"(?:.*/)?(?:\w*sh|cmd|powershell|python[\d.]*|perl|ruby|node|php|env|sudo|xargs|eval|find)(?:\.exe)?"
)
# Methods of a value that give it back, or a part of it. All the others can do harm
# (`file.save(path)`, `template.format(user=user)`), but not those that change a list.
_COMMAND_RE = _Regex(r"(?i)cmd|command")
_FIRST_OF_PAGES = ("prepare", "initialize", "set_default_headers")  # Tornado calls them before `get()`
_IN_CONTAINERS_RE = _Regex(  # (a text is no code for them, but `["sh", "-c", text]` is)
    r"(?:\w+\.)*(?:exec_run|exec_create|create_container|containers\.(?:run|create)|stream)"
)
_ARGUMENTS_RE = _Regex(r"(?i)(?:^|[._])(?:args|argv|arguments)$")
_PART_OF_IT_RE = _Regex(
    r"[lr]?strip|lower|upper|title|capitalize|casefold|swapcase|replace|r?split|splitlines|r?partition"
    r"|(?:en|de)code|expandtabs|zfill|[lr]just|center|remove(?:prefix|suffix)|translate|join|get|getlist|pop"
    r"|items|keys|values|copy|groups?|groupdict|isoformat|strftime|date|time|timestamp|(?:hex)?digest"
    r"|to_dict|model_dump|read|geturl|as_posix|absolute|resolve|with_suffix|with_name|joinpath"
    r"|find(?:text|all)|iterfind|getroot|relative_to|most_common|as_(?:string|bytes)|getvalue|setdefault"
)
_TO_DICT_RE = _Regex(r"(?:to_|as_)?(?:dict|json)|model_dump(?:_json)?")
_ABOUT_IT_RE = _Regex(r"is[a-z_]*|startswith|endswith|exists|r?index|r?find|count|total_seconds")
_CHANGES = (*_ADDS, "remove", "discard", "clear", "sort", "reverse")
# ... and those that look for their argument in a text, in a list or in a dictionary
_LOOKS_FOR_RE = _Regex(
    r"r?index|count|center|[lr]just|[lr]?strip|r?partition|remove(?:prefix|suffix)|r?split|discard"
)
_TAKES_OUT = ("remove", "pop", "find", "rfind")
# Methods that run a query: execute(text, values). What gets into the text is for the
# rules that read whole statements, and the values can't change what it does.
_ASKS_WITH_RE = _Regex(
    r"a?execute(?:many|_async|_query|_fetchall|_insert)?|mogrify|callproc|read_sql(?:_query)?|scalars?"
    r"|fetch(?:_?(?:row|val|one|all))?|raw|RawSQL"
)
_GRAPHS_RE = _Regex(r"(?i)\w*(?:session|sess|tx|transaction|graph|neo4?j?|model)")
_ASKS_INDEX_RE = _Regex(r"(?i)(?:\w*_)?(?:index|query_engine|retriever|vector_?(?:store|db)|knowledge_base)")
_TALKS_TO_RE = _Regex(r"(?i)(?:\w*_)?(?:agent|assistant|chain|llm|model|crew|bot|qa|rag|conversation|retriever|pipeline)")
_NO_DATABASE_RE = _Regex(r"(?i)ssh|telnet|shell|redis|mongo|graphql|schema|executor|driver|requests?\b")
# ... and those of an ORM, with the values as `name=value` or in a dict.
_ORM_RE = _Regex(
    r"filter(?:_by)?|exclude|where|having|(?:bind)?params|values|get_(?:object_|list_)?or_404|first_or_404"
    r"|get_or_create|update_or_create|create_(?:super)?user|insert(?:_one|_many)?|replace_one|upsert|any|has"
    r"|annotate|find(?:_one|_all|_by)?|get_or_none|Q"
)
_ORM_OWNER_RE = _Regex(
    r"(?:.*\.)?(?:objects|query|\w+_set|(?!\w*(?i:client|session|http|api|request))[A-Z]\w*)(?:\..*)?"
    r"|(?:insert|update)\(.*"
)
_MAKES_ROWS = ("create", "acreate", "get_or_create", "update_or_create")
_COLUMN_RE = _Regex(
    r"(?:not_?)?i?like|(?:not_?)?in_|i?contains|between|is_|is_not|limit|offset|paginate|(?:get_)?page"
)
_VALUES_KEYS = ("params", "parameters", "query_params", "messages")  # (those for a language model)
_WITH_ADDRESS = ("json", "data", "headers", "cookies", "auth", "files")  # (what a site gets besides)
_STORES = ("add", "add_all", "merge", "bulk_create", "bulk_save_objects")
_STORE_RE = _Regex(r"(?i).*(?:sess|db|database|conn|store|repo|objects|uow)\w*|s|cur\w*")
_ROWS_RE = _Regex(r"first|one|one_or_none|get|(?:get|first)_(?:object_)?or_404|scalar_one\w*")
_IS_QUERY_RE = _Regex(  # (`"DELETE " + name` is none, and SPARQL has `SELECT ?name`)
    r"(?:[\s(;{]|--[^\n]*\n)*(?:select\b(?!\s+(?:distinct\s+)?\?\w|\s+(?:an?|the|your|one)\s).*?\bfrom"
    r"|select\s+[\w.]+\s*\(|delete\s+from\s+[^\s:]+(?!\S*:)"
    r"|(?:insert|replace)\s+(?:(?:or\s+\w+|ignore|\w+_priority|delayed)\s+)*into"
    r"|update\s+(?:(?:or\s+\w+|ignore|only|low_priority)\s+)*\S+(?:\s+(?:as\s+)?\w+)?"
    r"(?:\s.*?\bjoin\s.*?)?\s+set"
    # The others are only for programs: `Create user` and `Show results` are for people
    r"|(?!(?-i:[A-Z][a-z]))(?:with\s+(?:recursive\s+)?\w+\s*(?:\([^)]*\)\s*)?as\s*(?:\w+\s+)*\(|values\s*\("
    r"|merge\s+into|pragma|call\s+[\w.]+\s*\(|exec(?:ute)?\s+[\w.]+|explain"
    r"|show\s+(?:(?:full|global|session)\s+)?(?:tables|databases|schemas|columns|fields|index(?:es)?"
    r"|create|grants"
    r"|variables|status|processlist)"
    r"|(?:create|alter|drop|truncate)\s+(?:(?:or|replace|temp(?:orary)?|unique|unlogged|virtual|materialized"
    r"|external|global|local|if|not|exists)\s+)*(?:table|index|view|database|schema|user|role|function"
    r"|trigger"
    r"|sequence|procedure|type|extension|column)))(?:\b|(?<=\())",
    re.IGNORECASE | re.DOTALL,
)
_HTML_TAG_RE = _Regex(r"(?i)</[a-z]|<(?:[a-z]+\d?)(?:\s+[\w-]+=[^<>]*)?/?>")  # (then it is a page)
_TABLE_RE = _Regex(
    r"(?i)(?:map|mapping|dict|table|columns?|fields?|options?|choices|allowed|orders?|sorts?|lookup)$"
)
_HAS_TEXT = ("text", "SQL", "dedent", "cleandoc", "RawSQL", "prepare")
# Functions that make a list, a dictionary or a text, and files that only keep what is written
_BUILDS_RE = _Regex(
    r"(?:default|Ordered)?[dD]ict|Counter|deque|list|set|sorted|loads?|safe_load|input|read(?:lines?)?|open"
    r"|split(?:lines)?|lower|upper|strip|title|join|str|DictReader|reader|read_text"
)
_DATA_FILE_RE = _Regex(
    r"(?i).*\.(?:txt|csv|tsv|jsonl?|md|log|dat|db|pkl|pickle|ya?ml|toml|ini|xlsx?|bak|pdf|png|jpe?g|gif|webp"
    r"|docx?|zip|mp[34]|wav|bin|srt|rst|tex|sqlite3?|tmp)"
    r"|(?!/(?:etc|usr|s?bin|var/spool)/|.*(?:cron|keys|hosts|passwd|shadow|sudoers|config|file|rc|profile))"
    r"[\w/ -]+"  # (a name without a point)
)
_UPLOAD_RE = _Regex(r"(?:.*\.)?(?:files|FILES)\[[^\]]*\](?:\.(?:stream|file))?")
_READS_FILE_RE = _Regex(
    r"read_(?:csv|excel|json|parquet|table)|load_workbook|imread|Pdf(?:File)?Reader|ZipFile|TarFile"
    r"|copyfileobj"
    r"|(?:Image|pdfplumber|fitz|wave|tarfile)\.open|(?:librosa|np|numpy)\.load"
)
_READS_DATA_RE = _Regex(r"(?:\w*json|toml\w*)\.load")
# Words that are about files: what does harm there is a name, not a file that came in
_FILE_WORDS = {"file", "filename", "path", "folder", "directory", "archive", "import"}
_PATHS_RE = _Regex(r"(?:Pure)?(?:Posix|Windows)?Path")
# Objects that ask a site: `s = requests.Session()`
_CLIENTS = {"Session", "Client", "AsyncClient", "ClientSession", "session"}
# The parts of the address of a page: "/users/<name>", "/users/{name}"
_ADDS_PAGES = ("add_resource", "add_url_rule")
_IN_ADDRESS_RE = _Regex(r"[<{](?:(?:string|path):)?([a-z_]\w*)(?::path)?[>}]")
_MAKES_PATHS = (
    "join", "joinpath", "Path", "PurePath", "str", "fspath", "with_suffix", "with_name", "expanduser",
)
_WRITES = (
    "write", "writelines", "write_text", "write_bytes", "writerow", "writerows", "dump", "safe_dump", "print",
)
# What a class says by itself, and not through a call that the code has
_SAYS = ("__str__", "__repr__", "__format__", "__eq__", "__lt__", "__contains__", "__len__", "__hash__")
# Values that a regex for names has to refuse, see _stops().
_HOSTILE_VALUES = (*(t for t in _HOSTILE if t != "x y"), "<b>", "../a", "a|b", "a&b", "$a", "a:b")
_FINDS_ONE = ("match", "search", "fullmatch")
_HARMFUL_LETTERS = frozenset("/\\;&|$`<>\"'(){}*!:\n")  # (`!` is there for any other sign)
_ADDRESS_RE = _Regex(r"(?:\^|\\A)?https?\??:(?:\\?/){2}(?:\w|\\\.|-)+\\?/")  # (with one host)
# The parts of a program that take an address, or the place of a file, apart
_PARSES_RE = _Regex(
    r"\b(?:urlparse|urlsplit|furl|abspath|realpath|normpath|relpath|resolve)\(|\.filename\b"
)
_NORMAL = ("abspath", "realpath", "normpath", "resolve")  # there is no `..` after them
# What is no input: `url_for("index")`, `DEFAULT_NAME`, but not `request.GET`
_OURS_RE = _Regex(
    r"url_for|reverse|uuid\d|token_(?:hex|urlsafe)|(?:utc)?now|today|time|getcwd|gettempdir"
)
_FIXED_NAME_RE = _Regex(r"(?!.*(?i:req|GET$|POST$|FILES$|META$|COOKIES$))(?:\w+\.)*[A-Z][A-Z\d_]{2,}")
_CONFIG_RE = _Regex(r"(?i)(?:\w+\.)*(?:config|settings|environ)\b.*|sys\.executable")
_COMES_IN_RE = _Regex(
    r"(?i)request|\breq\b|input|argv|stdin|recv|json|loads|\burl|pars|form|body|payload|event|cookie|header"
    r"|quer(?:y_|y\[|ies)|getpass|data|param|args"
)
# The functions of a log, which keeps one row for each thing that happened, and those that read XML
_LOGS_RE = _Regex(r"(?i)(?:\w*_)?log(?:ger|ging|s)?")
_LOGGED_RE = _Regex(r"debug|info|warn(?:ing)?|error|critical|fatal|exception|log")
_READS_XML_RE = _Regex(r"fromstring(?:list)?|XML|XMLID|(?:iter)?parse|parseString")
_XML_RE = _Regex(r"(?i)et|c?etree|elementtree|minidom|pulldom|objectify|sax|lxml|expat\w*")
# Checks of a name, and texts without anything that does harm, or that has it
_LOOKS_FOR_FOLDERS_RE = _Regex(r"'/|\.\.|secure_filename|basename|fullmatch|\.name\b|resolve")
_GOOD_NAME_RE = _Regex(
    r"(?i)(?:is_?)?(?:valid|safe)_?(?:\w+_?)?(?:name|e?mail|path|slug|id|url|host|component|part|segment)"
)
_BAD_NAME_RE = _Regex(
    r"(?i)_*(?:is|has|contains|looks|includes)_?(?:\w+_)?(?:(?P<path>traversal)|(?P<near>private|internal|loopback|local(?!_?(?:path|file|dir|folder|fs)))"
    r"|(?P<listed>reserved|block(?:ed|listed)|blacklisted|forbidden|disallowed|denied|banned)"
    r"|unsafe|insecure|invalid|illegal|malicious|dangerous|suspicious)(?:_\w+)?"
)
_LOOKS_NEAR_RE = _Regex(r"\bis_(?:private|loopback|reserved|link_local|global)\b|\bip_(?:address|network)\(|\bIP\w*\(|\bget(?:addrinfo|hostby)")
_OUR_PAGE_RE = _Regex(r"(?i)_*is_?(?:an?_?)?(?:local|internal)_?(?:ur[il]|link|redirect|page|target)")  # .. of the site
_OF_A_SITE_RE = _Regex(r"(?i)(?:.*_)?(?:ur[il]|ip|host(?:name)?|addr(?:ess)?|domain|site|network|target)s?(?:_.*)?")
_GOOD_TEXT_RE = _Regex(r"[\w\s.,@+=~#-]*")
_LETTERS_RE = _Regex(r"(?:string\.)?(?:ascii_(?:letters|lowercase|uppercase)|(?:hex)?digits)")

_WITH_WORD_RE = _Regex("[-+](?:[a-z]*[oO]|[WX])|--(?:rc|init-)file")  # options of a shell with one word more
_CODE_OPTIONS = (
    "-c", "-lc", "-ic", "-ec", "-xc", "/c", "/C", "/k", "-e", "-Command", "-command", "--eval", "--command",
)

_MOST_WAYS = 20_000  # that a value is followed on
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_LEAVES = (ast.Return, ast.Raise, ast.Continue, ast.Break)
_LOOPS = (ast.For, ast.AsyncFor, ast.While)
_TRIES = (ast.Try, getattr(ast, "TryStar", ast.Try))
_MATCH, _CASE = getattr(ast, "Match", ()), getattr(ast, "match_case", ())
_CAPTURES = tuple(getattr(ast, n) for n in ("MatchAs", "MatchStar", "MatchMapping") if hasattr(ast, n))
_ENDS = (ast.Compare, ast.Slice, ast.Expr, ast.Delete, ast.Raise, ast.Assert)
# Nodes whose name is in their first row, and what is read outside of the function that has it
_BEGIN_WITH_NAME = (ast.keyword, *_FUNCTIONS, ast.ClassDef, ast.ExceptHandler)
_OUTSIDE = ("defaults", "kw_defaults", "decorator_list", "returns", "bases")


class _Place(NamedTuple):
    """
    Variables that got a value, and what has them: a function, a comprehension, the
    file for fields. Without a name it is the result of a call.
    """
    scope: ast.AST
    names: tuple[str, ...] = ()
    is_item: bool = False  # it is in a dict, with a key that the code tells
    call: Optional[ast.Call] = None  # that gave the value to this function
    level: int = 0  # what the code made sure of on the way: what the value is good for
    by: Optional[ast.AST] = None  # the statement, or the call, that gave the value to them
    field: str = ""  # only this field of an object has the value
    is_row: bool = False  # ... and the object is a row of a database
    is_key: bool = False  # the value is a key of the dict: `visits[name] = 1`


class _Uses:
    """Where a program uses its variables, and whether a value from outside may do harm there."""

    def __init__(self, source: str):
        with warnings.catch_warnings():  # (`"\."` in the program)
            warnings.simplefilter("ignore")
            self._tree, rows = _tree(source)
        self._numbers = rows  # of the lines in the file, by those in the tree
        source = _without_notes(source)[0]
        self._is_page = re.search(r"(?i)content-type: *text/html|['\"]location: ", source) is not None
        self._is_html = "text/html" in source
        self._is_json_only = "application/json" in source and not self._is_html
        self._is_typed = False  # for a value that comes from `input()`
        self._is_known_there = False  # ... or from who may ask a site for any of its pages
        self._is_fastapi = re.search(r"\b(?:import|from) fastapi", source) is not None
        self._is_xml_safe = re.search(r"\bdefusedxml\b|\bresolve_entities *= *False", source) is not None
        self._is_django = re.search(r"\b(?:import|from) django|\brequest\.(?:GET|POST)\b", source) is not None
        self._has_commit = re.search(r"\bcommit\(", source) is not None
        # setup.py: only who packs the project runs it
        self._is_setup = re.search(r"(?m)^(?:(?:setuptools|(?:distutils\.)?core|skbuild)\.)?setup\(", source) is not None and (
            re.search(r"\b(?:setuptools|distutils|skbuild)\b", source) is not None
        )
        self._starts_others = re.search(r"\b(?:subprocess|system|popen|exec|runpy)\b", source) is not None
        # The node around another one, which of its fields has it, and the functions etc. around both
        self._around: dict[ast.AST, tuple[ast.AST, str, tuple]] = {}
        self._order: dict[ast.AST, int] = {}  # of the statements
        self._at: dict[tuple[str, int], list[ast.AST]] = defaultdict(list)  # by name and row
        self._rows: dict[ast.AST, tuple[int, int]] = {}  # where the names are
        self._read: dict[tuple[ast.AST, str], list[ast.expr]] = defaultdict(list)  # .. and by scope
        # What the variables are set to: those of each scope, and the fields in the file
        self._values: dict[tuple[ast.AST, str], list[Optional[ast.expr]]] = defaultdict(list)
        self._outer: dict[tuple[ast.AST, str], ast.AST] = {}  # the scopes of `global name`, `nonlocal name`
        # The statements that set or test a variable, by their block and in their order
        self._events: dict[tuple[ast.AST, str, str], list[tuple]] = defaultdict(list)
        self._tests: list[ast.stmt] = []
        self._parses = _PARSES_RE.search(source) is not None
        # What a loop goes through, or `with` opens, for the variables they set; what is added to
        # the lists, by their names, and to those and the dictionaries, by their variables
        self._loops: dict[tuple[ast.AST, str], list[ast.expr]] = defaultdict(list)
        self._added: dict[str, list[ast.expr]] = defaultdict(list)
        self._puts: list[tuple[ast.expr, list[ast.expr], list[ast.expr]]] = []
        self._filled: dict[tuple, list] = defaultdict(list)
        # The functions that set a field, or a variable of another scope, and what they set it to
        self._setters: dict[str, dict[ast.AST, list[Optional[ast.expr]]]] = defaultdict(dict)
        # The names of modules and what comes from them
        self._imported: dict[str, str] = {name: f"{module}.{own}" for module, own, name in _not_imported(source)}
        self._functions: dict[str, list[ast.AST]] = defaultdict(list)
        self._classes: dict[str, ast.ClassDef] = {}
        self._defined: dict[tuple[ast.AST, str], list[ast.AST]] = defaultdict(list)  # both, by scope
        self._kinds: dict[tuple[ast.AST, str], ast.expr] = {}  # `Job`, for a parameter `job: Job`
        self._handlers: list[tuple[set[str], _Place]] = []  # `except ValueError as e`
        self._calls: dict[ast.AST, list[ast.Call]] = defaultdict(list)  # of each function
        self._may_call: dict[ast.Call, list[ast.AST]] = {}  # the functions that each call may mean
        self._texts: set[str] = set()  # `if not isinstance(email, str): return`
        self._known: dict[tuple, object] = {}  # answers to what was asked before
        self._failures, self._inside = 0, 0  # see _ask() and _after_call()
        self._flags: list[ast.expr] = []  # .. and _tells_by()
        self._whole: dict[int, tuple] = {}  # see _read_whole_functions()
        self._returns: list[ast.Return] = []
        self._ends: dict[ast.expr, ast.AST] = {}  # the last node that _goes_to() looked at
        self._own: dict[ast.AST, ast.AST] = {}  # see _function_of()
        self._levels: dict[tuple, dict[tuple, int]] = defaultdict(dict)  # .. by _Given
        nodes: list[ast.AST] = []
        todo: list[tuple[ast.AST, tuple, Optional[ast.AST]]] = [(self._tree, (self._tree,), None)]
        while todo:
            node, scopes, string = todo.pop()
            nodes.append(node)
            if isinstance(node, ast.stmt):
                self._order[node] = len(nodes)
            if isinstance(node, (ast.Import, ast.ImportFrom)) and sys.version_info < (3, 10):
                for name in node.names:  # (they have no place there)
                    name.lineno, name.end_lineno = node.lineno, node.end_lineno
            if isinstance(node, ast.JoinedStr) and sys.version_info < (3, 12):
                string = string or node  # (the places of what is in it are wrong there)
            self._note(node, scopes)
            for name, place in _names_at(node):
                first, last = (string or place).lineno, (string or place).end_lineno
                if not string:  # the last row of `a.b.name`, but the first one of `def name(): ..`
                    first = last = first if isinstance(node, _BEGIN_WITH_NAME) else last
                self._rows[node] = rows[first], rows[last]
                for line in range(first, last + 1):
                    self._at[name, rows[line]].append(node)
            if isinstance(node, (*_FUNCTIONS, *_COMPREHENSIONS, ast.ClassDef, ast.Lambda)):
                scopes = (*scopes, node)
            is_long = isinstance(node, ast.BinOp) and isinstance(self._around[node][0], ast.BinOp)
            above = self._around[node][0] if is_long else node  # (`a + b + c + ..` is only one)
            is_first = isinstance(node, ast.comprehension) and self._around[node][0].generators[0] is node
            for field, child in reversed([*_children(node)]):
                is_outside = field in _OUTSIDE or is_first and field == "iter"
                around = scopes[:-1] if is_outside else scopes
                self._around[child] = above, field, around
                todo.append((child, around, string))
        self._link(nodes)
        for node in self._tests:
            names = self._tested_in(node)
            self._mark(node, names)
            for name in names:
                if name.startswith("self."):
                    self._setters[name].setdefault(self._function_of(self._around[node][2]), [])

    def _note(self, node: ast.AST, scopes: tuple) -> None:
        """What a node says about the variables and the functions of the file."""
        owner = scopes[-1]
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            self._bind(node.name, None, scopes)
            self._defined[self._scope_of(node.name, scopes), node.name].append(node)
            if isinstance(node, ast.ClassDef):
                self._classes[node.name] = node
            else:
                for name in ("self.", f"{owner.name}.") if isinstance(owner, ast.ClassDef) else ("",):
                    self._functions[name + node.name].append(node)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            outer = [s for s in reversed(scopes[:-1]) if isinstance(s, _FUNCTIONS)]
            for name in node.names:
                known = [s for s in outer if (s, name) in self._values] or outer or [self._tree]
                self._outer[owner, name] = self._tree if isinstance(node, ast.Global) else known[0]
        elif isinstance(node, ast.Return) and node.value is not None:
            self._returns.append(node)
        elif isinstance(node, ast.arg):
            self._values[owner, node.arg]  # (it exists, and may get values from calls)
            if node.annotation:
                self._kinds[owner, node.arg] = node.annotation
        elif isinstance(node, (ast.ExceptHandler, ast.alias, *_CAPTURES)):
            for name, _ in _names_at(node):
                self._bind(name, None, scopes)
                if isinstance(node, ast.alias):  # `loads` is pickle.loads after `from pickle import loads`
                    module = getattr(self._around[node][0], "module", None)
                    whole = node.name if node.asname else node.name.partition(".")[0]
                    self._imported[name] = f"{module}.{node.name}" if module else whole
                elif isinstance(node, ast.ExceptHandler):
                    kinds = {*map(_last_name, getattr(node.type, "elts", [node.type]))}
                    self._handlers.append((kinds, _Place(self._scope_of(name, scopes), (name,))))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                self._set(target, node.value, scopes)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            self._set(node.target, node.value, scopes)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension, ast.withitem)):
            target = node.optional_vars if isinstance(node, ast.withitem) else node.target
            if target is not None:
                self._set(target, None, scopes)
                for name in _variables_in(target):
                    source = getattr(node, "iter", None) or node.context_expr
                    self._loops[self._scope_of(name, scopes), name].append(source)
        elif isinstance(node, ast.Call) and getattr(node.func, "attr", "") in _ADDS:
            self._added[_dotted(node.func.value)] += node.args
            what = [*node.args, *(keyword.value for keyword in node.keywords)]
            self._puts.append((node.func.value, what, what))
            self._mark(node, {_dotted(node.func.value)})
        if isinstance(node, (ast.If, ast.While, ast.Assert, _MATCH)) or _refusing(node):
            self._tests.append(node)
        elif isinstance(getattr(node, "ctx", None), (ast.Store, ast.Del)):
            self._mark(node, {_dotted(node), _dotted(node.value) if isinstance(node, ast.Subscript) else ""})

    def _set(self, target: ast.expr, value: Optional[ast.expr], scopes: tuple) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            values = getattr(value, "elts", ())
            if len(values) != len(target.elts):  # (each gets a part of it: `pair()[0]` and `pair()[1]`)
                is_known = value and not any(isinstance(part, ast.Starred) for part in target.elts)
                values = [
                    ast.Subscript(value, ast.Constant(i)) if is_known else value and ast.Starred(value)
                    for i in range(len(target.elts))
                ]
            for pair in zip(target.elts, values):
                self._set(*pair, scopes)
        elif isinstance(target, ast.Starred):
            self._set(target.value, value and ast.Starred(value), scopes)
        elif isinstance(target, ast.Name):
            self._bind(target.id, value, scopes)
            function = self._function_of(scopes)
            if self._scope_of(target.id, scopes) is not function:
                self._setters[target.id].setdefault(function, []).append(value)
        else:
            name = _dotted(target)
            self._values[self._tree, name].append(value)
            if isinstance(target, ast.Subscript):
                self._puts.append((target.value, [target.slice], [value] if value else []))
            if name:
                self._setters[name].setdefault(self._function_of(scopes), []).append(value)
            if isinstance(target, ast.Attribute) and _last_name(target.value) not in ("self", "cls"):
                self._values[self._tree, f"self.{target.attr}"].append(value)

    def _bind(self, name: str, value: Optional[ast.expr], scopes: tuple) -> None:
        self._values[self._scope_of(name, scopes), name].append(value)
        if isinstance(scopes[-1], ast.ClassDef):
            for owner in ("self", "cls", scopes[-1].name):
                self._values[self._tree, f"{owner}.{name}"].append(value)

    def _mark(self, node: ast.AST, names: Iterable[str]) -> None:
        """Remember the statements around a node: they set, or test, these variables."""
        while not isinstance(node, (*_FUNCTIONS, ast.ClassDef, ast.Module)):
            above, field, _ = self._around[node]
            if isinstance(node, ast.stmt):
                order = self._order[node]
                for name in filter(None, names):
                    events = self._events[above, field, name]
                    at = bisect_left(events, (order,))
                    if at == len(events) or events[at][0] != order:
                        events.insert(at, (order, node))
            node = above

    def _tested_in(self, node: ast.stmt) -> set[str]:
        """The variables that a statement tests, also `url` if it tests `urlparse(url).netloc`."""
        tested = getattr(node, "test", None) or getattr(node, "subject", None) or node.value
        parts = [*ast.walk(tested)]
        for part in parts[:60]:  # is_good = name in NAMES
            made_of = self._values_of(part) if isinstance(part, ast.Name) else []
            if len(made_of) == 1 and isinstance(made_of[0], (ast.Compare, ast.BoolOp, ast.Call)):
                parts += ast.walk(made_of[0])
        names = {*map(_dotted, parts)}
        if self._parses:
            for part in parts:
                if isinstance(part, (ast.Name, ast.Attribute)) and self._values_of(part):
                    names.update(map(_dotted, self._made_of(part)))
        return names - {""}

    def _link(self, nodes: list[ast.AST]) -> None:
        """Find where the variables are read, and what the functions get from the calls."""
        for node in nodes:
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and not self._is_change(node):
                scopes = self._around[node][2]
                for scope in reversed(scopes):
                    if not isinstance(scope, ast.ClassDef) or scope is scopes[-1]:
                        scope = self._outer.get((scope, node.id), scope)
                        self._read[scope, node.id].append(node)
                        if (scope, node.id) in self._values:
                            break
            elif isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)) and not self._is_change(node):
                name = _dotted(node)
                if name and isinstance(getattr(node, "ctx", None), (ast.Load, type(None))):
                    self._read[self._tree, name].append(node)
                    if ".session[" in name:  # request.session["name"]
                        self._read[self._tree, name[name.rfind("session["):]].append(node)
                    if isinstance(node, ast.Attribute):
                        self._read[self._tree, f".{node.attr}"].append(node)
            if _called(node) in ("locals", "vars") and not node.args:  # "Hello {name}".format(**locals())
                user = self._around[node][0]
                user = self._around[user][0] if isinstance(user, ast.keyword) else user
                text = self._text_of(user.left if isinstance(user, ast.BinOp) else _object_of(user)) or ""
                for name in re.findall(r"[{(]([^\W\d]\w*)", text):
                    self._read[self._scope_of(name, self._around[node][2]), name].append(node)
        for owner, keys, values in self._puts:
            variable = self._variable(owner)
            self._filled[("keys", *variable)] += keys
            self._filled[("values", *variable)] += values
            self._filled[("items", *variable)] += zip(keys, values) if len(keys) == len(values) == 1 else ()
        calls = [node for node in nodes if isinstance(node, ast.Call)]
        self._texts = {
            _dotted(call.args[0]) for call in calls
            if _called(call) == "isinstance" and call.args and _last_name(call.args[-1]) == "str"
        } - {""}
        for call in calls:
            for argument, name in self._fields_given(call).items():
                value = argument.value if isinstance(argument, ast.keyword) else argument
                self._values[self._tree, f"self.{name}"].append(value)
        self._may_call = {call: self._functions_of(call) for call in calls}
        for function, call in [(function, call) for call in calls for function in self._may_call[call]]:
            self._calls[function].append(call)
            given = _given(function, call)
            for argument, name in given.items():
                self._values[function, name].append(
                    argument.value if isinstance(argument, ast.keyword) else argument
                )
            for name in _parameters_of(function) if None in given.values() else ():
                self._values[function, name].append(None)
        for function in (node for node in nodes if isinstance(node, _FUNCTIONS)):
            for decorator in function.decorator_list:  # @app.errorhandler(NotFound)
                if re.fullmatch("error_?handler|exception_handler", _called(decorator)):
                    kinds = {*map(_last_name, decorator.args)}
                    for name in _parameters_of(function):
                        self._handlers.append((kinds, _Place(function, (name,))))

    def _is_change(self, node: ast.expr) -> bool:
        """True for `d` in `d["key"] = x` and in `d.append(x)`: nothing is read from it there."""
        above, field, _ = self._around[node]
        if not isinstance(above, (ast.Subscript, ast.Attribute)) or field != "value":
            return False
        if not isinstance(above.ctx, ast.Load):
            return True
        call, field, _ = self._around[above]
        is_method = field == "func" and getattr(above, "attr", "") in _CHANGES
        return is_method and isinstance(self._around[call][0], ast.Expr)

    def _function_of(self, scopes: tuple) -> ast.AST:
        """The function (or the class) around a node, or the whole file."""
        if scopes[-1] not in self._own:
            inner = (*_COMPREHENSIONS, ast.Lambda)
            self._own[scopes[-1]] = next(s for s in reversed(scopes) if not isinstance(s, inner))
        return self._own[scopes[-1]]

    def _scope_of(self, name: str, scopes: tuple) -> ast.AST:
        """What has a variable that is set there."""
        function = self._function_of(scopes)
        return self._outer.get((function, name), function)

    # --- What the scanner asks ---

    def at(self, name: str, row: int, count: int = 1) -> Optional[list[ast.AST]]:
        """
        The uses of a variable (`name` or `self.name`) in a row where its name is
        `count` times. None if not all of the row could be read.
        """
        nodes = self._at.get((name, row), [])
        return [n for n in nodes if isinstance(n, ast.expr)] if len(nodes) >= count else None

    def calls_at(self, name: str, row: int) -> list[ast.Call]:
        """The calls of `os.system`, by any name it has in the file, or of any method `.exec_command`."""
        names = {name}
        for short, whole in self._imported.items():
            if name == whole or name.startswith(whole + "."):
                names.add(short + name[len(whole):])
        found = [node for n in names for node in self._at.get((f"{n}()", row), ())]
        return [node for node in found if isinstance(node, ast.Call)]

    def gets(self, name: str, row: int) -> Optional[list[tuple[str, Optional[str]]]]:
        """
        The variables that get the value of `call(name=..)`: that of a function of
        the file, a field of one of its classes, or what a dict is set to. None if
        there is no such call in the row.
        """
        found: Optional[list] = None
        for node in self._at.get((f"{name}=", row), ()):
            call, _, _ = self._around[node]
            found = found or []
            targets = [*filter(None, map(_dotted, _targets_of(self._around[call][0])))]
            if _called(call) in ("dict", "SimpleNamespace", "Namespace"):
                for owner, _, last in (target.rpartition(".") for target in targets):
                    found.append((last, owner and f"{owner}." or None))
            elif self._may_call[call] or _called(call) in self._classes:
                found += [(name, None), (name, "self."), *((name, f"{target}.") for target in targets)]
        return found

    def scopes_at(self, name: str, row: int) -> Optional[frozenset]:
        """The functions (or the file) whose variable `name = ..` sets in a row, None if it isn't found."""
        nodes = [n for n in self._at.get((name, row), ()) if isinstance(n, ast.Name)]
        found = {self._scope_of(name, self._around[n][2]) for n in nodes if isinstance(n.ctx, ast.Store)}
        return frozenset(found) or None

    def is_another(self, node: ast.AST, scopes: frozenset) -> bool:
        """
        True for the variable of another function than these, if it only has the same
        name: none of its values comes from a call of a function of the file, or from
        the variables of the others.
        """
        todo, seen = [node], set()
        for part in todo:
            scope, name = self._variable(part)
            if isinstance(part, ast.Call) and self._may_call.get(part) or scope in scopes:
                return False
            if isinstance(part, ast.Name) and (scope, name) not in seen:
                seen.add((scope, name))
                if scope is None and part is not node:  # text = open(path).read()
                    continue
                is_given = isinstance(scope, _FUNCTIONS) and name in _parameters_of(scope)
                if scope is None or is_given and not self._calls.get(scope) or len(todo) > 300:
                    return False
                todo += filter(None, [*self._values[scope, name], *self._loops.get((scope, name), ())])
            elif part is not node:
                todo += (child for _, child in _children(part))
        return isinstance(node, ast.Name)

    def is_in_class(self, name: str, row: int) -> bool:
        """True for `name = ..` in a class: the methods have it as `self.name`."""
        return any(
            isinstance(node, ast.Name) and isinstance(self._around[node][2][-1], ast.ClassDef)
            for node in self._at.get((name, row), ())
        )

    def is_told(self, row: int, others: list[int]) -> bool:
        """
        True if one of the other rows may say something about this one: it is in the
        same function, in one that calls it or that it calls, or in none.
        """
        if not self._whole:
            self._read_whole_functions()
        outside = self._whole[0]
        function, names = self._whole.get(row, outside)
        for other, its_names in (self._whole.get(n, outside) for n in others):
            if other in (None, function) or other.name in names or function and function.name in its_names:
                return True
            where = self._around[function][0] if function else None
            if other.name.startswith("__") and where is self._around[other][0]:
                return True  # `__init__` of the same class
        return False

    def _read_whole_functions(self) -> None:
        """
        The functions that are in no other one, by the rows of the file, each with the
        names of those that it calls or gives to others. At 0 what is in none.
        """
        def names_in(nodes: Iterable[ast.AST]) -> set[str]:
            found = set()
            for part in (part for node in nodes for part in ast.walk(node)):
                if isinstance(part, ast.Name) or _last_name(getattr(part, "value", None)) in ("self", "cls"):
                    found.add(_last_name(part))
                found.update(function.name for function in self._may_call.get(part, ()))
            return found

        todo: list[ast.AST] = [*self._tree.body]
        for node in todo:
            if isinstance(node, _FUNCTIONS):
                first = min(part.lineno for part in (node, *node.decorator_list))
                rows = range(self._numbers[first], self._numbers[node.end_lineno] + 1)
                self._whole.update(dict.fromkeys(rows, (node, names_in([node]))))
            else:
                todo += (child for _, child in _children(node) if not isinstance(child, ast.expr))
        rest = (part for node in todo if not isinstance(node, _FUNCTIONS) for _, part in _children(node))
        self._whole[0] = None, names_in(part for part in rest if isinstance(part, ast.expr))

    def harm_of(
        self, source: str, row: int, known: dict[bool, set[_Place]]
    ) -> Optional[list[tuple[Optional[str], tuple[str, ...], int, int]]]:
        """
        Where a value may do harm that comes in by `source` in a row: `input()`, or
        `request.form`. These are uses of variables, with their names, what they do
        (see _weakness_at()) and their rows (more than one for a name in a long
        string), calls of functions that give it back, or the source itself. None if
        this isn't found there. Not again what was told for another source: `known`
        has the ways of their values.
        """
        nodes = [node for node in self._at.get((source, row), ()) if isinstance(node, ast.expr)]
        found: dict[ast.expr, Optional[ast.AST]] = {}
        for node in nodes:
            found.update(self._ask(lambda: self._harmful_uses(node, known), {node: None}))
        rows = [self._rows.get(use) or (self._numbers[use.lineno],) * 2 for use in found]
        names = [None if use in nodes else _dotted(use) or None for use in found]
        does = [self._ask(lambda: self._weakness_at(use, end), "") for use, end in found.items()]
        does = [(what,) if what else () for what in does]
        if source.lower().endswith(".files"):  # open(file.filename, "wb"): it can be any kind of file
            does = [(*what, "CWE-434") if "BRAC" in map(_category_of, what) and _writes(end) else what
                    for what, end in zip(does, found.values())]
        return [(name, what, *its) for name, what, its in zip(names, does, rows)] if nodes else None

    def _weakness_at(self, use: ast.expr, node: Optional[ast.AST]) -> str:
        """
        What a value does where it does harm, as one of _WEAKNESSES: "CWE-022" for
        open(name), which is the `node`. Only the code of its category if that is all
        that can be told, nothing if the function doesn't tell.
        """
        if isinstance(node, (ast.Return, ast.Yield, ast.YieldFrom)):
            is_tuple = isinstance(node.value, ast.Tuple)  # return page, 200, {"Set-Cookie": name}
            page = node.value.elts[0] if is_tuple else node.value
            return "CWE-079" if use in ast.walk(page) else "INJC"
        if isinstance(node, (ast.BinOp, ast.JoinedStr)):
            return "CWE-643" if _IN_XPATH_RE.match(self._text_of(node) or "") else "INJC"
        if isinstance(node, ast.Subscript):  # globals()[name]
            return "CWE-470"
        if isinstance(node, ast.stmt):  # response.headers["Location"] = url
            targets = getattr(node, "targets", None) or [getattr(node, "target", None)]
            title = self._text_of(getattr(targets[0], "slice", None)) or ""
            if _HEADERS_RE.fullmatch(title):
                return _weakness_of(title, "") or "CWE-113"
            if _last_name(getattr(targets[0], "value", None)) == "environ":
                return "SDIF"  # os.environ["PATH"] = name  (it may lead to other programs)
            return _weakness_of(_dotted(targets[0]) or title, "")
        if isinstance(node, ast.Attribute):  # file.save(path), Path(name).open()
            is_upload = node.attr == "save" and self._is_upload(node.value)
            return "CWE-434" if is_upload else _weakness_of(node.attr, "path")
        if not isinstance(node, ast.Call):
            return ""
        name, whose = self._called(node), self._whose(node.func)
        header = self._text_of(node.args[0]) if node.args and "header" in f"{whose} {name}" else None
        if header:  # self.send_header("Location", url)
            return _weakness_of(header, "") or "CWE-113"
        found = _weakness_of(name, whose)
        keys = [k.arg for k in node.keywords if use in ast.walk(k)]  # process(command=name)
        if not found and None in keys and name[:1].isupper():
            return "CWE-915"  # User(**data)
        if name in ("find", "count") and node.args and isinstance(node.args[0], ast.Dict):
            return "CWE-943"  # users.find({"$where": name})
        return found or next(filter(None, (_weakness_of(key or "", "") for key in keys)), "")

    def _harmful_uses(self, source: ast.expr, known: dict[bool, set[_Place]]) -> dict[ast.expr, ast.AST]:
        """The uses of a value that may do harm, with what does it: the call, for open(name)."""
        if self._is_answer(source) or _dotted(source) == "self.kwargs" and not self._is_in_view(source):
            return {}
        self._is_typed = _called(source) in ("input", "raw_input")
        # (who types it, and what the program itself keeps or sends, may choose a page of a known site)
        self._is_known_there = self._is_typed or _called(source) == "loads" or _last_name(source) == "session"
        is_text = _GIVES_TEXT_RE.match(ast.unparse(source)) is not None
        if _called(source) == "parse_args":  # (of reqparse, which makes a text if nothing else is said)
            options = [call for call in self._may_call if _called(call) == "add_argument"]
            kinds = [k.value for call in options for k in call.keywords if k.arg == "type"]
            is_text = not any(re.search("(?i)dict|json|loads|object", ast.unparse(kind)) for kind in kinds)
        is_field = _FORM_FIELD_RE.fullmatch(_dotted(source)) is not None  # (a form has no text with rows for a log)
        if is_field and self._is_no_text_field(source):
            return {}
        todo = [(source, _Place(source, by=source, level=_GOOD_LINE if is_field else 0))]
        if self._around[source][1] == "decorator_list" or _called(source) in _ADDS_PAGES:
            is_text = True  # @app.route("/users/<name>")
            todo = [(read, place) for place in self._in_address(source) for read in self._reads(place)]
        found, seen = {}, {place for _, place in todo}
        while todo:
            use, place = todo.pop()
            places = self._next(use, place)
            if places is None and self._is_text_to_find(use, place, is_text):
                continue
            if places is None and is_field and _dotted(getattr(self._ends[use], "func", None)) == "save":
                continue  # save(form.email.data, digest): a row
            if places is None or len(seen) > _MOST_WAYS:
                found[use] = self._ends[use]
                continue
            new = [one for one in places if one not in seen and one not in known[is_text]]
            seen.update(new)
            todo += ((read, one) for one in new for read in self._reads(one))
        known[is_text] |= seen
        return found

    def _is_no_text_field(self, source: ast.expr) -> bool:
        """True for a field of a form that has a file, a number, a date, or one of some choices: `form.year.data`."""
        value, name = source, _last_name(getattr(source, "value", None))
        if _last_name(source) == "cleaned_data":  # form.cleaned_data["year"], form.cleaned_data.get("year")
            value = self._around[source][0]
            value = self._around[value][0] if isinstance(value, ast.Attribute) else value
            name = self._text_of(getattr(value, "slice", None) or _first_given(value)) or ""
        kinds = [kind for one in self._classes.values() for kind in self._values.get((one, name), ()) if _called(kind)]
        kinds = [kind for kind in kinds if _called(kind).endswith("Field")]
        if kinds:
            return all(map(self._is_no_text_kind, kinds))
        return _FILE_FIELD_RE.fullmatch(name) is not None or self._is_object(value)

    def _is_object(self, value: ast.expr, deep: int = 0) -> bool:
        """True for what the program uses as more than a text: `file = form.cover.data`, and then `file.save(path)`."""
        above, field, _ = self._around[value]
        if isinstance(above, ast.Attribute):
            return not hasattr(str, above.attr)
        targets = _targets_of(above) if field == "value" else [above.target] if field == "iter" else []
        variables = [self._variable(target) for target in targets if isinstance(target, ast.Name)]
        if isinstance(above, ast.Call):  # pandas.read_csv(form.rows.data), save_cover(form.cover.data)
            if value in above.args[:1] and _TAKES_UPLOAD_RE.fullmatch(_dotted(above.func)):
                return True
            variables = [(f, name) for f in self._may_call.get(above, ()) for name in [_given(f, above).get(value)] if name]
        reads = [read for one in variables for read in self._read.get(one, ())] if deep < 3 else []
        return any(self._is_object(read, deep + 1) for read in reads)

    def _is_no_text_kind(self, kind: ast.expr) -> bool:
        """The same for what makes the field: `IntegerField()`, also `StringField(validators=[Regexp(r"^[a-z]+$")])`."""
        checks = [part for part in ast.walk(kind) if _called(part) in ("Regexp", "RegexValidator", "AnyOf")]
        texts = [self._text_of(_first_given(check)) for check in checks if _called(check) != "AnyOf"]
        is_checked = checks != [] and all(text and _stops(text, "match", hostile=_HOSTILE_VALUES) for text in texts)
        return is_checked or _NO_TEXT_FIELD_RE.fullmatch(_called(kind)) is not None

    def _in_address(self, route: ast.Call) -> list[_Place]:
        """
        The parameters that the function of a page gets from a request, if they can be any text:
        parts of its address and, with FastAPI, what comes after it, or in a form or a header.
        CherryPy gives all of them to the page.
        """
        pages, texts = [self._around[route][0]], getattr(route, "args", [])[:1]
        is_api = any(whole.startswith("fastapi") for whole in self._imported.values())
        is_open = _name_of(route) == "expose" and any(whole.startswith("cherrypy") for whole in self._imported.values())
        if _called(route) in _ADDS_PAGES:  # api.add_resource(Book, "/books/<name>")
            texts, given = route.args, [*route.args, *(keyword.value for keyword in route.keywords)]
            names = {_last_name(_object_of(value) or value) for value in given}  # Book.as_view("book")
            pages = [page for name in names for page in (self._classes.get(name), *self._functions.get(name, ()))]
        functions = [part for page in pages for part in getattr(page, "body", ()) if isinstance(part, _FUNCTIONS)]
        functions = [page for page in pages if isinstance(page, _FUNCTIONS)] or functions
        names = {*_IN_ADDRESS_RE.findall(" ".join(filter(None, map(self._text_of, texts))))}
        found = []
        for f, name in ((f, name) for f in functions for name in _parameters_of(f)):
            kind, default = self._kinds.get((f, name)), _default_of(f, name)
            is_text = kind is None or "str" in {_last_name(part) for part in ast.walk(kind)}
            is_given = name in names or is_api and kind or is_open and name not in ("self", "cls")
            if is_text and is_given and not self._is_limited([kind, *default]):
                found.append(_Place(f, (name,), level=_GOOD_LINE))  # (good for a log)
        return found

    def _is_in_view(self, node: ast.AST) -> bool:
        """True in a class for a page of Django, where `self.kwargs` has the parts of its address."""
        is_django = any(whole.startswith(("django", "rest_framework")) for whole in self._imported.values())
        return is_django and any(re.search(r"View(?:Set)?$", base) for base in self._bases_around(node))

    def _shown_by(self, name: str) -> list[ast.Call]:
        """The rows of Django, `path("<int:count>/", show)`, that show a function of the file."""
        if ("shown",) not in self._known:
            calls = [call for call in self._may_call if _called(call) in ("path", "re_path", "url") and len(call.args) > 1]
            self._known["shown",] = [(_last_name(call.args[1]), call) for call in calls]
        return [call for view, call in self._known["shown",] if view == name]

    def _is_limited(self, about: list[Optional[ast.expr]]) -> bool:
        """True for a parameter of FastAPI that a function gives, or with a regex: `Path(pattern="^[a-z]+$")`."""
        calls = [part for node in about if node for part in ast.walk(node) if isinstance(part, ast.Call)]
        texts = [self._text_of(k.value) for call in calls for k in call.keywords if k.arg in ("pattern", "regex")]
        is_given = any(_called(call) in ("Depends", "Security") for call in calls)
        return is_given or any(text and _stops(text, "search", hostile=_HOSTILE_VALUES) for text in texts)

    def _is_text_to_find(self, use: ast.expr, place: _Place, is_text: bool) -> bool:
        """
        True for `users.find({"email": email})`, if that is a text: only a dictionary
        such as {"$ne": ""}, from some JSON, asks for something else.
        """
        value, above, keys = use, self._around[use][0], []
        if place.is_item and place.by:  # query = {"email": email}
            keys += map(self._text_of, _keys_in(place.by))
        while value in (getattr(above, "value", None), getattr(above, "func", None)) or _is_text(above):
            is_text = is_text or _is_text(above)
            value, above = above, self._around[above][0]
        while isinstance(above, (ast.Dict, ast.List)) or isinstance(above, ast.keyword) and value is not use:
            if isinstance(above, ast.Dict) and value in above.values:
                keys.append(self._text_of(above.keys[above.values.index(value)]))
            value, above = above, self._around[above][0]
        is_asked = _FINDS_RE.fullmatch(_called(above)) is not None
        if not is_asked or not keys or None in keys or not _RUNS_CODE.isdisjoint(keys):
            return False
        is_text = is_text or _dotted(use) in self._texts or "$eq" in keys  # (then it is only compared)
        return is_text or self._all_are(_is_text, use)

    def _is_answer(self, source: ast.expr) -> bool:
        """True for `request.text` after `request = requests.get(url)`: only its name is that of an input."""
        node = source.func if isinstance(source, ast.Call) else source
        while isinstance(node, ast.Attribute):
            node = node.value
        calls = [value for value in self._values_of(node) if isinstance(value, ast.Call)]
        whose = {self._whose(call.func) for call in calls}
        is_made = any(_called(call) in ("Request", "urlopen") for call in calls)
        return is_made or not whose.isdisjoint({"requests", "httpx", "session", "client"})

    def _is_checked_option(self, node: ast.expr) -> bool:
        """
        True for `args` in `args["size"]` after `parser.add_argument("size", type=int)`, also with
        `choices=`, and `args = parser.parse_args()`. Not for `request.args["size"]` in that file.
        """
        above = self._around[node][0] if node in self._around else None
        if "options" not in self._known:
            self._known["options"] = _checked_options(self._may_call)
        if not self._known["options"] or getattr(above, "value", None) is not node:
            return False
        call = self._around[above][0]  # args.get("size")
        is_get = getattr(above, "attr", "") == "get" and _called(call) == "get" and call.func is above
        key = getattr(above, "slice", None) if not is_get else (*call.args, None)[0]
        name = self._text_of(key) if key is not None else getattr(above, "attr", None)
        return name in self._known["options"] and self._is_parsed(node)

    def _is_parsed(self, node: ast.expr) -> bool:
        """True for `parser.parse_args()`, and for a variable that has it."""
        if isinstance(node, ast.Subscript):  # parser.parse_known_args()[0]
            return self._is_parsed(node.value)
        if _called(node) == "vars" and node.args:
            return self._is_parsed(node.args[0])
        return _called(node).startswith("parse_") or _dotted(node) != "" and self._always(self._is_parsed, node)

    def _next(self, use: ast.expr, place: _Place) -> Optional[list[_Place]]:
        """What gets the value from a use of it, see _goes_to(). It came there by a `place`."""
        if isinstance(place.by, ast.stmt) and use in self._around:
            if self._function_of(self._around[place.by][2]) is not self._function_of(self._around[use][2]):
                place = place._replace(by=self._tree)  # (the same for all of another function)
        key = "goes to", use, place._replace(scope=self._tree, names=()), self._is_typed, self._is_known_there
        if key not in self._known:
            level = place.level | (_SAFE if self._is_checked_option(use) else 0)
            if not place.field:
                level |= _SAFE if self._is_number(use) else self._is_checked(use, _dotted(use), place.by)
            found = [] if level >= _OTHER else self._goes_to(use, place, level)
            self._known[key] = found, self._ends.get(use)
        found, self._ends[use] = self._known[key]
        return found

    def gives_only(self, call: ast.Call, least: int) -> bool:
        """True if the code knows all that it gives to a function, at `least` this well (see _Given)."""
        def is_known() -> bool:
            is_answer = re.fullmatch("make_response|(?:Http|HTML)?Response", _called(call)) is not None
            return is_answer and self._is_plain(call) or _Given(self, call).level() >= least

        return self._ask(is_known, False)

    def texts_given_to(self, function: re.Pattern, only_joined: bool) -> list[tuple[re.Match, str, int]]:
        """
        The calls that match, as `self._run_ssh(command)` or `table.scan(filter=text)`, of
        functions that aren't in the file, and `return(text)`, if the text has a value in it
        that the code doesn't know: the match, the text and the row. What is given as a list
        has its values apart. With `only_joined` there must be something before the value.
        """
        found = []
        for call, in_file in self._may_call.items():
            names = [(arg, "") for arg in call.args[:6]] + [(k.value, f"{k.arg}=") for k in call.keywords if k.arg]
            more = [k.value for k in call.keywords if k.arg is None]  # table.scan(**{"FilterExpression": text})
            names += [(value, f"{key}=") for items in more for key, value in self._items_of(items) if key]
            maker = _called(_object_of(call))  # DuckDuckGoSearchRun().run(text)
            name = f"{maker}().{_called(call)}" if maker else self._whole_name(call.func)
            ways = [] if in_file else [name, *self._names_by_maker(call)]
            is_page = self._says_page(call)
            ways += ["HTMLResponse"] if ways and is_page else []

            def matches_of(names: list[tuple[ast.expr, str]]) -> dict[ast.expr, Optional[re.Match]]:
                return {what: next(filter(None, (
                    function.fullmatch(f"{way}({key}{self._name_of(what)})") for way in ways if way
                )), None) for what, key in names}

            in_shell = _IN_CONTAINERS_RE.fullmatch(_dotted(call.func)) is not None
            need = _GOOD_TEXT if is_page else _need_of(_called(call)) or _GOOD_WORD
            matches, texts = matches_of(names), call.args[:6]
            if need == _GOOD_WORD and (in_shell or any(matches.values())):
                # container.exec_run(["sh", "-c", f"cd {folder} && ls"]), and also run_cmd([..])
                lists = [what for what, _ in names if self._is_list(what)]
                codes = [code for one in lists for code in self._ask(lambda: _Given(self, call)._code_in(one), [])]
                if in_shell or codes:
                    texts, matches = codes, matches_of([(code, "") for code in codes])
            whats = self._ask(lambda: self._texts_in(texts, matches, need), []) if any(matches.values()) else []
            for what in whats if whats and not self._is_plain(call) else ():
                if need == _GOOD_WORD and self._ask(lambda: self._is_no_text(what), False):
                    continue
                if self._ask(lambda: _Given(self, call, need, what).has_value(only_joined), False):
                    found.append((matches[what], self._ask(lambda: self._text_given(what), ""), self._rows[call][0]))
        for node in self._returns:
            value = [*getattr(node.value, "elts", ()), node.value][0]  # return page, 404
            name = "HTMLResponse" if self._gives_page(node) else "return"
            m, call = function.fullmatch(f"{name}({self._name_of(value)})"), ast.Call(ast.Name(name), [], [])
            if m and self._ask(lambda: _Given(self, call, _GOOD_TEXT, value).has_value(only_joined), False):
                found.append((m, self._text_given(value), self._numbers[node.lineno]))
        return found

    def _says_page(self, call: ast.Call) -> bool:
        """True for `web.Response(text=text, content_type="text/html")`, and for `html(text)` of Sanic."""
        if not re.search("(?i)response$", _called(call)):
            return self._whole_name(call.func) == "sanic.response.html"
        kinds = [k.value for k in call.keywords if k.arg in ("content_type", "mimetype", "media_type")]
        heads = [k.value for k in call.keywords if k.arg == "headers"]
        kinds += [value for items in heads for key, value in self._items_of(items) if (key or "").lower() == "content-type"]
        return any((self._text_of(kind) or "").lower().startswith("text/html") for kind in kinds)

    def _gives_page(self, node: ast.Return) -> bool:
        """True in the function below `@app.get("/", response_class=HTMLResponse)`."""
        makers = getattr(self._function_of(self._around[node][2]), "decorator_list", ())
        kinds = [k.value for call in makers for k in getattr(call, "keywords", ()) if k.arg == "response_class"]
        return any(_last_name(kind) == "HTMLResponse" for kind in kinds) and _called(node.value) != "HTMLResponse"

    def rows_with(self, check: str) -> Optional[list[int]]:
        """
        The rows where a rule with "scan": "code" finds something (see _CHECKS_OF_CODE). None
        if that isn't possible: then the rule can use its pattern, if it has one.
        """
        found = self._ask(lambda: [*_CHECKS_OF_CODE[check](self)], None)
        return None if found is None else sorted(self._numbers[node.lineno] for node in found)

    def _texts_in(
        self, texts: list[ast.expr], matches: dict[ast.expr, Optional[re.Match]], need: int
    ) -> list[ast.expr]:
        """The text that a function gets: `command` in `run(host, command)`, or those that it gets by name."""
        for i, what in enumerate(texts):
            if self._is_list(what):
                if i or len(texts) == 1:
                    return []
                continue  # run_ssh(SERVERS, f"systemctl restart {name}")
            text = self._text_given(what).strip("?")
            is_text = need == _GOOD_TEXT and isinstance(what, (ast.BinOp, ast.JoinedStr))  # name + " was not found"
            if is_text or text or _COMMAND_RE.search(self._name_of(what)):
                more = texts[i + 1:] if need == _GOOD_WORD and not re.search(r"\s", text) else []
                if any(re.search(r"\S\s", self._text_given(one)) for one in more):
                    continue  # run_ssh("web1", f"systemctl restart {name}")
                return [what] if matches[what] else []
        named = [what for what in matches if matches[what] and what not in texts]
        return [what for what in named if not self._is_list(what)]

    def _is_no_text(self, node: Optional[ast.AST]) -> bool:
        """True for `json.dumps(..)`, a dictionary, bytes and `Command(name)` of a class in the file."""
        if isinstance(node, ast.BinOp):
            return self._is_no_text(node.left) or isinstance(node.op, ast.Add) and self._is_no_text(node.right)
        if isinstance(node, ast.Call):
            return _called(node) in ("dumps", "pack", "dict", "to_bytes") or _dotted(node.func) in self._classes
        if isinstance(node, (ast.Dict, ast.Constant)):
            return isinstance(getattr(node, "value", b""), bytes)
        return _dotted(node) != "" and self._all_are(self._is_no_text, node)

    def _items_of(self, items: ast.expr) -> list[tuple[Optional[str], ast.expr]]:
        """The keys and the values of a dictionary, also those that it gets later: `items["name"] = name`."""
        dicts = [value for value in [items, *self._values_of(items)] if isinstance(value, ast.Dict)]
        pairs = [(key, value) for one in dicts for key, value in zip(one.keys, one.values) if key is not None]
        pairs += self._filled.get(("items", *self._variable(items)), ()) if _dotted(items) else ()
        return [(self._text_of(key), value) for key, value in pairs]

    def is_error(self, node: ast.expr) -> bool:
        """True for `e` after `except ValueError as e`, and for `e.message`."""
        while isinstance(node, ast.Attribute):
            node = node.value
        scope, name = self._variable(node)[0] or self._tree, getattr(node, "id", "")
        return any(place.names == (name,) and place.scope is scope for _, place in self._handlers)

    def _whole_name(self, function: ast.expr) -> str:
        """`fabric.api.run` for `run` after `from fabric.api import run`."""
        name = _dotted(function) or _last_name(function)
        first, dot, rest = name.partition(".")
        return self._imported.get(first, first) + dot + rest

    def _names_by_maker(self, call: ast.Call) -> list[str]:
        """
        `new fabric.Connection.run` for `conn.run(..)` after `conn = Connection(host)`, or below
        `with Connection(host) as conn:`, and `new invoke.task.run` for `c.run(..)` in a task.
        `new tornado.web.RequestHandler.write` for `self.write(..)` in a class made from that.
        """
        owner = _object_of(call)
        key = "makers", *(self._variable(owner) if _dotted(owner) else (owner,))
        if key not in self._known:  # (`self.body` may get a value in each row of a long class)
            makers = [owner, *(self._sources_of(owner) if _dotted(owner) else ())]
            self._known[key] = [*dict.fromkeys(self._whole_name(maker.func) for maker in makers if _called(maker))]
        names = [*self._known[key]]
        names += self._bases_around(call) if _dotted(owner) == "self" else []
        scope = self._variable(owner)[0] if isinstance(owner, ast.Name) else None
        if isinstance(scope, _FUNCTIONS) and [*_parameters_of(scope), None][0] == owner.id:
            names += [self._whole_name(getattr(maker, "func", maker)) for maker in scope.decorator_list]
        return [f"new {name}.{_called(call)}" for name in names if name]

    def _bases_around(self, node: ast.AST) -> list[str]:
        """The names of the classes that the one around a node is made from."""
        todo, found = [scope for scope in self._around[node][2] if isinstance(scope, ast.ClassDef)], []
        for one in todo:
            names = [self._whole_name(base) for base in one.bases]
            found += [name for name in names if name not in found]
            todo += [self._classes[name] for name in names if name in self._classes and self._classes[name] not in todo]
        return found

    def _name_of(self, node: ast.expr) -> str:
        """`COMMAND` for this variable, and for `COMMAND.format(name)` or `COMMAND % name`."""
        while isinstance(node, ast.BinOp):
            node = node.left
        is_filled = _called(node) in ("format", "substitute", "encode", "strip")
        return self._name_of(_object_of(node)) if is_filled else _dotted(node)

    def _is_list(self, node: ast.expr) -> bool:
        """True for `["ls", name]`, `command.split()` and the variables that may have one."""
        while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if self._is_list(node.right):
                return True
            node = node.left
        if isinstance(node, ast.Call):
            functions = self._may_call.get(node)
            if functions and ("list", *functions) not in self._known:
                self._known[("list", *functions)] = False  # (they may call themselves)
                parts = [part for function in functions for part in ast.walk(function)]
                returned = [part.value for part in parts if isinstance(part, ast.Return) and part.value]
                self._known[("list", *functions)] = any(map(self._is_list, returned))
            return self._known[("list", *functions)] if functions else _called(node) in ("split", "list")
        if isinstance(node, (ast.List, ast.Tuple, ast.ListComp)):
            return True
        key = "list", *self._variable(node)
        if _dotted(node) and key not in self._known:
            self._known[key] = False  # (it may be set to itself)
            values = [value for value in self._values_of(node) if value is not None]
            self._known[key] = any(map(self._is_list, values)) or _ARGUMENTS_RE.search(_dotted(node)) is not None
        return self._known.get(key, False)

    def _ask(self, question: Callable, otherwise: object) -> object:
        """The answer to a question about the program, or `otherwise` if this isn't possible."""
        if self._failures < 30:
            try:
                return question()
            except Exception as e:
                _tell(e)
                self._failures, self._inside, self._flags = self._failures + 1, 0, []
                self._known.clear()  # (some answers may be only the first guess)
        return otherwise

    def _reads(self, place: _Place) -> list[ast.expr]:
        """The uses of the variables of a place, or the call whose result it is."""
        if not place.names:
            return [place.scope]
        uses = [use for name in place.names for use in self._reads_after(place.by, name, place.scope)]
        return [use for use in uses if not self._is_lookup(use)] if place.is_key else uses

    def _reads_after(self, by: Optional[ast.AST], name: str, scope: ast.AST) -> list[ast.expr]:
        """
        The uses of a variable that may have the value from a statement `by`. If there are
        many: only those up to the next statement that sets it, if this is easy to tell.
        """
        uses = self._read.get((scope, name), [])
        if len(uses) < 50 or not isinstance(by, (ast.Assign, ast.AnnAssign)) or by.end_lineno is None:
            return uses
        key = "uses", scope, name
        if key not in self._known:
            own = [self._function_of(self._around[use][2]) is scope for use in uses]
            rows = [(self._order[self._statement_of(use)], use) for use, is_own in zip(uses, own) if is_own]
            others = [use for use, is_own in zip(uses, own) if not is_own]
            self._known[key] = rows, others, {use: self.set_right_above(use, name) for use in uses}
        rows, others, lasts = self._known[key]
        above, field, scopes = self._around[by]
        if self._function_of(scopes) is scope and not any(
            isinstance(node, (*_LOOPS, *_TRIES)) for node in self._all_around(by)
        ):
            events = self._events.get((above, field, name), ())
            start = self._order[by] + 1
            later = (node for _, node, *_ in events[bisect_left(events, (start,)):] if _sets(node, name))
            end = next((self._order[node] + 1 for node in later), sys.maxsize)
            first, last = bisect_left(rows, (start,)), bisect_left(rows, (end,))
            uses = [use for _, use in rows[first:last]] + others
        return [use for use in uses if lasts[use] is None or lasts[use] is by] if _sets(by, name) else uses

    def set_right_above(self, node: ast.AST, name: str) -> Optional[ast.stmt]:
        """`name = ..`, if a use of the variable surely has its value from there."""
        self._look_for_changes(name)
        path, found, place = [], None, self._statement_of(node)
        while place in self._around:
            key = "right above", place, name
            if key in self._known:
                found = self._known[key]
                break
            path.append(key)
            above, field, _ = self._around[place]
            is_loop = isinstance(place, _LOOPS) and self._may_set(place, name)
            events = self._events.get((above, field, name), ())
            at = bisect_left(events, (self._order[place],)) - 1
            while at >= 0 and self._only_tests(events[at][1], name):
                at -= 1
            if at >= 0 or is_loop:
                found = events[at][1] if at >= 0 and not is_loop and _sets(events[at][1], name) else None
                break
            if not isinstance(above, ast.stmt) or isinstance(above, (*_FUNCTIONS, ast.ClassDef)):
                break
            is_if = isinstance(above, ast.If) and name not in self._setters
            if _is_set_in(above.test, name) if is_if else self._may_set(above, name):
                break
            place = above
        self._known.update(dict.fromkeys(path, found))
        return found

    def _may_set(self, node: ast.stmt, name: str) -> bool:
        """True if a variable may have another value after a statement, or in the next round of a loop."""
        return name in self._setters or name in self._changed_in(node)[0]

    def _changed_in(self, node: ast.stmt) -> tuple[set[str], set[str]]:
        """The variables that a statement sets, and those that it adds something to: `names.append(x)`."""
        key = "changed in", node
        if key not in self._known:
            parts = [*ast.walk(node)]
            stored = {_dotted(p) for p in parts if isinstance(getattr(p, "ctx", None), (ast.Store, ast.Del))}
            changed = (p.value for p in parts if isinstance(p, ast.Attribute) and p.attr in _CHANGES)
            self._known[key] = stored, {*map(_dotted, changed)}
        return self._known[key]

    def _only_tests(self, node: ast.AST, name: str) -> bool:
        """True for `if not name: return`: the variable has the same value after it."""
        is_test = isinstance(node, (ast.If, ast.Assert))
        return is_test and not self._may_set(node, name) and name not in self._changed_in(node)[1]

    def _is_lookup(self, node: ast.expr) -> bool:
        """True for `d` in `d["key"]` and `d.get("key")`, which don't give the keys of it."""
        above, field, _ = self._around[node]
        return field == "value" and getattr(above, "attr", "get") in ("get", "values", "pop", "setdefault")

    # --- Where a value goes ---

    def _goes_to(self, origin: ast.expr, place: _Place, level: int) -> Optional[list[_Place]]:
        """
        What gets the value of an expression: variables, or the calls of the function
        that returns it. Nothing if it ends there, None if it may do harm. The value
        comes from a `place`, and `level` is how safe it is.
        """
        gets: list[_Place] = []
        is_item, attr, title = place.is_item, place.field, ""  # (of the dict that has it)

        def with_these(
            places: Optional[list[_Place]], by: Optional[ast.AST] = None
        ) -> Optional[list[_Place]]:
            return None if places is None else gets + [
                new._replace(
                    level=level | new.level,
                    by=new.call or (by if self._is_near(new, by) else None),
                    field=new.field or attr,
                    is_row=new.is_row or place.is_row and attr != "",
                    call=(
                        new.call if new.call or not new.names or new.scope is self._tree else place.call
                    ),
                ) for new in places
            ]

        child = node = origin
        while True:
            below, child = child, node
            node, field, scopes = self._around[child]
            self._ends[origin] = node
            if isinstance(node, _ENDS) or field in ("test", "ifs", "guard"):
                return gets
            if getattr(node, "attr", "") in ("data", "cleaned_data") and _FORM_FIELD_RE.fullmatch(_dotted(node)):
                if self._is_no_text_field(node):  # form = UploadForm(request.POST), and then form.cleaned_data["year"]
                    return gets
            if isinstance(getattr(node, "op", None), ast.Not):
                return gets
            if isinstance(getattr(node, "op", None), ast.And) and child is not node.values[-1]:
                return gets  # `a and b` is `b`, or something that is empty
            if isinstance(node, ast.BinOp) and self._leaves_out(node, child):  # REQUIRED - set(names)
                return gets
            if isinstance(node, ast.comprehension):
                loop = _Place(self._around[node][0], _variables_in(node.target))
                return with_these([loop], loop.scope) if field == "iter" else gets
            if attr and isinstance(node, ast.Attribute):
                above, where, _ = self._around[node]
                if node.attr != attr:  # another field, or a method
                    is_value = where == "func" and _TO_DICT_RE.fullmatch(node.attr)
                    if not is_value and where != "func":
                        return gets
                    if not is_value:
                        return with_these(self._given_as_self(above))
                    node = above
                attr, is_item = "", node is above
                level |= self._is_checked(node, _dotted(node))
                if level >= _OTHER or isinstance(getattr(node, "ctx", None), ast.Store):
                    return gets
            elif isinstance(node, (ast.Subscript, ast.Attribute)):
                if not isinstance(node.ctx, ast.Load):
                    places = self._places_of(node, scopes, False) if field == "slice" and not attr else ()
                    return with_these([new._replace(is_key=True) for new in places or ()])  # visits[name] = 1
                if field == "slice":
                    is_any = not attr and (_called(node.value) or _last_name(node.value)) in _NAMESPACES
                    return None if is_any else gets  # globals()[name]
                is_item = False
                above, where, _ = self._around[node]
                if where == "func":
                    method = getattr(node, "attr", "")
                    level |= self._good_group(above) if method == "group" else 0
                    if level >= _OTHER:
                        return gets
                    is_found = method == "find" and isinstance(self._around[above][0], ast.Attribute)
                    is_part = is_found or _PART_OF_IT_RE.fullmatch(method)
                    if not is_part and (_ABOUT_IT_RE.fullmatch(method) or method in _CHANGES):
                        return gets
                    is_save = method == "save" and above.args
                    if is_save or method in ("format", "format_map") or _OF_PATHS_RE.fullmatch(method):
                        is_good = _is_good_for(method, level) or self._is_stored(child)
                        return gets if is_good or self._is_good_file(above) else None
                    if method == "replace" and len(above.args) == 1:  # Path(name).replace(other)
                        return gets if level & _GOOD_PATH else None
                    node = above
                    if self._is_number(node):  # request.args.get("page", type=int)
                        return gets
                    if method in ("splitlines", "split") and not above.args:
                        level |= _GOOD_LINE
                    if method == "replace" and len(above.args) > 1:
                        old, new = map(self._text_of, above.args[:2])
                        level |= _GOOD_LINE if "\n" in (old or "") else 0
                        level |= _GOOD_PATH if old == "/" and "/" not in (new or "/") else 0
                level |= self._is_checked(node, _dotted(node))  # if data["name"] not in NAMES: return
                level |= _SAFE_NAME if self._is_last_part(node) else 0
                if level >= _OTHER:
                    return gets
            elif isinstance(node, ast.NamedExpr):
                name = node.target.id
                gets = with_these([_Place(self._scope_of(name, scopes), (name,), is_item)], node)
            elif isinstance(node, ast.Dict):
                key = node.keys[node.values.index(child)] if field == "values" else child
                if key is not None:
                    is_known = isinstance(key, (ast.Constant, ast.Attribute))
                    is_item = is_known or self._is_checked(key, _dotted(key)) == _SAFE
                    title = self._text_of(key) or ""
            elif isinstance(node, ast.Call):
                name = self._called(node)
                if attr and name in ("vars", "asdict", "astuple", "dict"):
                    attr, is_item = "", True
                    continue
                if _DECODES_RE.fullmatch(name):
                    level = 0
                cleaned = 0 if self._may_call[node] or child is node.func else self._cleans(node)
                if cleaned >= _OTHER:
                    return gets
                result = _Place(node)
                places = [result] if cleaned else self._given_to(node, child, is_item, title or attr)
                if places is None:
                    is_whole = place.is_row and attr or place.is_key and below is origin
                    is_good = is_whole or _is_good_for(name, level, self._whose(node.func))
                    return gets if is_good else None
                gets = with_these([new for new in places if new != result])
                if result not in places:
                    return gets
                is_item = name == "dict" and bool(getattr(child, "arg", None))
                level |= _SAFE_NAME if name == "basename" else cleaned
                if name == "format" and self._is_in_query(node, getattr(child, "value", child)):
                    level |= _GOOD_HOST
            elif isinstance(node, (ast.Return, ast.Yield, ast.YieldFrom)):
                places = self._returned(child, below, scopes, place.call, level, title)
                return gets if places is None and attr else with_these(places)
            elif isinstance(node, ast.Lambda) and getattr(self._around[node][0], "arg", "") == "key":
                return gets  # sorted(names, key=lambda name: name.lower())
            elif isinstance(node, ast.expr):
                if attr and isinstance(node, (ast.BinOp, ast.JoinedStr)):  # (what an object is as a text)
                    return gets
                is_item = is_item and isinstance(node, (ast.BoolOp, ast.IfExp, ast.Await, ast.Starred))
                if getattr(node, "conversion", 0) == ord("r"):  # f"{name!r}"
                    level |= _GOOD_LINE
                if isinstance(node, (ast.BinOp, ast.JoinedStr)):
                    value = below if isinstance(child, (ast.FormattedValue, ast.Tuple, ast.Dict)) else child
                    level |= _GOOD_HOST if self._is_in_query(node, value) else 0
                first = node
                while isinstance(first, ast.BinOp):
                    first = first.left
                if self._is_sql(node) or _called(first) == "Markup":  # Markup("<b>%s</b>") % name
                    return gets
                if _IN_XPATH_RE.match(self._text_of(node) or ""):
                    return gets if level & (_GOOD_WORD | _GOOD_TEXT) else None
            elif not isinstance(node, ast.keyword):
                places = self._set_to(node, child, below, scopes, is_item, place, origin)
                return gets if places is None and level else with_these(places, node)

    def _is_near(self, place: _Place, by: Optional[ast.AST]) -> bool:
        """True if a statement sets a variable of its own function, or a field."""
        return by is None or place.scope in (self._tree, self._function_of(self._around[by][2]))

    def _given_as_self(self, call: ast.Call) -> Optional[list[_Place]]:
        """What gets an object when one of its methods is called: `self` in that method."""
        methods = [f for f in self._may_call[call] if f.args.args and not _is_static(f)]
        if methods:
            return [_Place(f, (f.args.args[0].arg,), call=call) for f in methods]
        return []

    def _returned(
        self, value: ast.expr, below: ast.expr, scopes: tuple, call: Optional[ast.Call], level: int,
        title: str
    ) -> Optional[list[_Place]]:
        """What gets the value from a function: its calls, or those who open a page."""
        function = self._function_of(scopes)
        name = getattr(function, "name", "")
        makers = {_name_of(d) for d in getattr(function, "decorator_list", ())}
        is_by_this = call is not None and (function in self._may_call[call] or _called(call) == name)
        calls = [call] if is_by_this else self._calls.get(function)
        if calls and makers.isdisjoint(_ROUTES):
            return [*map(_Place, calls)]
        if name in _SAYS or level & _GOOD_TEXT or level and makers.isdisjoint(_ROUTES):
            return []
        if makers and _is_property(function):
            return [_Place(self._tree, (f".{name}",))]
        parts = getattr(value, "elts", ()) if isinstance(value, ast.Tuple) else ()
        if below in parts[1:] and title:  # `return "", 302, {"Location": url}`
            return None if _HEADERS_RE.fullmatch(title) else []
        is_wsgi = isinstance(function, _FUNCTIONS) and "start_response" in _parameters_of(function)
        if is_wsgi and self._is_html:
            return None
        routes = [d for d in getattr(function, "decorator_list", ()) if _name_of(d) in _ROUTES]
        if routes and self._is_fastapi and not any(
            k.arg == "response_class" and "HTML" in _last_name(k.value) for d in routes for k in getattr(d, "keywords", ())
        ):
            return []  # (it makes JSON of it)
        kinds = [v for part in parts[1:] for v in getattr(part, "values", ())]
        is_plain = any(re.search("json|plain|csv", self._text_of(kind) or "") for kind in kinds)
        value = below if parts else value
        is_page = not makers.isdisjoint(_ROUTES) or _HTML_TAG_RE.search(self._text_of(value) or "")
        return [] if is_plain or not is_page or self._is_json(value) else None

    def _set_to(
        self, node: ast.AST, value: ast.expr, below: ast.expr, scopes: tuple, is_item: bool, place: _Place,
        origin: ast.expr
    ) -> Optional[list[_Place]]:
        """The variables and the fields that a statement sets to the value."""
        targets = getattr(node, "targets", None) or [getattr(node, "target", None)]
        if isinstance(node, _MATCH):
            patterns = [part for case in node.cases for part in ast.walk(case.pattern)]
            patterns = [part for part in patterns if not isinstance(part, ast.expr)]
            names = [name for part in patterns for name, _ in _names_at(part)]
            return [_Place(self._scope_of(name, scopes), (name,)) for name in names]
        if not isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign, *_LOOPS)):
            return None
        places = []
        for target in targets:
            if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
                is_each = isinstance(node, ast.Assign) and len(target.elts) == len(value.elts)
                target = target.elts[value.elts.index(below)] if is_each and below in value.elts else target
            found: list[_Place] = []
            for part in _parts_in(target):  # self.command, self.argument = line.split()
                is_harmful = self._does_harm_in(part, value)
                if is_harmful:
                    return None
                if is_harmful is not None:
                    continue
                new = self._places_of(part, scopes, is_item, place.call)
                if new is None and not _HARMFUL_WORDS.isdisjoint(_words_in(_dotted(part))):
                    return None  # job.command = name  (but not `g.lang = name`)
                found += new or ()
            is_text = isinstance(value, (ast.BinOp, ast.JoinedStr))
            is_new = is_text or place.by is not origin and _dotted(target) != _dotted(origin)
            is_read = any(
                new.is_row or use is not origin for new in found for use in self._reads(new) or [origin]
            )
            if found and is_new and not is_read and not isinstance(node, _LOOPS):
                if not _HARMFUL_WORDS.isdisjoint(_words_in(found[0].names[0])):
                    return None  # url = "http://" + host  (what follows may be missing)
            places += found
        return places

    def _does_harm_in(self, target: ast.expr, value: ast.expr) -> Optional[bool]:
        """
        True for `response.headers["Location"]`, False for `response.headers["X-Name"]` and
        for `msg["Subject"]` of an e-mail, None if it depends on what is done with it.
        """
        owner, field = getattr(target, "value", None), getattr(target, "attr", "")
        made_by, name = self._made_by(owner), _last_name(owner)
        title = self._text_of(getattr(target, "slice", None))
        if any(map(_MESSAGES_RE.fullmatch, made_by)):
            return field == "html"
        is_page = _HTML_TAG_RE.search(self._text_of(value) or "") is not None
        if field == "html" or any(n.endswith("esponse") for n in made_by) and field:  # resp.data = html
            return is_page
        if title is not None and (name == "headers" or any(n.endswith("esponse") for n in made_by)):
            return _HEADERS_RE.fullmatch(title) is not None
        return _SYSTEM_RE.fullmatch(title) is not None if title is not None and name == "environ" else None

    def _places_of(
        self, target: ast.expr, scopes: tuple, is_item: bool, call: Optional[ast.Call] = None
    ) -> Optional[list[_Place]]:
        """
        What has a value after `target = value`, None if nobody knows who reads it.
        The function that has the statement got the value by a `call`, if that is known.
        """
        name = _dotted(target)
        owner = target
        while isinstance(owner, ast.Subscript):  # `params["name"] = name`
            is_item, owner = isinstance(owner.slice, ast.Constant) or self._is_known(owner.slice), owner.value
        if isinstance(target, ast.Subscript) and _last_name(owner) == "session":
            return [_Place(self._tree, (f"session[{name.partition('[')[2]}",))]
        if isinstance(owner, ast.Attribute):
            return self._places_of_field(owner, name, scopes, is_item, call)
        names = _variables_in(owner)
        if not names or isinstance(scopes[-1], ast.ClassDef):
            return None
        scope = self._scope_of(names[0], scopes)
        if owner is not target and (scope, names[0]) not in self._values:  # a dict of the module
            scope = self._tree
        if (scope, names[0]) not in self._values:
            return None
        others = self._same(owner)[1:] if owner is not target else ()  # (`params` may be another name of it)
        return [_Place(scope, names, is_item)] + [self._place_of(other, is_item) for other in others]

    def _places_of_field(
        self, field: ast.Attribute, name: str, scopes: tuple, is_item: bool, call: Optional[ast.Call]
    ) -> Optional[list[_Place]]:
        """The same for `job.command = value`: the object has it, wherever it goes."""
        owner = field.value
        if _last_name(owner) in ("self", "cls") or _dotted(owner) in self._classes:
            function = self._function_of(scopes)
            calls = self._calls.get(function, ()) if getattr(function, "name", "") == "__init__" else ()
            made = [_Place(c, (), field=field.attr) for c in calls if call in (None, c)]
            return [_Place(self._tree, (f".{field.attr}",), is_item), *made]
        if not isinstance(owner, (ast.Name, ast.Attribute)) or not _dotted(owner):
            return [_Place(self._tree, (name,))] if self._read.get((self._tree, name)) else []
        is_row = self._is_row(owner)
        found = [
            self._place_of(one, is_item)._replace(field=field.attr, is_row=is_row)
            for one in self._same(owner)
        ]
        is_known = is_row or any(use is not owner for place in found for use in self._reads(place))
        return found if is_known else None

    def _place_of(self, variable: ast.expr, is_item: bool) -> _Place:
        """The place of `job`, `self.job` and `request.user`."""
        if isinstance(variable, ast.Name):
            return _Place(self._variable(variable)[0] or self._tree, (variable.id,), is_item)
        is_own = _last_name(variable.value) in ("self", "cls")
        return _Place(self._tree, (f".{variable.attr}" if is_own else _dotted(variable),), is_item)

    def _same(self, variable: ast.expr) -> list[ast.expr]:
        """A variable, and what it is another name of: the list that a function gets, or `self.items`."""
        found = [variable]
        for one in found:
            values = [v for v in self._values_of(one) if isinstance(v, (ast.Name, ast.Attribute))]
            found += [v for v in values if _dotted(v) and v not in found]
            if len(found) > 20:
                break
        return found

    def _given_to(
        self, call: ast.Call, argument: ast.AST, is_item: bool, title: str
    ) -> Optional[list[_Place]]:
        """
        What gets an argument of a call: also the call itself, if its result has the
        value. `title` is the key that has the value in the argument, if this is a dict.
        """
        if argument is call.func:
            return None
        functions = self._may_call[call] or self._may_mean(call)
        names = [_given(function, call).get(argument) for function in functions]
        places = [_Place(f, (n,), is_item, call) for f, n in zip(functions, names) if n]
        if self._may_call[call]:
            return places if all(names) else None
        others = self._judged(call, argument, is_item, title)
        if others is None:
            return places if places and all(names) else None
        return others + places

    def _judged(self, call: ast.Call, argument: ast.AST, is_item: bool, title: str) -> Optional[list[_Place]]:
        """The same for a function that is not in the file, by its name."""
        name, owner = self._called(call), _object_of(call)
        result = [_Place(call)]
        key = argument.arg if isinstance(argument, ast.keyword) else ""  # (None for `**values`)
        value = argument.value if isinstance(argument, (ast.keyword, ast.Starred)) else argument
        before = call.args[:call.args.index(argument)] if argument in call.args else call.args
        whose = self._whose(call.func)
        is_header = whose == "headers" and name in ("set", "add", "add_header", "setdefault")
        is_header = is_header or name == "__setitem__" and re.search("(?i)resp|headers", whose) is not None
        if is_header or name in ("set_header", "send_header"):  # response.headers.set("Location", url)
            first = self._text_of(call.args[0]) if before else None
            return None if first is None or _HEADERS_RE.fullmatch(first) else []
        if whose == "messages" and before and re.fullmatch("success|info|warning|error|debug|add_\\w+", name):
            return []
        if self._looks_for(name, owner) and argument in call.args and not isinstance(value, ast.Dict):
            return result if name == "pop" and before else []
        if name == "get" and len(before) == 1 and argument in call.args:  # data.get("name", name)
            return result
        if name == "setattr" and len(before) == 2:  # setattr(user, "name", name)
            field = self._text_of(before[1])
            if self._is_row(before[0]) and (field or self._is_known(before[1])):
                return []
            target = ast.Attribute(before[0], field or "?", ast.Store())
            return self._places_of(target, self._around[call][2], False) if field else None
        if _called(owner) in ("Key", "Attr"):  # table.query(KeyConditionExpression=Key("name").eq(name))
            return []
        if name == "query" and key and not _QUERY_RE.fullmatch(key):  # collection.query(query_texts=[text])
            return []
        if name == "decode" and whose == "jwt" and not before and len(call.args) + len(call.keywords) > 1:
            return [] if "False" not in ast.unparse(call) else None  # (it is signed)
        if name == "format" and _IN_XPATH_RE.match(self._text_of(call) or ""):
            return None
        if name == "xpath" and key:  # root.xpath("//user[@name=$name]", name=name)
            return []
        if name in ("heappush", "insort"):
            return self._into(before[0], call, is_item) if before else []
        if name == "parse" and whose in ("parser", "dateparser", "phonenumbers", "version"):
            return []
        if name == "__init__" and _called(owner) == "super" or name == "Thread" and key == "args":
            targets = [_last_name(k.value) for k in call.keywords if k.arg == "target"]
            found = [f for target in targets for f in self._functions.get(target, ())]
            places = [_Place(f, (n,), is_item) for f in found for n in _parameters_of(f)]
            return places if found or not key else None
        reads_file = any(map(_READS_FILE_RE.fullmatch, (name, f"{whose}.{name}")))
        if reads_file and self._is_upload(value):
            return []
        if _READS_DATA_RE.fullmatch(f"{whose}.{name}"):
            return result
        if name == "save" and before and argument in call.args and not _NO_COPY_RE.fullmatch(whose):
            return []  # default_storage.save(name, file): it's up to the name
        if name == "send_file" and self._made_by(value) & {"BytesIO", "StringIO"} and (
            self._is_plain(call) or any(k.arg == "as_attachment" for k in call.keywords)
        ):
            return []
        is_sent = name in ("write", "finish") and whose in ("wfile", "self", "response")
        if is_sent and (self._is_json_only or whose == "self" and self._is_json(value) or self._is_plain(call)):
            return []  # (Tornado makes JSON of a dictionary)
        if _MAILS_RE.fullmatch(name):
            texts = [key, *map(self._text_of, [*call.args[1:], *(k.value for k in call.keywords)])]
            return None if any(text and text.startswith("html") for text in texts) else []
        if name == "sendmail" and _called(value) in ("as_string", "as_bytes"):
            return []
        if name == "sendmail" and re.match(r"(?:[\w-]+:.*\n)*[\w-]+: .*\?", self._text_of(value) or ""):
            return None  # `"Subject: " + subject + ..` may get more headers
        if name in _WRITES and self._is_data_file(call, name, owner):
            return []
        if _LOGGED_RE.fullmatch(name) and _LOGS_RE.fullmatch(whose):
            is_quoted = "%r" in (self._text_of(before[0] if before else value) or "") or any(
                isinstance(v, (ast.Tuple, ast.List, ast.Dict)) for v in self._values_of(value)
            )
            return [] if is_item or is_quoted or self._is_typed else None  # (`\\n` in what is quoted)
        if _READS_XML_RE.fullmatch(name) and _XML_RE.fullmatch(whose):
            return result if self._is_xml_safe else None
        if _SHOWS_RE.fullmatch(name) or name == "write" and whose in ("stdout", "stderr"):
            files = [_last_name(k.value) for k in call.keywords if name == "print" and k.arg == "file"]
            is_seen = not self._is_page or files == ["stderr"] or name not in ("print", "write")
            return [] if is_seen and {*files} <= {"stdout", "stderr"} else None
        is_ours = name == "reverse" and not re.search("django|rest_framework|url|resolve", self._imported.get(name, "url"))
        if name in _NAMED_PAGES and argument in call.args[:1] and not is_ours:  # url_for(name): only a page of the site
            return []
        if whose == "validators":  # validators.url(address): it only tells if it is one
            return []
        if name in _PAGES and any(self._text_of(a) or _dotted(a)[-3:].isupper() for a in before):
            return None if any(_NO_ESCAPE_RE.search(self._text_of(a) or "") for a in before) else []
        is_below = name in ("send_from_directory", "safe_join") and before
        if is_below or name in ("send_static_file", "static_file") and key != "root":
            return []  # (it stays in the folder)
        if name == "getattr" and before and re.match(r"\w\w+(?:\?|%s|%\(\w+\)s|\{\w*\})", self._text_of(value) or ""):
            return []  # getattr(self, f"do_{name}")
        asks_site = _ASKS_SITE_RE.fullmatch(name) and (whose == "session" or _SITES_RE.fullmatch(_dotted(owner)))
        opens = asks_site or _OPENS_RE.fullmatch(name) or whose == "webbrowser"
        opens = opens or self._is_known_there and _need_of(name, whose) == _GOOD_HOST
        if opens and argument is _address_in(call) and self._begins_well(value):
            return None if asks_site and not self._is_known_there else []  # (`../` leads to its other pages)
        if name == "render" and (key or isinstance(value, ast.Dict)):  # env.get_template("a.html").render(..)
            made_by = {_called(v) for v in [owner, *self._values_of(owner)] if v}
            if made_by & {"get_template", "select_template", "from_string"}:
                return []
        is_text = key == "text" and not any("type" in (k.arg or "") for k in call.keywords)  # (aiohttp)
        if isinstance(self._around[call][0], ast.Raise) and _ERROR_RE.fullmatch(name):
            return self._caught(name) if key not in _ANSWERS or is_text else None
        if name == "Response" and self._imported.get(name, "").startswith("rest_framework"):
            return []
        if name.endswith("esponse") or name == "response_class":
            if key == "headers" or name == "make_response" and len(before) > 1:
                return None if not title or _HEADERS_RE.fullmatch(title) else []
            if key in ("status", "status_code") or is_text or self._is_json(value) or self._is_plain(call):
                return []
        shell = [getattr(k.value, "value", True) for k in call.keywords if k.arg == "shell"]
        is_program = whose in ("subprocess", "asyncio", "sp") or name in ("check_output", "Popen")
        if _STARTS_RE.fullmatch(name) and is_program and not any(shell) and key != "executable":
            words = self._words_of(before[0] if before else value)
            if words and words[0] and not _starts_shell(words):
                return []
        if name in ("map", "filter") and owner is None:
            return self._mapped(call, argument)
        is_model = name == "search" and re.fullmatch(r"[A-Z][a-z]\w*", whose) is not None  # Post.search(words)
        if name in ("match", "search", "fullmatch", "findall", "finditer", "sub", "split") and not (is_item or is_model):
            is_text = before or key == "string" if whose == "re" else name != "search" or (
                self._is_regex(owner)
            )
            return result if is_text else None  # not re.match(name, text), nor connection.search(name)
        if name == "get" and len(before) < 2 and owner is not None:
            if self._is_table(owner) or self._is_built(owner):
                return result if before else []
        if name == "format" and _called(owner) == "Markup":  # Markup("<b>{}</b>").format(name)
            return []
        if _is_check(name):
            return result
        if _SAME_VALUE_RE.fullmatch(name) and not _NO_COPY_RE.fullmatch(whose):
            return None if name == "replace" and len(call.args) == 1 else result  # Path("a").replace(name)
        if whose == "func" or name in ("load", "model_validate", "parse_obj") and self._is_schema(owner):
            return result
        kinds = [_last_name(v) for v in self._values_of(call.func) if v]
        if kinds and all(_MEASURES_RE.fullmatch(k) or _SAME_VALUE_RE.fullmatch(k) for k in kinds):
            return result  # `def ask(text, convert): return convert(input(text))`, with `ask("Age: ", int)`
        record = self._record(name, call, argument)
        if record is not None:
            return record
        return self._in_database(call, name, owner, key, value, before, is_item, title)

    def _in_database(
        self, call: ast.Call, name: str, owner: Optional[ast.expr], key: Optional[str], value: ast.expr,
        before: list, is_item: bool, title: str
    ) -> Optional[list[_Place]]:
        """The same for a call that may give the value to a database, or to a list."""
        others = [k.value for k in call.keywords if k.value is not value]
        if any(map(self._is_sql, [*before, *others, value] + [owner] * (owner is not None))):
            return []
        whose = ast.unparse(owner) if owner is not None else ""
        is_column = _COLUMN_RE.fullmatch(name) and (name != "get_page" or "pag" in whose.lower())
        if key in _VALUES_KEYS or is_column or whose.endswith("cache"):
            return []
        if any(v and "redis" in ast.unparse(v).lower() for v in self._values_of(owner)):
            return []
        is_query = _ASKS_WITH_RE.fullmatch(name) and (owner is not None or name.startswith(("Raw", "read_")))
        if is_query and not _NO_DATABASE_RE.search(whose):
            is_known = before and isinstance(self._text_of(before[0]), str) and name != "callproc"
            return [] if (before or key) and not is_known else None
        is_graph = name == "execute_query" or name == "run" and _GRAPHS_RE.fullmatch(_last_name(owner)) is not None
        if is_graph and owner is not None and (before or key):  # session.run(query, name=name)
            return []
        is_apart = bool(key) or is_item and not name.startswith("find")
        if name in _MAKES_ROWS and _ORM_OWNER_RE.fullmatch(whose) and key:
            return [_Place(call, field=key, is_row=True)]  # Document.objects.create(name=name)
        if _ORM_RE.fullmatch(name) and is_apart or name == "search" and is_item:
            return []
        if name in ("get", "create", "update") and _ORM_OWNER_RE.fullmatch(whose) and is_apart:
            return []
        if name in ("get", "get_or_404") and re.search(r"\bquery$", whose):
            return []
        if name == "create" and key not in (None, "", "command") and self._is_django and "." in whose:
            return []  # post.comments.create(text=text)
        if name in ("get", "get_or_404") and before and re.match("[A-Z][a-z]", _last_name(before[0])):
            return []  # session.get(User, name)
        address = _address_in(call) if key in _WITH_ADDRESS else None
        address = getattr(address, "value", address) if isinstance(address, ast.keyword) else address
        if address is not None and (self._text_of(address) or self._is_known(address)):
            return []  # requests.post(URL, json=..)
        if name[:1].isupper() and self._is_saved(call):
            return [_Place(call, field=key, is_row=True)] if key else []
        if name == "add" and self._is_django and "." in whose:  # post.tags.add(tag)
            return []
        is_added = name in _ADDS or name in ("put", "put_nowait")
        places = self._into(owner, call, is_item) if is_added and owner is not None else None
        return self._by_name(call, name, key, value, title) if places is None else places

    def _by_name(
        self, call: ast.Call, name: str, key: Optional[str], value: ast.expr, title: str
    ) -> Optional[list[_Place]]:
        """The same for a function that the file says nothing about, by its name."""
        whose = self._whose(call.func)
        if _CHECKED_DATA_RE.fullmatch(name):  # ImportForm(request.POST)
            return [_Place(call, level=_GOOD_TEXT)]
        is_question = name in ("query", "aquery", "search") and _ASKS_INDEX_RE.fullmatch(whose)
        is_question = is_question or name == "search" and re.fullmatch(r"[A-Z][a-z]\w*", whose)
        if is_question or name in ("run", "arun", "call") and _TALKS_TO_RE.fullmatch(whose):  # agent.run(question)
            return [_Place(call, level=_GOOD_TEXT)]
        words, need = _words_in(name) | _words_in(title) | {key}, _need_of(name, whose)
        is_shown = call.args and value is not call.args[0] and not _KEEPS_PAGE_RE.fullmatch(name)
        if is_shown and _TEMPLATE_FILE_RE.fullmatch(self._text_of(call.args[0]) or ""):
            words, need = words - {"template", "html", "markup"}, need & ~_GOOD_TEXT  # self.show_page("users.html", name=name)
        if _MAKES_NAME_RE.fullmatch(name) and not need:  # get_repo_path(name)
            words -= _FILE_WORDS
        if self._is_upload(value):  # handle_uploaded_file(request.FILES["file"])
            words, need = words - _FILE_WORDS, need & ~_GOOD_PATH
        is_harmful = need or _NO_COPY_RE.fullmatch(whose)
        is_harmful = is_harmful or re.fullmatch("(?:unsafe_|full_)?load(?:_all)?", name)
        is_open = key is None and (name[:1].isupper() or name in _MAKES_ROWS)  # User(**data)
        words = {*words} if _CLEANS_WORDS.isdisjoint(words) else set()  # sanitise_filename_slashes(name)
        if is_harmful or is_open or not _HARMFUL_WORDS.isdisjoint(words):
            return None
        return [_Place(call, level=_GOOD_TEXT)]  # (it is seldom a page)

    def _caught(self, error: str) -> list[_Place]:
        """The variables that have an exception where the file handles it: `except ValueError as e`."""
        names, todo = {"Exception", "BaseException"}, [error]
        for name in todo:
            names.add(name)
            names.update(kind.__name__ for kind in getattr(getattr(builtins, name, None), "__mro__", ()))
            bases = self._classes[name].bases if name in self._classes else ()
            todo += (base for base in map(_last_name, bases) if base not in names)
        return [place for kinds, place in self._handlers if kinds & names]

    def _into(self, items: ast.expr, call: ast.Call, is_item: bool) -> Optional[list[_Place]]:
        """The list that gets one more item."""
        places = self._places_of(ast.Subscript(items, ast.Constant(None)), self._around[call][2], is_item)
        is_read = places and any(map(self._reads, places))
        return [place._replace(is_item=is_item) for place in places] if is_read else None

    def _record(self, name: str, call: ast.Call, argument: ast.AST) -> Optional[list[_Place]]:
        """The same for a tuple with names, or an object that only has fields."""
        node = self._classes.get(name)
        if node is None:
            is_tuple = any(_called(v) == "namedtuple" for v in self._values_of(call.func))
            return [_Place(call)] if is_tuple else None
        if any(re.search("Enum$|Choices$", _last_name(base)) for base in node.bases):  # Color(name)
            return []  # (another name raises an error)
        given = self._fields_given(call)
        if isinstance(argument, ast.keyword) and argument.arg is None and given:  # Order(**data)
            fields = [part.target.id for part in node.body if isinstance(part, ast.AnnAssign)]
            return [*(_Place(call, field=field) for field in fields), _Place(call)]
        return [_Place(call, field=given[argument])] if argument in given else None

    def _fields_given(self, call: ast.Call) -> dict[ast.AST, str]:
        """The fields that get the arguments, if a class only has fields: `Order(name, size=1)`."""
        fields = self._fields_of(self._classes.get(_called(call)))
        named = {keyword: keyword.arg for keyword in call.keywords if keyword.arg in (None, *fields)}
        return {**dict(zip(call.args, fields)), **named} if fields else {}

    def _field_defaults(self, node: ast.Attribute) -> list[ast.expr]:
        """What the class of an object says that a field is: `size: int = 1` for `box.size`."""
        scopes = self._around[node][2] if _dotted(node.value) == "self" else ()
        classes = [scope for scope in scopes if isinstance(scope, ast.ClassDef)]
        classes += [self._classes[name] for name in self._classes_of(node.value) if name in self._classes]
        rows = [row for one in classes for row in one.body if isinstance(row, (ast.Assign, ast.AnnAssign))]
        return [row.value for row in rows if row.value and node.attr in map(_dotted, _targets_of(row))]

    def _fields_of(self, node: Optional[ast.ClassDef]) -> list[str]:
        """The fields of a class that has nothing else: `name` and `size` for `name: str`, `size: int = 1`."""
        if node is None or f"{node.name}.__init__" in self._functions:
            return []
        makers, bases = {*map(_name_of, node.decorator_list)}, {*map(_last_name, node.bases)}
        if not makers & {"dataclass", "define", "frozen", "s"}:
            if not bases & {"NamedTuple", "BaseModel", "TypedDict", "Struct"}:
                return []
        return [_dotted(part.target) for part in node.body if isinstance(part, ast.AnnAssign)]

    def _is_record_field(self, node: ast.expr) -> bool:
        """True for `self.name` in such a class."""
        around = [scope for scope in self._around[node][2] if isinstance(scope, ast.ClassDef)]
        return bool(around) and _last_name(node) in self._fields_of(around[-1])

    def _mapped(self, call: ast.Call, argument: ast.AST) -> Optional[list[_Place]]:
        """The same for map() and filter(), which give the value to a function."""
        function = call.args[0] if call.args else None
        if argument is function:
            return [_Place(call)]
        if isinstance(function, ast.Lambda):
            return [_Place(function, tuple(arg.arg for arg in function.args.args)), _Place(call)]
        name = _last_name(function)
        found = self._functions.get(f"self.{name}" if isinstance(function, ast.Attribute) else name, ())
        if found:  # map(self.check, hosts)
            first = [(f, tuple(_parameters_of(f)[:1])) for f in found]
            return [_Place(f, names) for f, names in first if names] + [_Place(call)]
        is_known = isinstance(function, ast.Constant) or _is_check(name) or self._cleans(call) or any(
            known.fullmatch(name) for known in (_MEASURES_RE, _SAME_VALUE_RE, _PART_OF_IT_RE)
        )
        return [_Place(call)] if is_known else None

    def _functions_of(self, call: ast.Call) -> list[ast.AST]:
        """The functions of the file that a call may mean, none if it may be another one."""
        around = next((s for s in reversed(self._around[call][2]) if isinstance(s, ast.ClassDef)), None)
        if isinstance(call.func, ast.Name):
            if around and call.func.id == "cls":
                return self._methods_of(around.name, "__init__")
            meant = self._meant_by(call.func) or []
            return [
                f for node in meant
                for f in ([node] if isinstance(node, _FUNCTIONS) else self._methods_of(node.name, "__init__"))
            ]
        if isinstance(call.func, ast.Subscript):  # {"1": add, "2": show}[choice](name)
            tables = [v for v in self._values_of(call.func.value) if isinstance(v, ast.Dict)]
            names = [_dotted(value) for table in tables for value in table.values]
            found = [self._functions.get(name, [None])[0] for name in names]
            return found if found and None not in found else []
        owner, method = _object_of(call), getattr(call.func, "attr", "")
        if f"self.{method}" not in self._functions:
            return []
        if around and _called(owner) == "super":
            return [f for base in around.bases for f in self._methods_of(_last_name(base), method)]
        if isinstance(owner, ast.Name) and owner.id in ("self", "cls"):
            return self._methods_of(around.name, method) if around else self._functions[f"self.{method}"]
        return [f for name in sorted(self._classes_of(owner)) for f in self._methods_of(name, method)]

    def _methods_of(self, name: str, method: str) -> list[ast.AST]:
        """A method of the objects of a class: also of its bases, and of the classes made from it."""
        found, todo = [], [name]
        for one in todo:
            own = self._functions.get(f"{one}.{method}", ())
            found += own
            bases = [_last_name(base) for base in self._classes[one].bases] if one in self._classes else ()
            todo += [base for base in bases if base not in todo] if not own else ()
        if any(one not in self._classes and one not in ("object", "ABC", "") for one in todo) and not found:
            return []  # (it comes from another file)
        made = [node.name for node in self._classes.values() if name in map(_last_name, node.bases)]
        others = [f for one in made for f in self._functions.get(f"{one}.{method}", ())]
        return found + [function for function in others if function not in found]

    def _may_mean(self, call: ast.Call) -> list[ast.AST]:
        """The methods of the file with the name of one that is called on something unknown."""
        owner, method = _object_of(call), getattr(call.func, "attr", "")
        methods = self._functions.get(f"self.{method}", ()) if owner is not None else ()
        first = re.match(r"\w*", _dotted(owner) or _called(owner)).group(0)
        is_other = first in ("", "request", "session", "super", *self._imported)
        is_other = is_other or _dotted(owner) in ("self", "cls")
        if not methods or is_other or self._is_built(owner):
            return []
        here = self._function_of(self._around[call][2])
        return [] if here in methods or self._is_table(owner) else [*methods]

    def _meant_by(self, name: ast.expr) -> Optional[list[ast.AST]]:
        """The functions and classes of the file that a name may stand for, None if it may be another one."""
        key = "meant by", *self._variable(name)
        if key not in self._known:
            self._known[key] = None  # (it may be set to itself)
            defined, values = self._defined.get(key[1:], []), self._values.get(key[1:], [])
            values = [value for value in values if not _is_none(value)]
            others = [self._meant_by(v) for v in values if isinstance(v, ast.Name)]
            if len(defined) + len(others) == len(values) and None not in others:
                self._known[key] = [*defined, *(node for nodes in others for node in nodes)] or None
        return self._known[key]

    def _classes_of(self, node: Optional[ast.expr]) -> set[str]:
        """The classes of the file that something is an object of, or that a name stands for."""
        key = "classes of", *(self._variable(node) if _dotted(node) else (node,))
        if key not in self._known:
            self._known[key] = set()  # (it may be set to itself)
            meant = [self._meant_by(node)] if isinstance(node, ast.Name) else []
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                meant = [self._meant_by(node.func)]
            names = {n.name for nodes in meant for n in nodes or () if isinstance(n, ast.ClassDef)}
            values = [value for value in self._values_of(node) if not _is_none(value)]
            if isinstance(node, (ast.IfExp, ast.BoolOp)):  # Page() if name else None
                parts = [node.body, node.orelse] if isinstance(node, ast.IfExp) else node.values
                values = [part for part in parts if not _is_none(part)]
            if not names and values and None not in values:
                found = [self._classes_of(value) for value in values]
                names = {name for one in found for name in one} if all(found) else set()
            kind = self._kinds.get(key[1:])
            if not names and kind is not None:  # def start(job: Job)
                words = {_last_name(n) or getattr(n, "value", "") for n in ast.walk(kind)}
                names = {word for word in words if isinstance(word, str)} & self._classes.keys()
            self._known[key] = names
        return self._known[key]

    # --- What the code makes sure of ---

    def _is_checked(self, node: ast.AST, name: str, by: Optional[ast.AST] = None) -> int:
        """
        How safe a variable is there: _SAFE below `if name not in NAMES: return` and in
        `if name in NAMES:`, _SAFE_NAME below `if "/" in name: return`, _OTHER below
        `name = row[0]`, if it is not what gave the value (`by`), or 0.
        """
        self._look_for_changes(name)
        path, level = [], 0
        while name and not isinstance(node, (*_FUNCTIONS, ast.ClassDef, ast.Module)):
            key = "checked", node, name, by
            if key in self._known:
                level = self._known[key]
                break
            self._known[key] = 0  # (a loop in a loop may ask the same again)
            known = self._is_checked_in(node, name, by)
            path.append((key, known))
            if known & _NEW or known & _SAFE == _SAFE:
                break
            node = self._around[node][0]
        for key, known in reversed(path):  # (long chains of `elif` ask for the same ones)
            level |= known & _SAFE
            self._known[key] = level
        return level

    def _is_checked_in(self, node: ast.AST, name: str, by: Optional[ast.AST]) -> int:
        """
        The same, as far as the statement or the block around a node tells. With _NEW if
        the variable may have a new value there: what was known before says nothing about it.
        """
        above, field, _ = self._around[node]
        known = 0
        events = self._events.get((above, field, name), ())
        for i in range(bisect_left(events, (self._order.get(node, 0),)) - 1, -1, -1):
            told = self._told_by(events[i][1], name, by)
            known |= told or 0
            if known & _NEW or known & _OTHER == _OTHER:
                return known
        tests: list[ast.expr] = []
        is_true = field != "orelse"
        if isinstance(above, (ast.If, ast.While, ast.IfExp)) and field != "test":
            tests = [above.test]
        elif isinstance(above, ast.BoolOp):
            tests, is_true = above.values[:above.values.index(node)], isinstance(above.op, ast.And)
        elif isinstance(above, _COMPREHENSIONS) and field != "generators":
            tests = [test for loop in above.generators for test in loop.ifs]
        elif field == "body" and _is_told(getattr(above, "pattern", None)):  # case "start" | "stop":
            known |= _SAFE if self._is_it(self._around[above][0].subject, name) else 0
        known = reduce(or_, (self._tells(test, name, is_true) for test in tests), known)
        if field != "test" and isinstance(above, (ast.If, ast.While)):
            known |= self._after_calls(above, name) or 0
            if known & _NEW:
                return known
        others: list = []
        if isinstance(above, _LOOPS) and field != "iter":  # (for the next round)
            others = above.body
        elif isinstance(above, _TRIES) and field == "orelse":  # (all of the body was run)
            told = self._told_by_all(above.body, name, by)
            known |= told or 0
        elif isinstance(above, _TRIES) and field in ("handlers", "finalbody"):
            others = above.body
            if field == "finalbody":
                others = [*others, *above.orelse, *(part for h in above.handlers for part in h.body)]
        if any((self._told_by(part, name, by) or 0) & _NEW for part in others):
            return known | _NEW
        for value in _set_by_head(above, field, name):
            is_by = by in (above, self._around.get(value, (None,))[0])  # if (path := FOLDER + name):
            is_other = by is not None and not is_by and not self._may_have(value, name)
            return known | _NEW | (_OTHER if is_other else 0)
        return known

    def _told_by(self, node: ast.stmt, name: str, by: Optional[ast.AST]) -> Optional[int]:
        """What a statement tells about a value of the variable that comes from `by`, see _after()."""
        if node is by:
            return _NEW
        is_around = by is not None and node in self._all_around(by)
        if is_around and self._statement_of(by) is not node:
            return self._told_in(node, name, by)
        told = self._after(node, name)
        if told is not None and told & _SAFE == _OTHER and (by is None or is_around):
            return _NEW
        if by is not None and _sets(node, name) and not is_around:
            return _NEW | _OTHER  # (if it has the same value still, it comes from this statement)
        return told

    def _told_in(self, node: ast.stmt, name: str, by: ast.AST) -> int:
        """The same for a statement with `by` in one of its blocks: what is known when it is left."""
        def after(block: Iterable[ast.stmt], level: int) -> int:
            for later in block:
                told = self._told_by(later, name, by) or 0
                level = told & _SAFE | (0 if told & _NEW else level)
                if level >= _OTHER:
                    break
            return level

        level, part = 0, self._statement_of(by)
        while part is not node:
            above, field, _ = self._around[part]
            is_last = not isinstance(part, ast.stmt) or getattr(above, field)[-1] is part
            if not is_last:
                events, last = self._events.get((above, field, name), ()), getattr(above, field)[-1]
                level = after((e[1] for e in events[bisect_left(events, (self._order[part] + 1,)):]), level)
                level = _SAFE if isinstance(last, _LEAVES) else level
            if isinstance(above, _LOOPS) and field == "body":
                level = self._is_checked_after(above, name, by, level)
            elif isinstance(above, _TRIES):
                if field == "body":
                    level = after(above.orelse, level)
                    # (the statements below it may raise an exception before they check it)
                    level = reduce(and_, (after(h.body, 0) for h in above.handlers if not is_last), level)
                level = after(above.finalbody, level)
            elif isinstance(above, (ast.With, ast.AsyncWith)) and not is_last:
                is_quiet = any(_called(item.context_expr) == "suppress" for item in above.items)
                level = 0 if is_quiet else level
            part = above
        return _NEW | level

    def _told_by_all(self, block: list[ast.stmt], name: str, by: Optional[ast.AST]) -> Optional[int]:
        known = (self._told_by(node, name, by) for node in reversed(block))
        return next((answer for answer in known if answer is not None), None)

    def _statement_of(self, node: ast.AST) -> ast.AST:
        while node not in self._around:  # (`pair()[0]` for `a, b = pair()` is made up)
            node = node.value
        while not isinstance(node, (ast.stmt, ast.Module)):
            node = self._around[node][0]
        return node

    def rows_about(self, row: int) -> set[int]:
        """
        The rows that tell what the statement in a row is for: its own, those that use
        what it sets, and the first ones of the function and the class that it is in,
        with their descriptions.
        """
        there = [node for node in self._order if node.lineno <= row <= node.end_lineno]
        if not there:
            return {row}
        statement = max(there, key=lambda node: (node.lineno, self._order[node]))
        first = [statement, *(s for s in self._around[statement][2] if not isinstance(s, ast.Module))]
        rows = {n for node in first for n in range(*_head_of(node))} | {row}
        sets = [node for node in ast.walk(statement) if isinstance(node, (ast.Name, ast.Attribute))]
        for node in sets:
            if isinstance(node.ctx, ast.Store):
                rows.update(use.lineno for use in self._read.get(self._variable(node), ()))
        for call in self._calls.get(self._function_of(self._around[statement][2]), ()):
            rows.add(call.lineno)  # password = generate(12)
        return rows

    def _all_around(self, node: ast.AST) -> set[ast.AST]:
        """The statements and expressions that a node is in."""
        key = "around", node
        if key not in self._known:
            found = self._known[key] = {node}
            while not isinstance(node, (*_FUNCTIONS, ast.ClassDef, ast.Module)):
                node = self._around[node][0]
                found.add(node)
        return self._known[key]

    def _after(self, node: ast.stmt, name: str) -> Optional[int]:
        """
        What is known of a variable after a statement: how safe it is, _SAFE also if
        nothing follows, with _NEW if it may have a new value that can do harm (what was
        known before doesn't count for this one). None if the statement doesn't tell.
        """
        if (node, name) not in self._known:
            self._known[node, name] = _NEW  # (loops in loops may ask for it again)
            self._known[node, name] = self._read_statement(node, name)
        return self._known[node, name]

    def _read_statement(self, node: ast.stmt, name: str) -> Optional[int]:
        if isinstance(node, _LEAVES):
            return _SAFE
        told = self._read_alone(node, name)
        return self._after_calls(node, name) if told is None else told

    def _read_alone(self, node: ast.stmt, name: str) -> Optional[int]:
        """The same without what the functions do that it calls."""
        added = self._added_by(node, name)
        if added:
            return _in_any_case([None, *(self._is_safe(value, name) for value in added)])
        if isinstance(node, ast.Expr):
            return _SAFE if self._never_returns(node.value) else self._is_refused(node, name) or None
        if isinstance(node, ast.Assert):
            return self._tells(node.test, name, True) or None
        if isinstance(node, ast.AugAssign):
            is_it = _dotted(node.target) == name
            return _in_any_case([None, self._is_safe(node.value, name)]) if is_it else None
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = [node.target] if isinstance(node, ast.AnnAssign) else node.targets
            if node.value is None or not any(_is_set_in(target, name) for target in targets):
                return self._is_refused(node, name) or None
            return self._is_safe(_value_for(name, targets, node.value), name)
        if isinstance(node, ast.If):
            ends = []
            for block, truth in (node.body, True), (node.orelse, False):
                end = self._after_all(block, name)
                if end is None or not end & _NEW:
                    end = (end or 0) | self._tells(node.test, name, truth) or None
                ends.append((end or 0) | _NEW if _is_set_in(node.test, name) else end)
            return _in_any_case(ends)
        if isinstance(node, _MATCH):
            is_it = self._is_it(node.subject, name)
            ends = [self._after_all(case.body, name) for case in node.cases]
            told = [_SAFE if is_it and _is_told(case.pattern) else None for case in node.cases]
            last = node.cases[-1]
            is_all = getattr(last.pattern, "pattern", last) is None and not last.guard  # case _:
            return _in_any_case([a if b is None else b for a, b in zip(told, ends)] + [None] * (not is_all))
        if isinstance(node, _TRIES):
            last = self._after_all(node.finalbody, name)
            if last is not None:
                return last
            ends = [self._after_all(node.body + node.orelse, name)]
            is_new = self._gets_new(node.body, name)
            for handler in node.handlers:
                end = self._after_all(handler.body, name)
                ends.append((end or 0) | _NEW if is_new and (end or 0) < _OTHER else end)
            return _in_any_case(ends)
        if isinstance(node, (ast.With, ast.AsyncWith)):
            ends = [self._after_all(node.body, name)]
            if any(_called(item.context_expr) == "suppress" for item in node.items):
                ends.append(_NEW if self._gets_new(node.body, name) else None)
            values = [item.context_expr for item in node.items if _is_set_in(item, name)]
            return _in_any_case(ends) if ends[0] is not None or not values else self._is_safe(values[0], name)
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            return None
        if isinstance(node, _LOOPS):
            is_new = self._gets_new(node.body + node.orelse, name) or any(
                (self._is_safe(value, name) or 0) & _NEW for value in _set_by_head(node, "body", name)
            )
            checked = self._is_checked_after(node, name) if isinstance(node, ast.While) else 0
            return checked | (_NEW if is_new and checked < _OTHER else 0) or None
        return _NEW if _is_set_in(node, name) else None

    def _gets_new(self, block: list[ast.stmt], name: str) -> bool:
        """True if a statement sets a variable to something that may do harm."""
        return any((self._after(node, name) or 0) & _NEW for node in block)

    def _never_returns(self, call: ast.expr) -> bool:
        """True for `sys.exit()` and `abort(404)`, not for a `self.error(..)` of the file that only prints."""
        functions = self._may_call.get(call)
        if functions:
            return all(_ends_there(function) for function in functions)
        return isinstance(call, ast.Call) and _ENDS_RE.fullmatch(_dotted(call.func)) is not None

    def _look_for_changes(self, name: str) -> None:
        if name in self._setters and ("changes", name) not in self._known:
            self._known["changes", name] = True
            self._mark_changes(name)

    def _mark_changes(self, name: str) -> None:
        """The calls of functions that set a field, or a variable of the file, are events for it."""
        todo = [*self._setters[name]]
        for function in todo:
            calls = self._calls.get(function, ())
            callers = [self._function_of(self._around[call][2]) for call in calls]
            todo += [f for f in dict.fromkeys(callers) if f not in todo]
            for call in calls:
                self._mark(call, [name])

    def _after_calls(self, node: ast.AST, name: str) -> Optional[int]:
        """The same for the functions of the file that a statement calls (not in its blocks)."""
        if name not in self._setters:
            return None
        blocks = (ast.stmt, ast.ExceptHandler, _CASE)
        parts = [child for _, child in _children(node) if not isinstance(child, blocks)]
        calls = [part for child in parts for part in ast.walk(child) if isinstance(part, ast.Call)]
        functions = [function for call in calls for function in self._may_call.get(call, ())]
        ends = [self._after_call(function, name) for function in functions]
        return _in_any_case(ends) if ends else None

    def _after_call(self, function: ast.AST, name: str) -> Optional[int]:
        """What is known of a field, or of a variable of the file, after a function that sets or checks it."""
        key = "after call", function, name
        if key not in self._known and self._inside > 30:  # (too many functions, each calls the next one)
            return _NEW
        if key not in self._known:
            self._known[key] = None  # (functions may call each other)
            self._inside += 1
            values = self._setters[name].get(function, ())
            is_new = any((self._is_safe(value, name) or 0) & _NEW for value in values)
            ends = [self._after_all(function.body, name)]
            for part in ast.walk(function):
                if isinstance(part, ast.Return) and self._function_of(self._around[part][2]) is function:
                    ends.append(self._is_checked(part, name) | (_NEW if is_new else 0) or None)
            self._known[key] = _in_any_case(ends)
            self._inside -= 1
        return self._known[key]

    def _added_by(self, node: ast.stmt, name: str) -> list[ast.expr]:
        """What a statement adds to a list or to a dictionary: `names.append(x)`, `names["a"] = x`."""
        call = getattr(node, "value", None)
        if isinstance(node, ast.Expr) and getattr(getattr(call, "func", None), "attr", "") in _ADDS:
            is_it = _dotted(call.func.value) == name
            return [*call.args, *(keyword.value for keyword in call.keywords)] if is_it else []
        targets = getattr(node, "targets", None) or [getattr(node, "target", None)]
        keys = [t.slice for t in targets if isinstance(t, ast.Subscript) and _dotted(t.value) == name]
        return [*keys, node.value] if keys and call is not None else []

    def _is_refused(self, node: ast.stmt, name: str) -> int:
        """How safe it is after a call that raises an exception for bad values: `int(name)`."""
        level = 0
        for call in _refusing(node):
            if _called(call) == "relative_to":
                level |= _SAFE_NAME if self._is_path(_object_of(call), name) else 0
            elif any(self._is_it(argument, name) for argument in call.args) and self._may_refuse(call):
                level |= _SAFE
        return level

    def _may_refuse(self, call: ast.Call) -> bool:
        """False for a function of the file that only tells if a value is good: `is_valid(name)` alone."""
        parts = [part for function in self._may_call.get(call, ()) for part in ast.walk(function)]
        return not parts or any(
            isinstance(part, (ast.Raise, ast.Assert)) or _refusing(part)
            or isinstance(part, ast.Call) and _ENDS_RE.fullmatch(_dotted(part.func)) for part in parts
        )

    def _is_checked_after(
        self, loop: ast.stmt, name: str, by: Optional[ast.AST] = None, level: int = 0
    ) -> int:
        """
        The same after `while not name.isalnum(): ..`, or `while True: .. if name.isalnum(): break`.
        `level` is what is known at the end of its body of the value that comes from `by`.
        """
        test, todo = getattr(loop, "test", None), [*loop.body]
        is_endless = isinstance(test, ast.Constant) and bool(test.value)
        told = 0 if test is None else self._tells(test, name, False)
        ends = [] if is_endless else [level | told]
        while todo:
            node = todo.pop()
            if isinstance(node, ast.Break):
                ends.append(self._is_checked(node, name, by))
            elif isinstance(node, ast.Continue) and by is not None and not is_endless:
                ends.append(self._is_checked(node, name, by) | told)
            elif not isinstance(node, (*_LOOPS, *_FUNCTIONS, ast.ClassDef, ast.expr)):
                todo += (child for _, child in _children(node))
        return reduce(and_, ends) if ends else 0

    def _after_all(self, block: list[ast.stmt], name: str) -> Optional[int]:
        known = (self._after(node, name) for node in reversed(block))
        return next((answer for answer in known if answer is not None), None)

    def _may_have(self, node: Optional[ast.expr], name: str) -> bool:
        """True if an expression may have the value of a variable, or another one from outside."""
        todo = [node]
        for part in todo:
            if part is None or len(todo) > 200 or self._may_call.get(part):
                return True
            own = _dotted(part)
            if own and own == name:
                return True
            values = self._sources_of(part) if own else []
            if not values or None in values:  # (what the file doesn't tell, its name may)
                if _COMES_IN_RE.search(getattr(part, "id", None) or getattr(part, "attr", "")):
                    return True
            if isinstance(part, ast.Call) and _ASKS_WITH_RE.fullmatch(_called(part)):
                continue  # (what comes from a database)
            todo += (value for value in values if value not in todo)
            todo += (child for _, child in _children(part) if child not in todo)
        return False

    def _sources_of(self, node: ast.AST) -> list[Optional[ast.expr]]:
        """All that a variable gets, also in the head of a loop: None for what the file doesn't tell."""
        key = self._variable(node)
        values, loops = self._values.get(key, []), self._loops.get(key, [])
        known = len(loops) + len(self._defined.get(key, ()))
        unknown = 0 if key[1] in self._imported else values.count(None) - known
        return [value for value in values if value is not None] + loops + [None] * unknown

    def _is_safe(self, node: Optional[ast.expr], name: str) -> Optional[int]:
        """The same after `name = node`: None if this is the value that it had, more or less."""
        if node is None:
            return _NEW
        if _dotted(node) == name:
            return None
        if isinstance(node, (ast.List, ast.Dict, ast.Set)) or _called(node) in ("list", "dict", "set"):
            told = _in_any_case([self._is_safe(part, name) for part in self._parts_of(node) or ()])
            return _NEW | _OTHER if told == _SAFE else told  # (something may be added to it)
        if isinstance(node, ast.BoolOp):
            return _in_any_case([self._is_safe(value, name) for value in node.values])
        if isinstance(node, ast.IfExp):
            ends = []
            for part, truth in (node.body, True), (node.orelse, False):
                told = self._is_safe(part, name)
                ends.append(self._tells(node.test, name, truth) or None if told is None else told)
            return _in_any_case(ends)
        is_told = isinstance(node, (ast.Compare, ast.Constant)) or self._is_known(node)
        if is_told or self._is_number(node) or isinstance(getattr(node, "op", None), ast.Not):
            return _SAFE
        if _dotted(node) and self._is_checked(node, _dotted(node)) == _SAFE:
            return _SAFE
        owner = _object_of(node) if _called(node) == "get" else getattr(node, "value", None)
        owner = None if isinstance(node, ast.Attribute) else owner
        if owner is not None and self._is_table(owner):  # NAMES[key], NAMES.get(key, "x")
            others = [self._is_safe(value, name) for value in getattr(node, "args", ())[1:]]
            return _in_any_case([_SAFE if self._is_ours(owner, "values") else _NEW, *others])
        if isinstance(node, ast.Call) and not self._may_call.get(node):
            function = _called(node)
            if _DECODES_RE.fullmatch(function):
                return _NEW if self._may_have(node, name) else _NEW | _OTHER
            level = _SAFE_NAME if function == "basename" else self._cleans(node)
            if level == _SAFE or _OURS_RE.fullmatch(function) or self._record(function, node, node) == []:
                return _SAFE
            if level:
                told = _in_any_case([self._is_safe(argument, name) for argument in node.args])
                return level if told is None else level | told
            is_part = _PART_OF_IT_RE.fullmatch(function) and _object_of(node) is not None
            if is_part and all(isinstance(argument, ast.Constant) for argument in node.args):
                return self._is_safe(_object_of(node), name)  # name.strip().replace("/", "")
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)) and len(node.generators) == 1:
            loop = node.generators[0]
            told = self._is_safe(node.elt, _dotted(loop.target))  # [n.strip() for n in names if n in NAMES]
            tests = (self._tells(test, _dotted(loop.target), True) for test in loop.ifs)
            told = reduce(or_, tests, 0) or None if told is None else told
            return self._is_safe(loop.iter, name) if told is None else told
        parts = self._parts_of(node)
        if parts is not None:
            return _in_any_case([self._is_safe(part, name) for part in parts])
        return _NEW if self._may_have(node, name) else _NEW | _OTHER

    def _parts_of(self, node: ast.expr) -> Optional[list[ast.expr]]:
        """What a value is made of, if this is all that it has: `"<b>" + name`, `max(1, page)`."""
        if isinstance(node, ast.BinOp):
            parts = []
            while isinstance(node, ast.BinOp):
                parts.append(node.right)
                node = node.left
            return [node, *parts]
        if isinstance(node, ast.JoinedStr):
            return [part.value if isinstance(part, ast.FormattedValue) else part for part in node.values]
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return node.elts
        if isinstance(node, ast.Dict):
            return [part for part in (*node.keys, *node.values) if part is not None]
        name, owner = _called(node), _object_of(node)
        is_same = _SAME_VALUE_RE.fullmatch(name) and name not in ("loads", "literal_eval")
        if not is_same or self._may_call.get(node):
            return None
        is_text = isinstance(owner, (ast.Constant, ast.JoinedStr))  # ", ".join(names)
        if owner is not None and not is_text and _dotted(owner) not in {*self._imported, "os.path"}:
            return None
        return [*node.args, *(keyword.value for keyword in node.keywords), *([owner] if is_text else [])]

    def _tells(self, test: ast.expr, name: str, truth: bool) -> int:
        """How safe a variable is when `test` is `truth`: `name in NAMES`, `name.isalnum()`."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._tells(test.operand, name, not truth)
        if isinstance(test, ast.NamedExpr):
            return self._tells(test.value, name, truth)
        if isinstance(test, ast.BoolOp):
            tell = [self._tells(value, name, truth) for value in test.values]
            if isinstance(test.op, ast.And) != truth:
                return reduce(and_, tell)
            facts = {fact for value in test.values for fact in self._facts(value, name, truth)}
            is_below = facts >= {"/..", "no //.."} or facts >= {"no ..", "no /.."}  # this site, this folder
            return reduce(or_, tell, _SAFE_NAME if is_below else 0)
        if _dotted(test) == name:
            return 0 if truth else _SAFE
        if isinstance(test, ast.Name):  # is_good = name in NAMES
            made_of = self._values_of(test)
            is_test = len(made_of) == 1 and isinstance(made_of[0], (ast.Compare, ast.BoolOp, ast.Call))
            is_test = is_test and test.id not in self._names_in(made_of[0])  # flag = flag or DEBUG
            return self._tells_by(made_of[0], name, truth) if is_test else 0
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            return self._compares(test.left, test.ops[0], test.comparators[0], name, truth)
        if not isinstance(test, ast.Call):
            return _SAFE_NAME if not truth and self._is_host(test, name) else 0
        function, owner = _called(test), _object_of(test)
        each = test.args[0] if function in ("any", "all") and test.args else None
        if isinstance(each, (ast.GeneratorExp, ast.ListComp)):
            loop, check = each.generators[0], each.elt
            if function == "all" and truth and self._is_it(loop.iter, name):  # all(c in GOOD for c in name)
                return self._tells(check, _dotted(loop.target), True)
            if function == "any" and not truth and isinstance(check, ast.Compare):
                # any(c in name for c in "/")
                is_in = isinstance(check.ops[0], ast.In) and self._is_it(check.comparators[0], name)
                texts = [self._text_of(part) or "" for part in getattr(loop.iter, "elts", [loop.iter])]
                return _SAFE_NAME if is_in and any("/" in text for text in texts) else 0
            return self._tells(check, name, truth) if (function == "any") == truth else 0
        if re.fullmatch(r"is(?:digit|decimal|numeric|alnum|alpha|identifier)", function):
            while _called(owner) == "replace" and owner.args and self._is_good_text(owner.args[0]):
                owner = _object_of(owner)
            if self._is_it(owner, name):
                return _SAFE if truth else 0
        made_by = [part for part in (owner, *self._values_of(owner)) if _called(part) == "relpath"]
        if function == "startswith" and made_by and not truth:  # relpath(path, FOLDER).startswith("..")
            is_up = (self._text_of([*test.args, None][0]) or "").startswith("..")
            return _SAFE_NAME if is_up and any(name in self._names_in(part) for part in made_by) else 0
        if function == "endswith" and name.endswith(".filename") and self._is_it(owner, name):
            return _GOOD_LINE if truth else 0  # (only its extension)
        if function in ("startswith", "endswith", "is_relative_to"):
            return _SAFE_NAME if truth and self._is_below(test, function, owner, name) else 0
        given = [*test.args, *(k.value for k in test.keywords)]
        what = reduce(or_, (self._what_of(value, name) for value in given), 0)
        functions = self._may_call.get(test, ())
        if name in self._setters and functions:  # if self.is_valid():
            ends = [part.value for f in functions for part in ast.walk(f) if isinstance(part, ast.Return)]
            return self._tells_by(ends[0], name, truth) if len(ends) == 1 else 0
        is_method = owner is not None or self._whose(test.func) in ("re", "regex")
        if function in ("match", "search", "fullmatch") and is_method:
            texts = self._regex_texts(test)
            if all(text and truth and function != "search" and _ADDRESS_RE.match(text) for text in texts):
                return what & _SAFE_NAME
            is_good = (
                truth if text is None else _stops(text, function, not truth, hostile=_HOSTILE_VALUES)
                for text in texts
            )
            if not all(is_good):
                return 0
            bad = reduce(or_, (_lets_in(text) for text in texts if text), 0) if truth else 0
            return what & _OTHER & ~bad if bad else what
        is_check = _CHECK_RE.search(function) is not None
        if name.endswith(".filename") and _is_check(function) and not self._checks_name(test):
            return _GOOD_LINE if truth and what else 0  # allowed_file(file.filename): only its extension
        if self._may_call.get(test) and _is_check(function):  # `def is_public(url)`, not `allowed_file(name)`
            is_check = is_check or not re.search("(?i)file|ext|image|type|allowed", function)
        bad = _BAD_NAME_RE.fullmatch(function)
        if bad and not truth:  # if is_private_url(url): return
            words = [function, *(_last_name(value) for value in given)]
            is_site = any(map(_OF_A_SITE_RE.fullmatch, words)) or "localhost" in function
            is_site = is_site and (not bad["near"] or self._has_in_it(test, _LOOKS_NEAR_RE))
            return what & (_GOOD_PATH if bad["path"] else _GOOD_HOST * is_site if bad["near"] or bad["listed"] else _SAFE)
        if _OUR_PAGE_RE.fullmatch(function) and truth:  # if is_local_url(url): return redirect(url)
            return what & _GOOD_HOST
        if bad and not (bad["near"] and self._may_call.get(test)):
            return 0
        is_part = re.search("(?i)component|part|segment", function) is not None
        is_good = _GOOD_NAME_RE.fullmatch(function) and (not is_part or self._has_in_it(test, _LOOKS_FOR_FOLDERS_RE))
        return what if truth and (is_check or is_good) else 0

    def _tells_by(self, test: Optional[ast.expr], name: str, truth: bool) -> int:
        """The same for the test that a variable or a function stands for (0 if it stands for itself)."""
        if test is None or test in self._flags:
            return 0
        self._flags.append(test)
        level = self._tells(test, name, truth)
        self._flags.pop()
        return level

    def _checks_name(self, call: ast.Call) -> bool:
        """True for a function that looks for folders in the name of a file."""
        if not self._may_call.get(call):
            return _GOOD_NAME_RE.fullmatch(_called(call)) is not None
        return self._has_in_it(call, _LOOKS_FOR_FOLDERS_RE)

    def _has_in_it(self, call: ast.Call, what: _Regex) -> bool:
        """True if a function has what a check of its kind needs. If it isn't in the file, its name tells."""
        functions = self._may_call.get(call, ())
        return not functions or any(what.search(ast.unparse(function)) for function in functions)

    def _cleans(self, call: ast.Call) -> int:
        """
        What a value is good for after a call: _SAFE for `secure_filename(name)` and also
        for `re.sub("[^a-z.]", "", name)`, _GOOD_TEXT for `html.escape(name)`.
        """
        name = self._called(call)
        if name == "sub" and len(call.args) + len(call.keywords) > 1 and _regex_of(call)[1]:
            regex, new = self._regex_texts(call)[0], self._text_of(_regex_of(call)[1][0])
            is_clean = None not in (regex, new) and _stops(regex, "sub", new=new, hostile=_HOSTILE_VALUES)
            return _SAFE if is_clean else 0
        if name == "map" and call.args:  # map(escape, names)
            name, whose = _last_name(call.args[0]), self._whose(call.args[0])
        else:
            whose = self._whose(call.func)
        if _MEASURES_RE.fullmatch(name) or any(map(_CLEANS_RE.fullmatch, (name.lstrip("_"), f"{whose}.{name}"))):
            return _SAFE
        if name in ("replace", "translate") and call.args:  # text.replace("<", "&lt;")
            texts = [self._text_of(arg) for arg in call.args]
            tables = [table for table in [call.args[0], *self._values_of(call.args[0])] if isinstance(table, ast.Dict)]
            keys = [key for table in tables for key in _keys_in(table)]
            keys = [self._text_of(key.args[0] if _called(key) == "ord" and key.args else key) for key in keys]
            is_escape = name == "replace" and texts[0] == "<" and len(texts) > 1 and "<" not in (texts[1] or "<")
            return _GOOD_TEXT if is_escape or "<" in keys else 0
        if name in ("repr", "ascii") or name == "dumps" and whose == "json":
            return _GOOD_LINE
        full = f"{whose}.{name}".lstrip(".")
        return next((level for level, names in _CLEANS_FOR if names.fullmatch(full)), 0)

    def _called(self, call: ast.Call) -> str:
        """The name that a function has where it comes from: `escape` after `from html import escape as e`."""
        name = _called(call)
        whole = self._imported.get(name, "") if isinstance(call.func, ast.Name) else ""
        return whole.rpartition(".")[2] or name

    def _whose(self, function: ast.expr) -> str:
        """`path` for os.path.join, `pickle` for `loads` after `from pickle import loads`."""
        name = _dotted(function)
        owner = getattr(function, "value", None)
        if isinstance(owner, (ast.Name, ast.Attribute)) and any(
            isinstance(v, ast.Call) and _called(v) in _CLIENTS for v in self._sources_of(owner)
        ):
            return "session"  # s = requests.Session()
        first, dot, rest = name.partition(".")
        whole = self._imported.get(first, first) + dot + rest
        if name and first in self._imported:
            return whole.rpartition(".")[0].rpartition(".")[2]
        return _last_name(function.value) if isinstance(function, ast.Attribute) else ""

    def _regex_texts(self, call: ast.Call) -> list[Optional[str]]:
        """The regex of `re.match(..)`, `NAME_RE.match(..)`, or all of those that `p` is in a loop."""
        regex = _regex_of(call)[0]
        loops = self._loops.get(self._variable(regex), ())
        lists = [items for loop in loops for items in (loop, *self._values_of(loop))]
        found = [item for items in lists for item in getattr(items, "elts", ())]
        found = found or self._values_of(regex)[:1] or [regex]
        made_by = [value if _called(value) == "compile" and value.args else call for value in found]
        found = [value.args[0] if value is maker else value for value, maker in zip(found, made_by)]
        texts = zip(map(self._text_of, found), map(_is_verbose, made_by))
        return [text and _compact(text) if is_verbose else text for text, is_verbose in texts]

    def _good_group(self, call: ast.Call) -> int:
        """
        What `re.match("([a-z]+)", text).group(1)` is good for: all, if no letter of the group can do
        harm. If there can be a dot in it, as in `([a-z.]+)`, it can still be the name of any site.
        """
        owner = _object_of(call)
        found = [part for part in (self._values_of(owner) if _dotted(owner) else [owner])
                 if not isinstance(part, ast.Constant)]
        if not found or not all(_called(part) in _FINDS_ONE for part in found):
            return 0
        texts = [text for part in found for text in self._regex_texts(part)]
        numbers = [getattr(arg, "value", None) for arg in call.args] or [0]
        groups = [_groups_in(text).get(number) if text else None for text in texts for number in numbers]
        if all(group and _ADDRESS_RE.match(group) for group in groups):  # "(https://shop.com/[^ ]+)"
            return _GOOD_HOST
        if not all(group and _stops(group, "fullmatch", hostile=_HOSTILE_VALUES) for group in groups):
            return 0
        letters = reduce(or_, map(_letters_free_in, groups), frozenset())
        return 0 if letters & _HARMFUL_LETTERS else _OTHER & ~_GOOD_HOST if "." in letters else _SAFE

    def _compares(self, left: ast.expr, op: ast.cmpop, right: ast.expr, name: str, truth: bool) -> int:
        """The same for `left == right`, `left in right` ..."""
        if isinstance(right, ast.Constant) and right.value is None:
            is_none = isinstance(op, (ast.Is, ast.Eq)) == truth
            return _SAFE * is_none if _dotted(left) == name else self._tells(left, name, not is_none)
        if isinstance(right, ast.Constant) and isinstance(right.value, bool):  # is_good(name) is False
            functions = self._may_call.get(left, ())
            ends = [part.value for f in functions for part in ast.walk(f) if isinstance(part, ast.Return)]
            is_other = any(isinstance(end, (ast.Tuple, ast.JoinedStr)) or type(getattr(end, "value", True)) is str for end in ends)
            if is_other or _called(left) in _FINDS_ONE:  # (what re.match() gives is never True or False)
                return 0
            is_same = isinstance(op, (ast.Is, ast.Eq)) == truth
            return _SAFE * is_same if _dotted(left) == name else self._tells(left, name, right.value == is_same)
        if isinstance(op, (ast.Eq, ast.NotEq)):
            if isinstance(op, ast.Eq) != truth:
                return 0
            pairs = (left, right), (right, left)
            if any(self._is_it(a, name) and isinstance(b, ast.Constant) for a, b in pairs):
                return _SAFE
            its = [b for a, b in pairs if self._is_it(a, name) and self._is_path(a, name)]
            if any(not self._may_have(value, name) for value in its):
                return _SAFE_NAME  # path == FOLDER
            if any(self._is_it(a, name) and self._is_its_name(b, name) for a, b in pairs):
                return _SAFE_NAME  # os.path.basename(name) == name
            # path.parent == FOLDER, os.path.commonpath([path, FOLDER]) == FOLDER
            folders = [part for part in (left, right) if getattr(part, "attr", "") == "parent"
                       or self._made_by(part) & {"commonpath", "commonprefix"}]
            is_below = any(self._is_path(part, name) for part in folders)
            return _SAFE_NAME if is_below or self._is_host(left, name) or self._is_host(right, name) else 0
        if not isinstance(op, (ast.In, ast.NotIn)):
            return 0
        if isinstance(op, ast.In) != truth:  # `"/" in name` is false
            return _SAFE_NAME if self._text_of(left) == "/" and self._is_it(right, name) else 0
        if getattr(right, "attr", "") == "parents":  # `FOLDER in path.parents`
            return _SAFE_NAME if self._is_path(right, name) else 0
        if self._is_it(left, name) and self._is_good_text(right):  # all(c in "abc" for c in name)
            return _SAFE
        is_list = self._is_table(right) and self._is_ours(right, "keys")
        if name.endswith(".filename") and is_list and not self._is_it(left, name):  # its extension
            return _GOOD_LINE if self._what_of(left, name) else 0
        return self._what_of(left, name) if is_list else (
            _SAFE_NAME if self._is_host(left, name) and not isinstance(right, ast.Constant) else 0
        )

    def _is_its_name(self, node: ast.expr, name: str) -> bool:
        """True for `os.path.basename(name)`, `secure_filename(name)` and `Path(name).name`."""
        is_name = _called(node) == "basename" or self._is_last_part(node) or (
            isinstance(node, ast.Call) and self._cleans(node) == _SAFE
        )
        return is_name and name in self._names_in(node)

    def _facts(self, test: ast.expr, name: str, truth: bool) -> list[str]:
        """`/..` for `name.startswith("/")` if it is true, `no ..` for `".." in name` if it is false."""
        while isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            test, truth = test.operand, not truth
        texts: list = []
        if isinstance(test, ast.Compare) and isinstance(test.ops[0], (ast.In, ast.NotIn)):
            truth, items = truth == isinstance(test.ops[0], ast.In), test.comparators[0]
            # ".." in Path(name).parts, ".." in name.split("/")
            items = items.value if getattr(items, "attr", "") == "parts" else items
            items = _object_of(items) if _called(items) == "split" else items
            texts = [self._text_of(test.left)] if self._is_it(_path_of(items), name) else []
        elif _called(test) == "startswith" and self._is_it(_object_of(test), name) and test.args:
            texts = [f"{self._text_of(part)}.." for part in getattr(test.args[0], "elts", test.args)]
        elif _called(test) == "isabs" and test.args and self._is_it(test.args[0], name):
            texts = ["/.."]
        elif _called(test) == "is_absolute" and self._is_it(_path_of(_object_of(test)), name):
            texts = ["/.."]
        return [text if truth else f"no {text}" for text in texts]

    def _is_below(self, test: ast.Call, function: str, owner: Optional[ast.expr], name: str) -> bool:
        """True for `path.startswith(FOLDER)`, if there can be no `..` in the path, and the like."""
        parts = getattr(test.args[0], "elts", test.args) if test.args else []
        texts = [*map(self._text_of, parts)] or [""]
        if function == "endswith":
            return self._is_host(owner, name) and all(text is None or text[:1] == "." for text in texts)
        if self._is_path(owner, name):
            return all(text is None or len(text) > 1 for text in texts)
        if function != "startswith" or not test.args or not self._is_it(owner, name):
            return False
        is_address = re.search(r"(?i)ur[il]|link|host|domain|origin|site", name + ast.unparse(test.args[0]))
        return all(re.match(r"https?://[\w.:-]+/", text) if text else is_address for text in texts)

    def _is_it(self, node: Optional[ast.expr], name: str) -> bool:
        """True for `name`, `name.lower()`, `str(name)` and `(name := value)`."""
        while isinstance(node, ast.Call):
            is_text = _dotted(node.func) == "str" and len(node.args) == 1
            if not is_text and not re.fullmatch("lower|upper|strip|casefold|title", _called(node)):
                break
            node = node.args[0] if is_text else _object_of(node)
        node = node.target if isinstance(node, ast.NamedExpr) else node
        return node is not None and _dotted(node) == name

    def _what_of(self, node: ast.expr, name: str) -> int:
        """What a check of an expression is good for: _SAFE for `name.lower()`, _SAFE_NAME for its host."""
        if self._is_it(node, name):
            return _SAFE
        is_part = self._is_host(node, name) or self._is_path(node, name)
        return _SAFE_NAME if is_part or name.endswith(".filename") and name in self._names_in(node) else 0

    def _is_host(self, node: Optional[ast.expr], name: str) -> bool:
        """True for `urlparse(name).netloc`, `urlparse(name)[:2]`, and for a variable that has it."""
        parts = self._made_of(node) if self._parses else []
        is_host = any(getattr(part, "attr", "") in ("netloc", "hostname") for part in parts)
        if isinstance(node, ast.Subscript) and ast.unparse(node.slice) in ("1", ":2"):
            is_host = is_host or any(_called(part) in ("urlparse", "urlsplit") for part in parts)
        return is_host and name in map(_dotted, parts)

    def _is_path(self, node: Optional[ast.expr], name: str) -> bool:
        """True for `os.path.realpath(name)`, also after a folder, and for a variable that has it."""
        parts = self._made_of(node) if self._parses else []
        values = [v for part in parts if _dotted(part) == name for v in self._values_of(part)]
        values += [v.args[0] for v in values if _called(v) in ("str", "Path", "fspath") and v.args]
        return any(
            _called(part) in _NORMAL and (part in values or name in self._names_in(part)) for part in parts
        )

    def _is_good_file(self, call: ast.Call) -> bool:
        """
        True for `file.save(path)` if the code looked at the name of the file before, or has another.
        Also for a file that the program has opened: its name counts where that is done.
        """
        name = _dotted(_object_of(call))
        if _called(call) != "save" or not call.args:
            return False
        place = call.args[0]
        values, opened = self._values_of(place), self._loops.get(self._variable(place), ())
        if values.count(None) == len(opened):  # (`with open(path) as file` is among both)
            opened = [*filter(None, values), *opened]
            if opened and all(_called(value) in ("open", "fdopen") for value in opened):
                return True
        is_ours = not any(n.endswith(".filename") for n in self._names_in(call.args[0]))
        is_known = is_ours and _Given(self, call).level() == _KNOWN
        return is_known or self._is_checked(call, f"{name}.filename") > 0

    def _made_of(self, node: Optional[ast.AST]) -> list[ast.AST]:
        """What an expression is made of, also by its variables: `urlparse(url).netloc`, .., `url`."""
        parts: dict = {}
        todo = [node]
        for part in todo:
            if part is None or part in parts or len(parts) > 40:
                continue
            parts[part] = None
            if isinstance(part, (ast.Name, ast.Attribute)):
                todo += self._values_at(part)
            if not _dotted(part).endswith("]"):  # (`data["url"]` is not all of the data)
                todo += [_object_of(part)] if isinstance(part, ast.Call) else []
                todo += (child for field, child in _children(part) if field != "func")
        return [*parts]

    def _names_in(self, node: ast.AST) -> set[str]:
        return {*map(_dotted, self._made_of(node))}

    # --- What an expression is ---

    def _variable(self, node: Optional[ast.AST]) -> tuple:
        """The key of a variable, or of a field, in `_values`."""
        if isinstance(node, ast.Name) and node in self._around:
            scopes = self._around[node][2]
            for scope in reversed(scopes):
                scope = self._outer.get((scope, node.id), scope)
                if (scope, node.id) in self._values:
                    if not isinstance(scope, ast.ClassDef) or scope is scopes[-1]:
                        return scope, node.id
            return None, node.id
        return self._tree, _dotted(node)

    def _values_of(self, node: Optional[ast.AST]) -> list[Optional[ast.expr]]:
        """All that a variable is set to in the file."""
        return self._values.get(self._variable(node), []) if _dotted(node) else []

    def _values_at(self, node: ast.expr) -> list[Optional[ast.expr]]:
        """What a variable may have there: not what the function sets it to further down."""
        return self._set_before(node, self._values_of(node))

    def _set_before(self, node: ast.expr, values: list[Optional[ast.expr]]) -> list[Optional[ast.expr]]:
        """These values of a variable, but those that it only gets after this use."""
        place = self._statement_of(node)
        if not any(values) or any(isinstance(part, _LOOPS) for part in self._all_around(place)):
            return values
        function, row = self._function_of(self._around[node][2]), self._order[place]

        def is_before(value: ast.expr) -> bool:
            by, above = self._statement_of(value), self._around.get(value, (None,))[0]
            is_there = by is place and isinstance(above, ast.NamedExpr)  # if (name := input()) != "": run(name)
            return is_there or self._order[by] < row or self._function_of(self._around[by][2]) is not function

        return [value for value in values if value is None or is_before(value)]

    def _all_are(self, what: Callable, node: ast.expr, if_unknown: bool = False) -> bool:
        """True if `what` is true of all that a variable is set to."""
        key = what.__name__, *self._variable(node)
        if key not in self._known:
            self._known[key] = if_unknown  # (it may be set to itself)
            values = self._values_of(node) or [None]
            self._known[key] = all(if_unknown if v is None else what(v) for v in values)
        return self._known[key]

    def _always(self, what: Callable, node: ast.expr, if_unknown: bool = False) -> bool:
        """The same for a parameter too: true of its default, and of all that the file gives to it."""
        function, name = self._variable(node)[:2]
        if not isinstance(function, _FUNCTIONS) or name not in _parameters_of(function):
            return self._all_are(what, node, if_unknown)
        key = what.__name__, "given", function, name
        if key not in self._known:
            self._known[key] = if_unknown  # (functions may call each other)
            calls = self._calls.get(function, ())
            pairs = [pair for call in calls for pair in _given(function, call).items()]
            given = [argument for argument, parameter in pairs if parameter == name]
            values = [a.value if isinstance(a, ast.keyword) else a for a in given]
            values += [v for v in self._values_of(node) if v is not None] + _default_of(function, name)
            self._known[key] = all(map(what, values)) and (values != [] or if_unknown)
        return self._known[key]

    def _is_number(self, node: ast.expr) -> bool:
        """True for what can only be a number: `int(..)`, `request.args.get("page", type=int)`."""
        if isinstance(node, ast.Constant):
            return isinstance(node.value, (int, float))
        if isinstance(node, ast.BinOp):
            sides = (node.left, node.right)
            if isinstance(node.op, (ast.Add, ast.Mult, ast.Mod, ast.Div)):  # name * 2, path / name
                return all(map(self._is_number, sides))
            if isinstance(node.op, (ast.BitOr, ast.BitAnd, ast.BitXor)):  # names | others
                return any(map(self._is_number, sides))
            return not (isinstance(node.op, ast.Sub) and any(map(self._is_set, sides)))
        if isinstance(node, ast.Subscript) and _index_of(node) == 0 and _called(node.value) == "delete":
            return self._is_queryset(_object_of(node.value))  # count, _ = Session.objects.all().delete()
        if isinstance(node, ast.Call):
            if _called(node) in ("update", "bulk_update"):
                return self._is_queryset(_object_of(node))
            kind = next((_last_name(k.value) for k in node.keywords if k.arg == "type"), _called(node))
            if kind == "get" and len(node.args) == 3:
                kind = _last_name(node.args[2])
            return _NUMBERS_RE.fullmatch(kind) is not None and not self._may_call.get(node)
        loops = self._loops.get(self._variable(node), ()) if isinstance(node, ast.Name) else ()
        if loops and self._values_of(node) == [None] * len(loops):
            return all(self._counts(loop, node.id) for loop in loops)
        return self._all_are(self._is_number, node)

    def _is_set(self, node: Optional[ast.expr]) -> bool:
        """True for `{name}`, `set(names)`, `found.keys()` and for a variable that has one of them."""
        if isinstance(node, ast.BinOp):
            return self._is_set(node.left) or self._is_set(node.right)
        if isinstance(node, (ast.Set, ast.SetComp)) or _called(node) in _MAKE_SETS:
            return True
        if not _dotted(node):
            return False
        key = "set", *self._variable(node)
        if key not in self._known:
            kind = self._kinds.get(self._variable(node))
            self._known[key] = _last_name(getattr(kind, "value", kind)).lower() in ("set", "frozenset", "abstractset")
            self._known[key] = self._known[key] or any(map(self._is_set, self._values_of(node)))
        return self._known[key]

    def _leaves_out(self, node: ast.BinOp, names: ast.AST) -> bool:
        """True for the second one in `REQUIRED - set(names)`, and for `set(names)` in `SERVICES & set(names)`."""
        if isinstance(node.op, ast.Sub):
            return names is node.right and self._is_set(node.left)
        others = node.left if names is node.right else node.right
        return isinstance(node.op, ast.BitAnd) and self._is_set(others) and self._has_only_ours(others)

    def _has_only_ours(self, node: ast.expr) -> bool:
        """True for `{"a", "b"}`, `set(NAMES)` and `CHOICES.keys()`, if the code says what is in them."""
        if isinstance(node, (ast.Set, ast.List, ast.Tuple, ast.Dict)):
            items = node.keys if isinstance(node, ast.Dict) else node.elts
            return all(item is not None and self._is_known(item) for item in items)
        if _called(node) in ("set", "frozenset", "keys", "list", "tuple", "sorted"):
            items = _object_of(node) if _called(node) == "keys" else _first_given(node)
            return items is None or self._has_only_ours(items)
        return _dotted(node) != "" and self._all_are(self._has_only_ours, node)

    def _is_queryset(self, node: Optional[ast.expr]) -> bool:
        """True for `User.objects` and `User.objects.filter(name=name)`: they tell how many rows they change."""
        makers = {_called(part) for part in [node, *self._values_of(node)] if part is not None}
        return _last_name(node) == "objects" or bool(makers & {"filter", "exclude", "filter_by", "all", "where"})

    def _is_number_type(self, kind: Optional[ast.expr]) -> bool:
        """True for `int`, `Optional[int]`, `Annotated[int, Query(ge=1)]`, `Literal["a", "b"]` and an Enum."""
        if isinstance(kind, ast.BinOp):  # int | None
            return self._is_number_type(kind.left) and self._is_number_type(kind.right)
        if isinstance(kind, ast.Constant) and isinstance(kind.value, str):  # pid: "int"
            return kind.value in _NUMBER_TYPES
        name, given = _last_name(kind.value if isinstance(kind, ast.Subscript) else kind), getattr(kind, "slice", None)
        parts = getattr(given, "elts", [given])
        if name in ("Optional", "Union", "Annotated"):
            return all(map(self._is_number_type, parts[:1] if name == "Annotated" else parts))
        bases = self._classes[name].bases if name in self._classes else ()
        is_enum = any(re.search("Enum$|Choices$", _last_name(base)) for base in bases)
        return _is_none(kind) or name in (*_NUMBER_TYPES, "Literal") or is_enum

    def _is_number_field(self, node: ast.expr) -> bool:
        """True for `box.width` if the class of the box has `width: int`."""
        if not isinstance(node, ast.Attribute):
            return False
        parts = [part for one in self._classes_of(node.value) for part in self._classes[one].body]
        kinds = [p.annotation for p in parts if isinstance(p, ast.AnnAssign) and _dotted(p.target) == node.attr]
        return kinds != [] and all(map(self._is_number_type, kinds))

    def _counts(self, loop: ast.expr, name: str) -> bool:
        """True for `for name in range(9)` and `for name, line in enumerate(lines)`."""
        first = [*getattr(getattr(self._around[loop][0], "target", None), "elts", []), None][0]
        return _called(loop) == "range" or _called(loop) == "enumerate" and _dotted(first) == name

    def _is_last_part(self, node: ast.expr) -> bool:
        """True for what has no `../`: `Path(name).name`, `name.split("/")[-1]`, `splitext(name)[1]`."""
        if isinstance(node, ast.Attribute):
            is_path = any(map(_PATHS_RE.fullmatch, self._made_by(node.value)))
            return is_path and node.attr in ("name", "stem", "suffix")
        call, i = getattr(node, "value", None), _index_of(node)
        name = _called(call)
        if name not in ("split", "rsplit", "splitext") or i is None:
            return False
        if name == "splitext" or not call.args:
            return name == "splitext" and i in (1, -1)
        by = "/" if _dotted(call.args[0]) in ("os.sep", "os.path.sep") else self._text_of(call.args[0])
        if by == ".":  # (what is after the last one, without any)
            return i in (1, -1) and (name == "rsplit" or len(call.args) < 2)
        is_whole = len(call.args) + len(call.keywords) > 1 and i not in ((0,) if name == "split" else (1, -1))
        return by in ("/", "\\") and not is_whole  # (`name.split("/", 1)[1]` has all the others)

    def _is_known(self, node: ast.expr) -> bool:
        """True for what is written in the code, or in the settings: `HOME`, `app.config["HOME"]`."""
        if isinstance(node, ast.Constant) or _called(node) == "getenv":
            return True
        name = _dotted(node)
        loops = self._loops.get(self._variable(node), ()) if name else ()
        if loops and self._values_of(node) == [None] * len(loops):
            return all(self._is_table(loop) and self._is_ours(loop, "values") for loop in loops)
        if self._values_of(node):
            return self._all_are(self._is_known, node)
        if isinstance(node, (ast.BinOp, ast.JoinedStr, ast.Call)) and self._parts_of(node):
            return all(map(self._is_known, self._parts_of(node)))
        return (_FIXED_NAME_RE.fullmatch(name) or _CONFIG_RE.fullmatch(name)) is not None

    def _made_by(self, node: Optional[ast.expr]) -> set[str]:
        """The functions, or the classes, whose results a variable has."""
        return {_called(value) for value in [node, *self._values_of(node)] if isinstance(value, ast.Call)}

    def _is_upload(self, node: ast.expr) -> bool:
        """True for `request.files["file"]`, and for what is in it: `BytesIO(file.read())`."""
        if _UPLOAD_RE.fullmatch(_dotted(node)):
            return True
        if _called(node) in ("BytesIO", "StringIO", "TextIOWrapper", "ContentFile"):
            return True
        if isinstance(node, ast.Attribute) and node.attr in ("stream", "file"):
            return self._is_upload(node.value)
        loops = self._loops.get(self._variable(node), ()) if isinstance(node, ast.Name) else ()
        if loops and self._values_of(node) == [None] * len(loops):  # for file in request.files.getlist(..)
            return all(_dotted(_object_of(loop)).lower().endswith("request.files") for loop in loops)
        return self._always(self._is_upload, node)

    def _is_built(self, node: Optional[ast.expr]) -> bool:
        """True for a list, a dictionary or a text that the program makes: `{}`, `Counter(words)`."""
        if isinstance(node, (ast.Dict, ast.List, ast.Set, ast.Tuple, *_COMPREHENSIONS, ast.JoinedStr)):
            return True
        if isinstance(node, ast.Call):
            functions = self._may_call.get(node)
            if functions:
                key = "builds", *functions
                if key not in self._known:
                    self._known[key] = False  # (they may call themselves)
                    parts = [part for function in functions for part in ast.walk(function)]
                    returned = [part.value for part in parts if isinstance(part, ast.Return)]
                    self._known[key] = returned != [] and all(map(self._is_built, returned))
                return self._known[key]
            return _BUILDS_RE.fullmatch(_called(node)) is not None
        return isinstance(node, ast.Constant) or node is not None and self._all_are(self._is_built, node)

    def _looks_for(self, method: str, owner: Optional[ast.expr]) -> bool:
        """True for a method that only looks for its argument in what it is called on: `names.index(name)`."""
        if owner is None or _dotted(owner).partition(".")[0] in self._imported or self._is_regex(owner):
            return False
        if _LOOKS_FOR_RE.fullmatch(method):
            return True
        return method in _TAKES_OUT and (self._is_table(owner) or self._is_built(owner))

    def _is_data_file(self, call: ast.Call, name: str, owner: Optional[ast.expr]) -> bool:
        """True for `file.write(text)`, if nothing tells that the file is a page or a program."""
        files = [k.value for k in call.keywords if k.arg == "file"] if name == "print" else [owner]
        files = call.args[1:2] if name.endswith("dump") else files
        for file in files:
            made_by = [v for v in [file, *self._values_of(file)] if _called(v) in ("writer", "DictWriter")]
            # csv.writer(file).writerow(row)
            file = made_by[0].args[0] if made_by and made_by[0].args else file
            opened = [*self._values_of(file), *self._loops.get(self._variable(file), ()), file]
            paths = [self._path_in(v) for v in opened if _called(v) == "open"]
            paths = [file] if name in ("write_text", "write_bytes") else paths
            made = [v for v in opened if re.fullmatch(r"\w*TemporaryFile", _called(v))]
            endings = [next((k.value for k in v.keywords if k.arg == "suffix"), None) for v in made]
            paths += [ending or ast.Constant("a.txt" * (not self._starts_others)) for ending in endings]
            is_page = any(_HTML_TAG_RE.search(self._text_of(a) or "") for a in call.args)
            return paths != [] and not is_page and all(p and self._is_data_name(p) for p in paths)
        return False

    def _path_in(self, call: ast.Call) -> Optional[ast.expr]:
        """The file that is opened: `path` for `open(path)` and for `path.open("w")`."""
        owner = _object_of(call)
        is_method = owner is not None and _dotted(owner).partition(".")[0] not in self._imported
        return owner if is_method else call.args[0] if call.args else None

    def _is_data_name(self, node: ast.expr) -> bool:
        """False for `FOLDER / "index.html"` and `"/etc/crontab"`: what is written there does something."""
        while True:
            name, owner = _called(node), _object_of(node)
            if isinstance(node, ast.BinOp):
                node = node.left if isinstance(node.op, ast.Mod) else node.right
            elif isinstance(node, ast.JoinedStr) and node.values:
                node = node.values[-1]
            elif isinstance(node, ast.FormattedValue):
                node = node.value
            elif name in ("resolve", "absolute", "format") and owner is not None:
                node = owner
            elif name in _MAKES_PATHS and node.args:
                node = node.args[-1]
            else:
                break
        if isinstance(node, ast.Constant):
            return _DATA_FILE_RE.fullmatch(str(node.value)) is not None
        return self._always(self._is_data_name, node, True)

    def _words_of(self, node: ast.expr) -> list[str]:
        """The words that start a program, as far as the code tells them: `["git", "log"] + files`."""
        while isinstance(node, ast.BinOp):
            node = node.left
        values = [node] if isinstance(node, (ast.List, ast.Tuple, ast.Constant)) else [
            value for value in self._values_of(node) if not self._is_added(value)
        ]
        items = [getattr(value, "elts", None) or [value] for value in values]
        is_known = all(first is not None and self._is_known(first) for first, *_ in items)
        found = [[*map(self._text_of, words)] for words in items]
        is_one = is_known and len({words[0] for words in found}) == 1
        return [word or "" for words in found for word in words] if is_one else []

    def _begins_well(self, node: ast.AST) -> bool:
        """True for an address whose beginning is in the code: `f"/users/{name}"`, `url_for(..) + "?"`."""
        if isinstance(node, ast.Name):
            return self._all_are(self._begins_well, node)
        first = node
        while isinstance(first, (ast.BinOp, ast.JoinedStr, ast.FormattedValue)):
            parts = getattr(first, "values", None) or [getattr(first, "left", None) or first.value]
            first = parts[0]
        texts = [self._text_of(node)]
        if isinstance(first, ast.Subscript):  # f"{SITES[name]}?q={text}"
            tables = [v for v in self._values_of(first.value) if isinstance(v, ast.Dict)]
            texts = [self._text_of(v) for table in tables for v in table.values] or texts
        is_known = all(text and _BEGINS_RE.match(text) for text in texts)
        whose = "" if first is node else _dotted(getattr(first, "func", first))
        is_ours = _SAME_SITE_RE.fullmatch(whose) or _called(first) in ("url_for", "reverse")
        return is_known or bool(is_ours)

    def _is_json(self, node: Optional[ast.expr]) -> bool:
        """True for a dictionary, or a list, as the answer to a request."""
        if isinstance(node, (ast.Dict, ast.List, ast.DictComp, ast.ListComp)):
            return True
        if _called(node) in ("dict", "list", "get_json") or _TO_DICT_RE.fullmatch(_called(node)):
            return True
        return node is not None and self._all_are(self._is_json, node)

    def _is_schema(self, node: Optional[ast.expr]) -> bool:
        """True for what checks the fields of a record: `ItemSchema()`, `Item` in `Item.model_validate()`."""
        names = [_called(v) or _last_name(v) for v in [node, *self._values_of(node)] if v is not None]
        bases = {_last_name(b) for name in names if name in self._classes for b in self._classes[name].bases}
        return bool(bases & {"Schema", "BaseModel"}) or any(re.search("(?i)schema", name) for name in names)

    def _is_good_text(self, node: ast.expr) -> bool:
        """True for characters that do no harm: `"-_ "`, `string.ascii_letters + "-"`."""
        if isinstance(node, ast.BinOp):
            return self._is_good_text(node.left) and self._is_good_text(node.right)
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str) and _GOOD_TEXT_RE.fullmatch(node.value) is not None
        if _called(node) in ("set", "frozenset") and node.args:
            return self._is_good_text(node.args[0])
        return _LETTERS_RE.fullmatch(_dotted(node)) is not None or self._all_are(self._is_good_text, node)

    def _is_table(self, node: ast.expr) -> bool:
        """True for a dictionary (or a list) written in the code: what it has for a key is no input."""
        if isinstance(node, (ast.Dict, ast.List, ast.Tuple, ast.Set, *_COMPREHENSIONS)):
            return True
        if isinstance(node, ast.Call) and _called(node) in ("listdir", "iterdir", "glob"):
            return True
        if _called(node) in ("set", "frozenset", "keys", "values", "items", "dict"):
            inner = node.args[0] if node.args else _object_of(node)
            return inner is not None and self._is_table(inner)
        if self._values_of(node):
            return self._all_are(self._is_table, node)
        name = _dotted(node)  # it is in another file: NAMES, but not `request.GET`
        is_table = name[-3:].isupper() or _TABLE_RE.search(_last_name(node))
        return is_table and not re.search(r"(?i)client|session|http|api|request", name)

    def _is_ours(self, node: Optional[ast.AST], what: str) -> bool:
        """
        False for a table with something from outside in its "keys" or "values":
        `{"host": request.args["host"]}`, or `users` after `users[name] = 1`.
        """
        variable = self._variable(node) if _dotted(node) else (node,)
        key = "ours", what, *variable
        if key not in self._known:
            self._known[key] = True  # (it may be set to itself)
            parts = None
            if _dotted(node) and not isinstance(node, ast.Call):
                parts = [*self._sources_of(node), *self._filled.get((what, *variable), ())] or None
            elif isinstance(node, ast.Dict):
                parts = getattr(node, what)
            elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
                parts = node.elts
            elif isinstance(node, ast.DictComp):
                parts = [node.key if what == "keys" else node.value]
            is_ours = [self._is_ours(part, what) for part in parts if part] if parts is not None else [
                not self._may_have(node, "")
            ]
            self._known[key] = all(is_ours)
        return self._known[key]

    def _is_slash(self, nodes: list[ast.expr]) -> bool:
        """True for `os.sep` in `path.replace("/", os.sep)`: it still leads to other folders."""
        return any(_dotted(n) in ("os.sep", "os.path.sep", "sep") or self._text_of(n) in ("/", "\\") for n in nodes)

    def _is_regex(self, node: Optional[ast.expr]) -> bool:
        values = self._values_of(node) or [node]
        is_named = re.search(r"(?i)(?:^|_)(?:re|rx|regexp?|pattern)$", _last_name(node))
        return any(_called(v) == "compile" for v in values if v) or values == [node] and bool(is_named)

    def _is_plain(self, call: ast.Call) -> bool:
        """
        True for an answer that is no page: `Response(text, mimetype="text/plain")`, or
        `response.mimetype = "text/plain"` below it.
        """
        kinds = [k.value for k in call.keywords if re.search("type$", k.arg or "")]
        kinds += call.args[1:2] if _called(call).startswith(("HttpResponse", "HTMLResponse")) else []
        headers = [*call.args[1:], *(k.value for k in call.keywords if k.arg == "headers")]
        pairs = [pair for one in headers if isinstance(one, ast.Dict) for pair in zip(one.keys, one.values)]
        here = self._function_of(self._around[call][2])

        def is_here(value: Optional[ast.expr]) -> bool:
            return value is not None and self._function_of(self._around[self._statement_of(value)][2]) is here

        owner = _dotted(_object_of(call)).replace(".out", "")
        names = [owner] if owner.endswith("response") else []  # self.response.write(..)
        if owner == "self":  # self.set_header("Content-Type", "text/plain"), there or for all the answers of a class
            classes = [scope for scope in self._around[call][2] if isinstance(scope, ast.ClassDef)]
            classes += [self._classes[name] for name in self._bases_around(call) if name in self._classes]
            first = [f for one in classes for f in one.body if getattr(f, "name", "") in _FIRST_OF_PAGES]
            sets = [
                [tuple(n.args) for n in ast.walk(f) if _called(n) in ("set_header", "add_header") and len(n.args) == 2]
                for f in (here, *first)
            ]
            pairs += next(filter(None, sets), [])
        for name in [*names, *map(_dotted, _targets_of(self._around[call][0]))]:
            for field in ("mimetype", "content_type"):
                kinds += filter(is_here, self._values.get((self._tree, f"{name}.{field}"), ()))
            for its in self._puts_into(name) + self._puts_into(f"{name}.headers"):  # response.headers["Content-Type"] =
                pairs += [pair for pair in zip(*its) if is_here(pair[1])]
        kinds += [value for key, value in pairs if (self._text_of(key) or "").lower() == "content-type"]
        texts = filter(None, map(self._text_of, kinds))
        return any("/" in text and not re.search(r"html|xml|svg|script|\?", text) for text in texts)

    def _puts_into(self, name: str) -> list[list]:
        """The keys and the values that the code puts into a variable: `response["X-Id"] = number`."""
        if "puts" not in self._known:
            self._known["puts"] = by_name = {}
            for owner, *its in self._puts:
                by_name.setdefault(_dotted(owner), []).append(its)
        return self._known["puts"].get(name, [])

    def _is_row(self, node: Optional[ast.expr]) -> bool:
        """True for a variable with a row of a database, if the program saves it."""
        name = _dotted(node)
        is_user = re.fullmatch(r"current_user|(?:self\.)?request\.user|g\.user", name) is not None
        if not isinstance(node, ast.Name) and not is_user:
            return False
        values = self._values_of(node)  # (none in a part of a program)
        uses = self._read.get((self._variable(node)[0] or self._tree, name), ())
        is_row = is_user or not values or any(v and _ROWS_RE.fullmatch(_called(v)) for v in values)
        return any(map(self._is_stored, uses)) or is_row and self._has_commit

    def _is_saved(self, call: ast.Call) -> bool:
        """True for `User(name=name)`, if this object goes to a database."""
        above = self._around[call][0]
        target = (*_targets_of(above), None)[0]
        if isinstance(target, ast.Name) and not isinstance(above, ast.Delete):
            name = target.id
            scope = self._scope_of(name, self._around[call][2])
            return any(map(self._is_stored, self._read.get((scope, name), ())))
        return self._is_stored(call)

    def _is_stored(self, node: ast.expr) -> bool:
        """True for a row in `session.add(user)`, `session.add_all([user])` and `user.save()`."""
        above, field, _ = self._around[node]
        if isinstance(above, (ast.List, ast.Tuple, ast.ListComp, ast.GeneratorExp)):
            above, field, _ = self._around[above]
        if isinstance(above, ast.Attribute):
            call, field, _ = self._around[above]
            return field == "func" and above.attr in ("save", "insert") and not call.args
        store = _object_of(above)
        is_store = _STORE_RE.fullmatch(_last_name(store) or _called(store)) is not None
        return field == "args" and _called(above) in _STORES and is_store

    def _is_sql(self, node: ast.AST) -> bool:
        """True for the text of a query, or a variable that has one."""
        key = "is SQL", *(self._variable(node) if _dotted(node) else (node,))
        if key not in self._known:
            values = [v for v in self._values_of(node) if v and not self._is_added(v)]  # (`text +=` goes on)
            texts = [text[:3000] for text in map(self._text_of, values or [node]) if text]
            self._known[key] = texts != [] and all(
                _IS_QUERY_RE.match(text) and not _HTML_TAG_RE.search(text) for text in texts
            )
        return self._known[key]

    def _is_added(self, value: ast.expr) -> bool:
        return isinstance(self._around.get(value, (None,))[0], ast.AugAssign)

    def _pieces(self, node: ast.AST) -> Optional[list[ast.AST]]:
        """The parts of a text, or of a path, in their order. None if it isn't put together."""
        if isinstance(node, ast.JoinedStr):
            return [_in_text(part) if isinstance(part, ast.FormattedValue) else part for part in node.values]
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            pieces = []
            while isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
                pieces.append(node.right)
                node = node.left
            return [node, *reversed(pieces)]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            values = getattr(node.right, "elts", None) or getattr(node.right, "values", None) or [node.right]
            named = dict(zip(map(self._text_of, getattr(node.right, "keys", ())), values))
            text = self._text_of(node.left)
            if text is not None and not re.search(r"%[^di%]*[sra(]", text):
                return [node.left]
            return _put_in(text, r"%(?!%)(?:\(\w*\))?[^a-zA-Z%]*[a-zA-Z]", values, named) or [node.left, *values]
        name, owner = self._called(node) if isinstance(node, ast.Call) else "", _object_of(node)
        if name == "format" and owner is not None:
            values, named = [*node.args, *(k.value for k in node.keywords)], {k.arg: k.value for k in node.keywords}
            named.update((str(i), value) for i, value in enumerate(node.args))
            tables = [v for k in node.keywords if k.arg is None for v in (k.value, *self._values_of(k.value))]
            if tables[1:] and isinstance(tables[-1], ast.Dict) and len(tables) == 2:  # values = {"name": name}
                named.update(zip(map(self._text_of, tables[1].keys), tables[1].values))
            return _put_in(self._text_of(owner), r"\{[^{}]*\}", values, named) or [owner, *values]
        if name == "join" and len(node.args) == 1 and _last_name(owner) not in ("path", "shlex"):
            items = getattr(node.args[0], "elts", None) or self._keys_of(node.args[0])
            return [items[0], *items] if items else [node.args[0]] * 2
        if name in ("join", "urljoin") or _PATHS_RE.fullmatch(name):
            return [*node.args]
        return [owner, *node.args] if name in ("joinpath", "with_name") and owner is not None else None

    def _keys_of(self, node: ast.expr) -> list[ast.expr]:
        """What `values` and `values.keys()` go over, if the file says all that is in this dictionary."""
        items = _object_of(node) if _called(node) == "keys" else node
        name, dicts = _dotted(items), self._values_of(items)
        if not dicts or not all(isinstance(value, (ast.Dict, ast.DictComp)) for value in dicts):
            return []
        keys = [key for value in dicts for key in (value.keys if isinstance(value, ast.Dict) else [value.key])]
        keys += [what[0] for owner, what, _ in self._puts if _dotted(owner) == name]
        return keys if None not in keys and not self._added.get(name) else []

    def _has_query(self, node: ast.AST) -> bool:
        """True for an address, or a part of one, that has its `?` in the code."""
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str) and re.search("[?#]", node.value) is not None
        pieces = self._pieces(node)
        if pieces is not None:
            return any(map(self._has_query, pieces))
        return _dotted(node) != "" and self._all_are(self._has_query, node)

    def _is_in_query(self, node: ast.AST, value: ast.AST) -> bool:
        """
        True for what is put behind the `?` of an address, where it leads to no other site and
        to no other page: f"{SITE}/users?name={name}", `address + "&name=" + name`.
        """
        pieces = self._pieces(node) or []
        at = next((i for i, piece in enumerate(pieces) if any(part is value for part in ast.walk(piece))), 0)
        before = getattr(pieces[at - 1], "value", "") if at else ""
        is_next = isinstance(before, str) and re.search(r"&[\w.\[\]%-]+=$", before) is not None
        return is_next or any(map(self._has_query, pieces[:at]))

    def _text_given(self, node: ast.expr) -> str:
        """_text_of(), with `?` also for what `%`, `format()` and `+=` put into the text."""
        text = self._text_of(node) or ""
        return text if "?" in text else self._shown(node, []) or text

    def _shown(self, node: ast.AST, seen: list[str], is_open: bool = False) -> str:
        """See _text_given(). With `is_open`, `?` also for what the calls in the file give to a function."""
        if isinstance(node, ast.Constant):
            return str(node.value)
        name = _dotted(node)
        values = [value for value in self._values_of(node) if value is not None] if name not in seen else []
        if name and isinstance(self._variable(node)[0], _FUNCTIONS) and name in _parameters_of(self._variable(node)[0]):
            values = [] if is_open else values[:5]  # (what some of the calls give is enough)
        if isinstance(node, ast.Subscript) and not values:  # COMMANDS[action]
            tables = [value for value in self._values_of(node.value) if isinstance(value, ast.Dict)]
            values = [value for table in tables for value in table.values][:1]
        if isinstance(node, ast.Call) and self._may_call.get(node) and _called(node) not in seen:
            parts = [part for function in self._may_call[node] for part in ast.walk(function)]
            values = [part.value for part in parts if isinstance(part, ast.Return) and part.value][:1]
            name = _called(node)
        seen += [name] if name else []
        parts = values or self._pieces(node) or ()
        return "".join(self._shown(part, seen, is_open) for part in parts[:200]) or "?"

    def _joined(self, node: ast.expr, if_unknown: Optional[str] = None) -> Optional[str]:
        """The text of `f"a{b}"` and of `"a" + b`, see _text_of(). None, or `if_unknown`, for `a + "b"`."""
        if isinstance(node, ast.JoinedStr):
            parts = [part.value if isinstance(part, ast.FormattedValue) else part for part in node.values]
            return "".join(self._text_of(part) or "?" for part in parts)
        parts = []
        while isinstance(node, ast.BinOp):
            parts += [self._text_of(node.right) or "?"] if isinstance(node.op, ast.Add) else []
            node = node.left
        text = self._text_of(node) or if_unknown
        return text and text + "".join(reversed(parts))

    def _text_of(self, node: Optional[ast.AST]) -> Optional[str]:
        """The text of a string, as far as the code tells it: `?` for what is put into it."""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if _dotted(node) == "sys.executable":
            return "python"
        if isinstance(node, (ast.JoinedStr, ast.BinOp)):
            if ("text", node) not in self._known:
                self._known["text", node] = self._joined(node)
            return self._known["text", node]
        if isinstance(node, (ast.Await, ast.IfExp)):
            return self._text_of(node.value if isinstance(node, ast.Await) else node.body)
        if isinstance(node, ast.Call):
            is_in_it = _called(node) in _HAS_TEXT and node.args
            return self._text_of(node.args[0] if is_in_it else _object_of(node))
        key = "text", *self._variable(node)
        if key not in self._known:
            self._known[key] = None
            self._known[key] = next(filter(None, map(self._text_of, self._values_of(node))), None)
        return self._known[key]


def _children(node: ast.AST) -> Iterator[tuple[str, ast.AST]]:
    for field_name, value in ast.iter_fields(node):
        for child in value if isinstance(value, list) else [value]:
            if isinstance(child, ast.AST) and not isinstance(child, (ast.expr_context, ast.operator)):
                yield field_name, child


def _refusing(node: ast.AST) -> list[ast.Call]:
    """The calls that raise an exception for bad values: `n = int(text)`, or `validate_name(name)` alone."""
    if not isinstance(node, (ast.Expr, ast.Assign, ast.AnnAssign)) or node.value is None:
        return []
    alone = node.value.value if isinstance(node.value, ast.Await) else node.value
    calls = [part for part in ast.walk(node.value) if isinstance(part, ast.Call)]
    return [
        call for call in calls if _RAISES_RE.fullmatch(_called(call)) or _called(call) == "relative_to"
        or isinstance(node, ast.Expr) and call is alone and _CHECK_RE.search(_called(call))
    ]


def _ends_there(function: ast.AST) -> bool:
    """True for a function whose last statement is `raise ..` or `sys.exit()`."""
    last = function.body[-1]
    ends = isinstance(last, ast.Expr) and _ENDS_RE.fullmatch(_dotted(getattr(last.value, "func", None)))
    return isinstance(last, ast.Raise) or bool(ends)


def _is_static(function: ast.AST) -> bool:
    return any(_name_of(d) == "staticmethod" for d in function.decorator_list)


def _is_property(function: ast.AST) -> bool:
    return any(_name_of(d) in ("property", "cached_property") for d in function.decorator_list)


def _path_of(node: Optional[ast.expr]) -> Optional[ast.expr]:
    """`name` for `Path(name)`."""
    return node.args[0] if _PATHS_RE.fullmatch(_called(node)) and node.args else node


def _is_set_in(node: ast.AST, name: str) -> bool:
    """True if a variable, a field or `d["key"]` gets a new value (or none) there."""
    return any(
        isinstance(getattr(part, "ctx", None), (ast.Store, ast.Del)) and _dotted(part) == name
        for part in ast.walk(node)
    )


def _parts_in(target: ast.expr) -> list[ast.expr]:
    """The variables and the fields in `(a, self.b), *c`."""
    if isinstance(target, ast.Starred):
        return _parts_in(target.value)
    return [part for one in target.elts for part in _parts_in(one)] if hasattr(target, "elts") else [target]


def _value_for(name: str, targets: list[ast.expr], value: ast.expr) -> ast.expr:
    """What a statement sets a variable to: `y` for `b` in `a, b = x, y`."""
    values = getattr(value, "elts", ())
    for target in targets:
        parts = getattr(target, "elts", ())
        for part, its in zip(parts, values) if len(parts) == len(values) else ():
            if _is_set_in(part, name):
                return its
    return value


def _is_none(node: Optional[ast.AST]) -> bool:
    """True for `None` in the program (not for a value that isn't known)."""
    return isinstance(node, ast.Constant) and node.value is None


def _targets_of(node: ast.AST) -> list[ast.expr]:
    """What `a = b = ..` or `a: str = ..` sets."""
    if isinstance(node, ast.AnnAssign):
        return [node.target] if node.value else []
    return getattr(node, "targets", [])


def _sets(node: ast.AST, name: str) -> bool:
    """True for `name = ..`: the variable has only this value then."""
    is_assignment = isinstance(node, (ast.Assign, ast.AnnAssign))
    return is_assignment and any(_dotted(target) == name for target in _targets_of(node))


def _set_by_head(node: ast.AST, field: str, name: str) -> list[Optional[ast.expr]]:
    """What the head of a statement, or of a comprehension, sets a variable to for this part of it."""
    pairs: list[tuple] = []
    if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)) and field != "iter":
        pairs = [(node.target, node.iter)]
    elif isinstance(node, (ast.With, ast.AsyncWith)) and field == "body":
        pairs = [(item.optional_vars, item.context_expr) for item in node.items]
    elif isinstance(node, _COMPREHENSIONS) and field != "generators":
        pairs = [(loop.target, loop.iter) for loop in node.generators]
    elif isinstance(node, (ast.If, ast.While)) and field != "test":
        pairs = [(part.target, part.value) for part in ast.walk(node.test) if isinstance(part, ast.NamedExpr)]
    elif isinstance(node, ast.Lambda) and field == "body" and name in _parameters_of(node):
        return [None]
    return [value for target, value in pairs if target is not None and _is_set_in(target, name)]


def _is_told(pattern: Optional[ast.AST]) -> bool:
    """True for a pattern with nothing but constants: `case "start" | "stop":`."""
    kinds = ("MatchValue", "MatchOr", "MatchSingleton", "Constant", "Attribute", "Name", "Load")
    return pattern is not None and all(type(part).__name__ in kinds for part in ast.walk(pattern))


def _in_any_case(ends: list[Optional[int]]) -> Optional[int]:
    """What is known of a variable after one of several ways, or with several parts (see _Uses._after())."""
    is_new = any(end is not None and end & _NEW and end & _SAFE < _OTHER for end in ends)
    if None in ends:
        return _NEW if is_new else None
    return reduce(and_, (end & _SAFE for end in ends), _SAFE) | (_NEW if is_new else 0)


def _tell(error: Exception) -> None:
    if not isinstance(error, RecursionError):
        print(f"# uses not followed: {error!r}", file=sys.stderr)


def _starts_shell(words: list[str]) -> bool:
    """True for `sh`, `sudo` .. as the program, and for `docker exec web sh -c`."""
    return _SHELL_RE.fullmatch(words[0]) is not None or any(
        _SHELL_RE.fullmatch(word) and option in _CODE_OPTIONS for word, option in zip(words, words[1:])
    )


def _is_good_for(function: str, level: int, owner: str = "os") -> bool:
    """True if a value of this level does no harm in a call: any if nobody knows the function."""
    needs = _need_of(function, owner) or _need_of(function)
    needs = needs or reduce(or_, (_HARM_OF_WORDS.get(word, (0,))[0] for word in _words_in(function)), 0)
    if not needs:
        return level > 0 if _LOGGED_RE.fullmatch(function) else level & ~(_GOOD_LINE | _GOOD_REGEX) > 0
    return level & needs == needs


def _address_in(call: ast.Call) -> Optional[ast.AST]:
    """The argument with the address: `url` in `get(url)` and `request("GET", url)`, or `url=url`."""
    at = 1 if _called(call) in ("request", "stream") and len(call.args) > 1 else 0
    named = [keyword for keyword in call.keywords if keyword.arg in ("url", "uri", "location")]
    return (*named, *call.args[at:at + 1], None)[0]


def _need_of(function: str, owner: str = "os") -> int:
    """What a value has to be good for, to do no harm in a function: _GOOD_WORD for `system`."""
    return _harm_in(function, owner)[0]


def _harm_in(function: str, owner: str = "os") -> tuple[int, str]:
    """The same with what it is if the value isn't good for that: "CWE-078" for `system`."""
    found = ((need, what) for need, what, names in _DOES_HARM if names.fullmatch(function))
    others = (
        (need, what) for need, what, names, owners in _DOES_HARM_ON
        if names.fullmatch(function) and owners.fullmatch(owner)
    )
    return next(others, None) or next(found, (0, ""))


def _weakness_of(function: str, owner: str) -> str:
    """What a value can do in a function, see _Uses._weakness_at(): "CWE-078" for os.system."""
    if _LOGGED_RE.fullmatch(function) and _LOGS_RE.fullmatch(owner):
        return "CWE-117"
    if _READS_XML_RE.fullmatch(function) and _XML_RE.fullmatch(owner):
        return "CWE-611"
    is_loaded = _NO_COPY_RE.fullmatch(owner) and function in ("load", "loads", "Unpickler")
    if is_loaded or re.fullmatch("(?:unsafe_|full_)?load(?:_all)?", function):
        return "CWE-502"  # it can make any object
    if function == "setattr":
        return "CWE-915"  # ... or set any field of one
    if re.fullmatch("(?i)location|refresh", function):
        return "CWE-601"
    what = _harm_in(function, owner)[1] or _harm_in(function)[1]
    if what:
        return what
    words = [_HARM_OF_WORDS[word][1] for word in sorted(_words_in(function)) if word in _HARM_OF_WORDS]
    if len({*words}) > 1:
        return _category_of(words[0])  # fetch_file(name): is it an address, or a path?
    return words[0] if words else ""


def _category_of(what: str) -> str:
    """The code of the category for one of _WEAKNESSES, or for what is such a code already."""
    return _WEAKNESSES.get(what, what)


def _writes(node: ast.AST) -> bool:
    """True for `open(path, "wb")`, and for `path.write_bytes`."""
    if not isinstance(node, ast.Call):
        return isinstance(node, ast.Attribute) and node.attr.startswith("write_")
    modes = node.args[1:2] + [k.value for k in node.keywords if k.arg == "mode"]
    return any(re.search("[wax+]", str(getattr(mode, "value", ""))) for mode in modes)


def _words_in(name: str) -> set[str]:
    """`get`, `user` and `name` for `getUserName` or `get_user_name`."""
    return {word.lower() for word in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", name)}


def _object_of(call: Optional[ast.AST]) -> Optional[ast.expr]:
    """What a method is called on: `cur` for `cur.execute(..)`."""
    function = getattr(call, "func", None)
    return function.value if isinstance(function, ast.Attribute) else None


def _first_given(call: Optional[ast.AST]) -> Optional[ast.expr]:
    """The first argument of a call, None for anything else."""
    return call.args[0] if isinstance(call, ast.Call) and call.args else None


def _index_of(node: ast.AST) -> Optional[int]:
    """-1 for `names[-1]`."""
    try:
        return int(ast.literal_eval(getattr(node, "slice", None)))
    except (ValueError, TypeError):
        return None


def _dotted(node: Optional[ast.AST]) -> str:
    """`self.name` for these nodes, also `session['name']`: nothing if there is a call in it."""
    if isinstance(node, ast.Attribute):
        owner = _dotted(node.value)
        return owner and f"{owner}.{node.attr}"
    key = node.slice if isinstance(node, ast.Subscript) else None
    if isinstance(node, ast.Call) and _called(node) == "get" and node.args:  # session.get("name")
        key, node = node.args[0], node.func
        if "/" in str(getattr(key, "value", "")):  # requests.get("https://example.com")
            return ""
    if isinstance(key, ast.Constant) and isinstance(key.value, str):
        owner = _dotted(node.value) if hasattr(node, "value") else ""
        return owner and f"{owner}[{key.value!r}]"
    return getattr(node, "id", "")


def _names_at(node: ast.AST) -> list[tuple[str, ast.AST]]:
    """
    What a node has to do with a name in its row, also when it is no variable
    (`def name():`), and what is written there. A call has the name `call()`.
    """
    if isinstance(node, (ast.Name, ast.Attribute)):
        return [(_dotted(node), node)]
    if isinstance(node, ast.Call):
        method = [(f".{node.func.attr}()", node.func)] if isinstance(node.func, ast.Attribute) else []
        return [(f"{_dotted(node.func)}()", node.func), *method]
    if isinstance(node, ast.keyword):
        return [(f"{node.arg}=", node)]
    if isinstance(node, ast.alias):
        return [((node.asname or node.name).partition(".")[0], node)]
    if isinstance(node, ast.ImportFrom):
        return [((node.module or "").partition(".")[0], node)]
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return [(name, node) for name in node.names]
    name = getattr(node, "arg", None) or getattr(node, "name", None)
    return [(name, node)] if isinstance(name, str) else []


def _keys_in(node: ast.AST) -> list[Optional[ast.expr]]:
    """The keys that a statement sets: `x = {"a": 1}`, `x["a"] = 1`."""
    keys = [key for part in ast.walk(node) for key in getattr(part, "keys", ())]
    return keys + [part.slice for part in getattr(node, "targets", ()) if isinstance(part, ast.Subscript)]


def _is_text(node: Optional[ast.AST]) -> bool:
    """True for `str(value)` and `f"{value}"`."""
    return isinstance(node, ast.JoinedStr) or _called(node) == "str"


def _head_of(node: ast.AST) -> tuple[int, int]:
    """The rows of a statement. Of a function only the first ones, with what it says about itself."""
    body = getattr(node, "body", None)
    if not isinstance(body, list) or not body:  # (there is no body where a part of the code can't be read)
        return node.lineno, node.end_lineno + 1
    first = min(part.lineno for part in (node, *getattr(node, "decorator_list", ())))
    is_text = isinstance(body[0], ast.Expr) and isinstance(getattr(body[0].value, "value", None), str)
    return first, max(body[0].end_lineno + 1 if is_text else body[0].lineno, node.lineno + 1)


def _variables_in(target: ast.expr) -> tuple[str, ...]:
    return tuple(node.id for node in ast.walk(target) if isinstance(node, ast.Name))


def _given(function: ast.AST, call: ast.Call) -> dict[ast.AST, Optional[str]]:
    """The parameter that gets each argument of a call, None if it can't be told."""
    given = function.args
    names = [arg.arg for arg in given.posonlyargs + given.args]
    if names[:1] in (["self"], ["cls"]):
        del names[0]
    rest, more = (getattr(arg, "arg", None) for arg in (given.vararg, given.kwarg))
    found: dict[ast.AST, Optional[str]] = {}
    for i, argument in enumerate(call.args):
        is_known = not any(isinstance(a, ast.Starred) for a in call.args[:i + 1])
        found[argument] = (names[i] if i < len(names) else rest) if is_known else None
    names += (arg.arg for arg in given.kwonlyargs)
    for keyword in call.keywords:
        found[keyword] = keyword.arg if keyword.arg in names else more if keyword.arg else None
    return found


def _default_of(function: ast.AST, name: str) -> list[ast.expr]:
    """What a parameter is if a call doesn't give it."""
    given = function.args
    names = [arg.arg for arg in given.posonlyargs + given.args]
    found = dict(zip(reversed(names), reversed(given.defaults)))
    found.update((arg.arg, value) for arg, value in zip(given.kwonlyargs, given.kw_defaults) if value)
    return [found[name]] if name in found else []


def _is_verbose(call: ast.Call) -> bool:
    """True for `re.compile(.., re.VERBOSE)`: blanks and comments in the regex say nothing."""
    flags = [*call.args[1:], *(keyword.value for keyword in call.keywords if keyword.arg == "flags")]
    return any(_last_name(part) in ("VERBOSE", "X") for flag in flags for part in ast.walk(flag))


def _compact(regex: str) -> str:
    """The same regex without what is only there with re.VERBOSE."""
    signs = r"(\\.|\[\^?\]?(?:\\.|[^\\\]])*\])|\s+|#[^\n]*"
    return re.sub(signs, lambda m: m[1] or "", regex, flags=re.DOTALL)


def _is_check(name: str) -> bool:
    """True for a function that tells if a value is good: `isValid`, not `checkout` or `check_output`."""
    words = [word.lower() for word in re.findall(r"[A-Z]?[a-z]+|[A-Z]+", name)]
    return bool(words) and _DOES_MORE.isdisjoint(words) and (
        words[0] in _CHECKS or words[-1] in ("valid", "allowed", "exists") or {"has", "allowed"} <= {*words}
    )


@lru_cache(maxsize=2)
def _uses_in(source: str) -> Optional[_Uses]:
    try:
        return _Uses(source) if hasattr(ast, "unparse") else None  # (Python 3.8)
    except Exception as e:  # the rules go on without it: any use can do harm then
        print(f"# uses not read: {e!r}", file=sys.stderr)
        return None


# ---------------------------------------------------------------------------
# What a call gets, for the rules with "calls"
# ---------------------------------------------------------------------------
# These rules are about functions that can do harm, such as os.system(). They don't
# if all that they get is in the code, or was checked before. As for the name of a file
# or an address, `open(path)` opens what it is told to: it is `open(FOLDER + name)`
# that may open something else than a file of the folder.

# How well the code knows a value: it is in the code, it was checked (good for a name),
# it comes from elsewhere as a whole, or something from elsewhere is a part of it.
_KNOWN, _CHECKED, _WHOLE, _PUT_IN = 3, 2, 1, 0
_DEEPEST = 40  # variables that have the value of another one, in one go
_OUTSIDE_RE = _Regex(  # What comes from who uses the program, or
    r"(?!urllib\b)(?:\w+\.)*request(?:\W.*)?|(?:sys\.)?stdin(?:\W.*)?"
)
_INPUT_RE = _Regex(r"get_(?:query_|body_)?arguments?|get_json|recv(?:from)?|getvalue")
_SAME_SITE_RE = _Regex(  # The address that was asked for, which is one of the same site
    r"(?:\w+\.)*request\.(?:(?:base_|host_)?url|url_root|(?:full_)?path|referrer|get_full_path"
    r"|build_absolute_uri)(?:\.(?:replace|rstrip|lstrip|strip|path))?"
)
_SETTINGS_RE = _Regex(  # ... from who installs it
    r"(?i)(?:\w+\.)*(?:_*config(?:uration)?|cfg|conf|settings?|constants?|env|environ)(?:\W.*)?|__\w+__"
    r"|request\.(?:param|node)(?:\W.*)?"  # (of a test)
)
_OPTIONS_RE = _Regex(  # ... or starts it
    r"(?i)(?:self\.)?(?:args|opts?|options|flags|hparams)(?:\W.*)?|(?:sys\.)?argv(?:\W.*)?"
)
_MAKES_APP_RE = _Regex(r"(?i)\w*app(?:lication)?|flask|quart|sanic|fastapi|starlette|bottle|dash|celery|typer")
_MADE_HERE_RE = _Regex(  # Functions whose results nobody can choose,
    r"getenv|mk[ds]?temp|\w*Temporary(?:File|Directory)|gethostname|getpid|getuser|cwd|home|which"
    r"|get_data|\w*gettext(?:_\w+)?|_|choice|randint|perf_counter|time_ns|[ca]?s?c?time|strftime|isoformat"
    r"|system|machine|node|version|BytesIO|StringIO|iter_modules|walk_packages|entry_points"
    r"|get_absolute_url|get_settings|get_config"
)
_LISTS_RE = _Regex(  # that give names of files that exist, or what is in the files of the program,
    r"i?glob|rglob|listdir|scandir|walk|iterdir|read|readlines?|load|safe_load|reader|DictReader"
    r"|read_\w+|parse_(?:known_)?args|first|one|one_or_none|fetch(?:one|all|many|row|val)|\w*get_\w*or_404"
)
_OUTPUT_RE = _Regex(  # or what a command writes,
    r"check_output|get(?:status)?output|communicate|shell"
    r"|(?:\w+_)?(?:run|exec(?:ute)?)_(?:\w+_)?(?:cmd|command|ssh|shell|remote)\w*"
    r"|(?:\w+_)?(?:cmd|command|ssh|shell|cli)_(?:run|exec|execute|output)"
)
_NO_FILTER_RE = _Regex(r"escape\w*|(?:un)?quote_plus|clean|strip_?tags")  # that leave `../` as it is
_GOES_ON_RE = _Regex(r"compile|tqdm|track|islice|chain|product|sleep")  # or that give what they get
_ADDRESSES_RE = _Regex(  # ... and those that get an address: it is up to its host
    r"urlopen|urlretrieve|request|Request|get|post|put|patch|delete|head|options|\w*[Rr]edirect(?:Response)?"
)
_NO_HOST_RE = _Regex(r"(?i)\w*:?/{0,3}")
# What a row of a database, a date and a file have that nobody can choose
_NO_NAME_RE = _Regex(
    r"(?i)(?:\w+_)?(?:id|pk|uuid)|pid|year|month|day|hour|minute|second|stem|suffix|size|days|seconds|status_code"
    r"|(?:end_)?lineno|line_number|width|height|count|total|port"
)
_FILE_URL_RE = _Regex(  # photo.image.url
    r"(?i)(?:\w+\.)+(?:\w+_)?(?:image|img|photo|picture|avatar|file|logo|icon|thumb\w*|attachment|document|cover)\d?\.url"
)
_QUOTES_RE = _Regex(r"\breplace\(|\bsub\(|\btranslate\(|\bescape|\bshlex\b|\blist2cmdline\b|\bpipes\b|\bquote\((?!\w+\)(?: ->|:))")
_IN_NUMBERS_RE = _Regex(r".*[bcdoxXeEfFgGn%]|.*%[A-Za-z].*")  # f"{number:03d}", f"{day:%Y-%m-%d}"
_ROWS_OF_RE = _Regex(r"(?i)query$|objects$|client|redis|cache|session|db$|conn")  # .. have a get()
_NUMBER_TYPES = ("int", "float", "bool", "UUID", "date", "datetime")
_TWO_NAMES_RE = _Regex(r"move|copy\w*|link|symlink|rename|replace|join|insert")


class _Given:
    """What a call gets, as far as the file tells where it comes from."""

    def __init__(self, uses: _Uses, call: ast.Call, need: int = 0, what: Optional[ast.expr] = None):
        self._uses, self._call, self._what = uses, call, what
        self._is_address = not need and _ADDRESSES_RE.fullmatch(_called(call)) is not None
        need = need or _need_of(_called(call), uses._whose(call.func)) or _need_of(_called(call))
        self._need = need or _OTHER  # what the values must be good for
        # Of the variables and functions on the way, and those that are known from other calls
        self._levels: dict[tuple, int] = {}
        self._others = uses._levels[self._need, self._is_address]
        self._seen: set[tuple] = set()
        self._depth, self._later = 0, {}  # see _level()

    def has_value(self, only_joined: bool) -> bool:
        """True if something is put into the text, and nobody made it harmless."""
        return self.level() <= (_PUT_IN if only_joined else _WHOLE)

    def level(self) -> int:
        """How well the code knows the worst of what the call gets."""
        call, name = self._call, _called(self._call)
        values = call.args if _TWO_NAMES_RE.fullmatch(name) else call.args[:1]
        values = [self._what] if self._what else values
        address = _address_in(call) if self._is_address else None
        if address is not None:  # requests.request("GET", url), requests.get(url=url)
            values = [address.value if isinstance(address, ast.keyword) else address]
        values = values or [k.value for k in call.keywords if k.arg not in ("mode", "shell", "check")]
        whose = self._uses._whose(call.func)
        if (name == "create_subprocess_exec" or whose in ("pexpect", "pty")) and not self._what:
            values = self._code_in(self._command_of(call, whose))
        elif whose == "subprocess" and not name.startswith("get") and not self._what:
            shell = [k.value for k in call.keywords if k.arg == "shell"]
            if not shell or isinstance(shell[0], ast.Constant) and not shell[0].value:
                values = [part for value in values for part in self._code_in(value)]
        while True:  # (a variable may be set to something with its own value)
            before = {**self._levels}
            self._seen.clear()
            level = min(map(self._of, values), default=_KNOWN)
            todo = [*reversed(self._later)]  # (the last ones first: the others may need them)
            for key in todo:
                self._level(key, self._later[key])
                todo += [*self._later][len(todo):]
            if before == self._levels:  # (what only the first rounds looked at was a guess)
                self._others.update((key, self._levels[key]) for key in self._seen if key in self._levels)
                return level

    def _level(self, key: tuple, find: Callable) -> int:
        """That of a variable or of a function: the best one, until something on the way tells another."""
        if key in self._others:
            return self._others[key]
        if key not in self._seen and self._depth == _DEEPEST:  # (Python can't go on for ever)
            self._later[key] = find
        elif key not in self._seen:
            self._seen.add(key)
            self._depth += 1
            level = find()
            self._depth -= 1
            self._levels[key] = min(self._levels.get(key, _KNOWN), level)
        return self._levels.get(key, _KNOWN)

    @staticmethod
    def _command_of(call: ast.Call, whose: str) -> ast.expr:
        """`["sh", "-c", code]` for `create_subprocess_exec("sh", "-c", code)` and `pexpect.spawn("sh", ["-c", code])`."""
        words = [*call.args]
        if whose == "pexpect":
            words = words[:2] + [k.value for k in call.keywords if k.arg == "args"]
        if whose == "pty" and words:
            return words[0]
        return ast.List([item for word in words for item in getattr(word, "elts", [word])], ast.Load())

    def _code_in(self, value: ast.expr) -> list[ast.expr]:
        """What a program gets to run: `code` in `["sh", "-c", code]`. The rest are only arguments."""
        found = []
        for words in (value, *self._uses._values_of(value)):
            if _called(words) == "split":  # f"git push origin {branch}".split()
                is_shlex = self._uses._whose(words.func) == "shlex" and words.args
                text = words.args[0] if is_shlex else _object_of(words)
                found += [text] if self._of(text) == _PUT_IN else []
            lists = [words]
            while isinstance(lists[0], ast.BinOp):  # ["sh", "-c"] + [code]
                lists[:1] = [lists[0].left, lists[0].right]
            items = [item for part in lists for item in getattr(part, "elts", [part])]
            items += self._uses._added.get(_dotted(value), ())
            texts = [self._uses._text_of(item) or "sh" for item in items]  # (it may be one)
            at = next((i for i, text in enumerate(texts) if text in _CODE_OPTIONS and self._is_for_shell(texts[:i + 1])), None)
            while at is not None and {*texts[at + 1:at + 2]} & {*_CODE_OPTIONS}:  # ["bash", "-e", "-c", code]
                at += 1
            if at is None:
                found += self._code_for_far(items, texts)
            else:  # ["sh", "-c", code, "sh", name]: the rest is `$1`. It is all code for `cmd /c` and PowerShell
                found += items[at + 1:] if re.match("/|-[Cc]ommand", texts[at]) else items[at + 1:at + 2]
        return found

    @staticmethod
    def _is_for_shell(words: list[str]) -> bool:
        """True if the last option is of a shell: `bash -o pipefail -c`, not `ping -c` or `python -m pip install -e`."""
        *words, option = words
        if re.match("/|-[Cc]ommand", option):  # cmd /s /c, powershell -ExecutionPolicy Bypass -Command
            return any(map(_SHELL_RE.fullmatch, words))
        at = len(words) - 1
        while at > 0 and (words[at][:1] in "-+" or _WITH_WORD_RE.fullmatch(words[at - 1])):
            at -= 1
        return at >= 0 and _SHELL_RE.fullmatch(words[at]) is not None

    def _code_for_far(self, items: list[ast.expr], texts: list[str]) -> list[ast.expr]:
        """`command` in `["ssh", host, command]` and in `["adb", "shell", command]`: a shell gets it there."""
        names = [text.rpartition("/")[2] for text in texts]
        if "adb" in names and "shell" in names:
            code = items[names.index("shell") + 1:]
        elif "ssh" in names:
            at = names.index("ssh") + 1
            while at < len(texts) and texts[at].startswith("-"):  # -p 22
                at += 2 if re.fullmatch("-[bcDEeFIiJLlmOopQRSWw]", texts[at]) else 1
            code = items[at + 1:]
        else:
            return []
        return code if len(code) > 1 else [item for item in code if self._of(item) == _PUT_IN]  # (or it is not ours)

    def _of(self, node: Optional[ast.AST]) -> int:
        if node is None or isinstance(node, ast.Lambda):
            return _WHOLE
        if isinstance(node, (ast.Constant, ast.Compare)) or self._uses._is_number(node):
            return _KNOWN
        if self._uses._is_number_field(node):
            return _KNOWN
        if _dotted(node):
            level = self._of_variable(node, _dotted(node))
            is_plain = isinstance(node, ast.Attribute) and level != _KNOWN and (
                _NO_NAME_RE.fullmatch(node.attr) and self._is_field(node) or self._uses._is_last_part(node)
            )
            is_ours = re.fullmatch(r"(?:self\.)?app\.(?:title|version|name|description|import_name)", _dotted(node)) and (
                self._is_app(node.value)
            )
            if self._need == _GOOD_TEXT and (is_plain or is_ours or _FILE_URL_RE.fullmatch(_dotted(node))):
                return _KNOWN  # (there is no `<` in a number, nor in the address of a file)
            if self._need == _GOOD_TEXT and isinstance(node, ast.Attribute) and node.attr in ("errors", "media"):
                return _KNOWN  # f"{form.errors}": Django escapes them
            return max(level, _CHECKED) if is_plain else level
        pieces = self._uses._pieces(node)
        if pieces is not None:
            return self._of_pieces(pieces)
        if isinstance(node, ast.Call):
            return self._of_call(node)
        if isinstance(node, (ast.Subscript, ast.Attribute)):
            return max(self._of(node.value), _CHECKED if self._uses._is_last_part(node) else 0)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Sub, ast.BitAnd)):  # REQUIRED - set(names)
            return self._of(node.left) if isinstance(node.op, ast.Sub) else max(self._of(node.left), self._of(node.right))
        parts = [child for field, child in _children(node) if field not in ("test", "generators")]
        return min(map(self._of, parts), default=_KNOWN)

    def _is_app(self, node: ast.expr) -> bool:
        """True for `app`, if the file doesn't say that it is something else: `app = review.app`."""
        scope, name = self._uses._variable(node)[:2]
        is_given = isinstance(scope, _FUNCTIONS) and name in _parameters_of(scope)
        makers = [_called(value) if value is not None else "" for value in self._uses._values_of(node)]
        return not is_given and all(map(_MAKES_APP_RE.fullmatch, makers))

    def _is_field(self, node: ast.Attribute) -> bool:
        """True for `user.id`, if the file doesn't say what it is set to, or that it is any text."""
        uses, name = self._uses, _dotted(node)
        parts = [part for one in uses._classes_of(node.value) for part in uses._classes[one].body]
        fields = {_dotted(p.target): _last_name(p.annotation) for p in parts if isinstance(p, ast.AnnAssign)}
        is_text = fields.get(node.attr) == "str"  # class Item: id: str
        is_user = name.endswith(("request.user.id", "request.user.pk"))
        return not uses._values_of(node) and not is_text and (is_user or not _OUTSIDE_RE.fullmatch(name))

    def _of_variable(self, node: ast.expr, name: str) -> int:
        scope = self._uses._variable(node)[0]
        is_given = isinstance(scope, _FUNCTIONS) and name in _parameters_of(scope)  # def deploy(env)
        if _SETTINGS_RE.fullmatch(name) and not is_given:
            return _KNOWN
        if self._is_address and _SAME_SITE_RE.fullmatch(name):
            return _KNOWN
        if self._what is not None and self._need == _GOOD_TEXT and self._uses.is_error(node):
            return _CHECKED  # "Not found: " + str(e)
        is_made_here = name == "request" and self._uses._values_of(node)  # request = Request(url)
        if _OUTSIDE_RE.fullmatch(name) and not is_made_here:
            return _PUT_IN
        if name.startswith(("sys.argv", "argv")):
            return _CHECKED
        key = self._uses._variable(node)
        level = self._level((*key, self._uses._statement_of(node)), lambda: self._of_values(node, name, key))
        is_open = is_given and self._need == _GOOD_WORD  # def kubectl(*args): run_command("kubectl " + " ".join(args))
        return max(level, _CHECKED if _OPTIONS_RE.fullmatch(name) and not is_open else 0)

    def _of_values(self, node: ast.expr, name: str, key: tuple) -> int:
        uses, scope = self._uses, key[0]
        values = uses._set_before(node, [*uses._values.get(key, ()), *uses._added.get(name, ())])
        values += uses._filled.get(("values", *key), ())
        last = uses.set_right_above(node, name) if len(values) > 1 else None
        if last is not None and ("set by", *key) not in uses._known:
            uses._known[("set by", *key)] = by_row = {}
            for value in values:
                if value is not None:
                    by_row.setdefault(uses._statement_of(value), []).append(value)
        only = uses._known[("set by", *key)].get(last, []) if last is not None else []
        values = only or values  # text = escape(text)
        starts = (uses._text_of(v) or "?" for v in values if v is not None and not uses._is_added(v))
        is_open = not self._is_address or any(map(_NO_HOST_RE.fullmatch, starts))  # url = "http://"
        found = []
        for value in values:
            if value is not None and not self._is_good(node, name, value):
                level = self._level(("value", value), lambda: self._of(value))
                level = _WHOLE if level == _PUT_IN and self._is_own_site(name, value) else level
                is_more = level == _WHOLE and is_open and uses._is_added(value)  # path += name
                if is_more or level == _PUT_IN:
                    return _PUT_IN
                found.append(level)
        if only or self._is_good(node, name):  # (all else that it may have)
            return min(found, default=_KNOWN)
        loops = uses._loops.get(key, ())
        found += map(self._of, loops)
        if name.startswith("self.") and uses._is_record_field(node):  # (whoever makes the object sets it)
            found.append(_WHOLE)
        makers = [f for f in uses._functions.get(f"self.{_last_name(node)}", ()) if _is_property(f)]
        if makers and "." in name:
            return min([*found, self._returned_by(makers)])
        if isinstance(scope, _FUNCTIONS) and key[1] in _parameters_of(scope):
            return min([*found, self._of_parameter(scope, key[1])])
        if re.match(r"\w*", name).group(0) in uses._imported:
            return min(found, default=_KNOWN)
        if values.count(None) > len(loops):
            return min([*found, _WHOLE])
        if found:
            return min(found)
        if _FIXED_NAME_RE.fullmatch(name):
            return _KNOWN
        owner = _object_of(node) or getattr(node, "value", None)
        return self._of(owner) if owner is not None and _dotted(owner) not in ("self", "cls") else _WHOLE

    def _is_own_site(self, name: str, value: ast.expr) -> bool:
        """True for `self.url = f"http://{host}:{port}"` in `__init__`: a client gets its site from who makes it."""
        if not self._is_address or not name.startswith("self.") or value not in self._uses._around:
            return False  # (`host, self.url = parts` has no node of its own for each)
        if getattr(self._uses._function_of(self._uses._around[value][2]), "name", "") != "__init__":
            return False
        return all(self._of(piece) != _PUT_IN for piece in self._uses._pieces(value) or [value])

    def _is_good(self, node: ast.expr, name: str, value: Optional[ast.expr] = None) -> bool:
        """True if a value of the variable was checked before this use, or if it has another one by then."""
        uses = self._uses
        by = value and uses._statement_of(value)
        above = uses._around.get(value, (None,))[0]
        by = above if isinstance(above, ast.NamedExpr) else by
        if by and uses._function_of(uses._around[by][2]) is not uses._function_of(uses._around[node][2]):
            by = uses._tree  # (the same for all of another function)
        return uses._is_checked(node, name, by) & self._need == self._need

    def _of_parameter(self, function: ast.AST, name: str) -> int:
        """The same for a parameter: `year: int`, `path=Depends(find)`, or what the file gives to it."""
        uses = self._uses
        kind = uses._kinds.get((function, name))
        routes = [uses._text_of(d.args[0]) for d in function.decorator_list if _called(d) and d.args]
        number = rf"<(?:int|float|uuid):{name}>|<{name}:(?:int|float|uuid)>|\{{{name}:(?:int|float|uuid)\}}"
        if kind is not None and uses._is_number_type(kind):
            return _KNOWN
        is_list = isinstance(kind, ast.Subscript) and re.fullmatch(r"(?i)list|set|tuple|sequence|iterable", _last_name(kind.value))
        if is_list and uses._is_number_type(kind.slice):  # pids: list[int]
            return _KNOWN
        if self._need == _GOOD_WORD and any(type(getattr(one, "value", None)) in (int, float) for one in _default_of(function, name)):
            return _CHECKED  # def ping(count=3)
        number += rf"|<(?:int|uuid|slug):{name}>"  # path("<int:count>/", show)
        routes += [uses._text_of(call.args[0]) for call in uses._shown_by(function.name)]
        if any(text and re.search(number, text) for text in routes):
            return _KNOWN
        if uses._is_limited([kind, *_default_of(function, name)]) and self._is_for_page(function):
            return _KNOWN
        for maker in [maker for maker in function.decorator_list if _called(maker) in ("argument", "option")]:
            # @click.option("--mode", type=click.Choice(["a", "b"]))
            names = [(uses._text_of(arg) or "").lstrip("-").replace("-", "_") for arg in maker.args]
            types = [_called(k.value) or _last_name(k.value) for k in maker.keywords if k.arg == "type"]
            if name in names and any(re.fullmatch(r"(?i)choice|int\w*|float\w*|uuid|datetime", one) for one in types):
                return _KNOWN
        if function.name.startswith("test_") or uses._is_setup:
            return _CHECKED  # (the other tests, or the file, tell what it is)
        kinds = [part for k in (kind, *uses._values_of(kind)) if k for part in ast.walk(k)]
        makers = [part for part in (*kinds, *_default_of(function, name)) if _called(part) == "Depends"]
        if makers:
            names = [_dotted(part.args[0]) for part in makers if part.args]
            return self._returned_by([f for name in names for f in uses._functions.get(name, ())])
        if self._is_for_page(function):  # (in Django the addresses say `<int:question_id>`)
            is_number = not function.decorator_list and re.fullmatch(r"(?:\w+_)?(?:id|pk|uuid|num|number)|page|year|month|day", name)
            return _KNOWN if is_number and self._need == _GOOD_TEXT else _PUT_IN
        calls = uses._calls.get(function, ())
        pairs = [pair for call in calls for pair in _given(function, call).items()]
        given = [getattr(a, "value", a) if isinstance(a, ast.keyword) else a for a, n in pairs if n == name]
        is_private = function.name.startswith("_") and not function.name.endswith("__")
        is_example = any(map(self._is_example, given)) and not is_private
        if self._need == _GOOD_TEXT and all(isinstance(uses._function_of(uses._around[c][2]), _FUNCTIONS) for c in calls):
            is_example = False  # page("Not found")  (pages have fixed titles and messages)
        return _WHOLE if is_example or not given else max(_WHOLE, min(map(self._of, given)))

    def _is_example(self, value: ast.expr) -> bool:
        """True for what only shows how to call a function, `run("ls")` or `command = "ls"` and `run(command)`."""
        name = _dotted(value)
        values = [value] if not name or name.isupper() else self._uses._values_at(value)  # (`run(COMMAND)` is no example)
        return values != [] and all(isinstance(one, ast.Constant) for one in values)

    def _returned_by(self, functions: list[ast.AST]) -> int:
        """How well the code knows what these functions of the file return. (They may call themselves)"""
        def find() -> int:
            parts = [part for function in functions for part in ast.walk(function)]
            returned = [p.value for p in parts if isinstance(p, (ast.Return, ast.Yield)) and p.value]
            return min(map(self._of, returned), default=_WHOLE)

        return self._level(("returned", *functions), find)

    def _is_for_page(self, function: ast.AST) -> bool:
        """True for the function of a page, which gets parts of its address."""
        if not isinstance(function, _FUNCTIONS):
            return False
        first = (*(arg.arg for arg in function.args.args if arg.arg != "self"), "")[0]
        makers = {_name_of(d) for d in function.decorator_list}
        if function.name in _ROUTES and any("RequestHandler" in name for name in self._uses._bases_around(function)):
            return True  # def get(self, story_id)  (of Tornado)
        return first == "request" and "fixture" not in makers or not makers.isdisjoint(_ROUTES)

    def _of_call(self, call: ast.Call) -> int:
        uses, name, owner = self._uses, _called(call), _object_of(call)
        function = _dotted(call.func)
        if self._is_address and _SAME_SITE_RE.fullmatch(function) and all(map(uses._is_known, call.args)):
            return _KNOWN
        if _INPUT_RE.fullmatch(name) or _OUTSIDE_RE.fullmatch(function):
            return _PUT_IN
        if self._need == _GOOD_WORD and (_OUTPUT_RE.fullmatch(name) or function == "subprocess.run"):
            return _CHECKED  # container = run_cmd("docker ps -q")
        if self._need == _GOOD_WORD and uses._cleans(call) & _GOOD_WORD and "quote" in name and uses._has_in_it(call, _QUOTES_RE):
            return _KNOWN
        if uses._may_call.get(call):
            return self._returned_by(uses._may_call[call])
        parts = [value.body for value in uses._values_of(call.func) if isinstance(value, ast.Lambda)]
        parts += [a.value if isinstance(a, ast.keyword) else a for a in uses._fields_given(call)]
        if parts:  # path_of(name), Tool("ls", "/bin/ls")
            return min(map(self._of, parts))
        if _MADE_HERE_RE.fullmatch(name) or _OURS_RE.fullmatch(name):
            return _KNOWN
        if name in ("Markup", "mark_safe") and self._need == _GOOD_TEXT and call.args:
            return self._of(call.args[0])  # Markup("<br>")
        if name.endswith("get") and owner is not None and _SETTINGS_RE.fullmatch(_dotted(owner)):
            return self._of(owner)  # self.configuration.safe_get("pool")
        if self._need == _GOOD_TEXT and (
            _called(owner) == "super" and name.startswith("render")
            or name in ("render_to_string", "render_template", "render_template_string")
        ):
            return _KNOWN  # (a part of a page, with its values escaped)
        if uses._cleans(call) & self._need == self._need or uses._record(name, call, call) == []:
            return _KNOWN
        is_method = owner is not None and _dotted(owner) not in {*uses._imported, "os.path"}
        if name == "group" and is_method and uses._good_group(call) & self._need == self._need:
            return _KNOWN
        if name == "replace" and call.args and uses._text_of(call.args[0]) == "/" and not uses._is_slash(call.args[1:2]):
            return _CHECKED
        if name == "Request" and self._is_address and call.args:
            return self._of(call.args[0])
        given = [*call.args, owner] if is_method else call.args
        if name in ("findall", "finditer", "split") and uses._is_regex(owner):  # WORD_RE.findall(text)
            texts = uses._regex_texts(call) if name != "split" else [None]
            is_good = all(text and _stops(text, "fullmatch", hostile=_HOSTILE_VALUES) for text in texts)
            return _KNOWN if is_good else min(map(self._of, call.args), default=_WHOLE)
        if name == "get" and is_method and _ROWS_OF_RE.search(_dotted(owner)):  # Rule.query.get(rule_id)
            return _CHECKED
        if name == "replace" and is_method and len(call.args) > 1:  # "convert IN a.png".replace("IN", name)
            return self._of_pieces([owner, call.args[1]])
        if _DECODES_RE.fullmatch(name) and not all(map(uses._is_known, call.args)):
            return min([_WHOLE, *map(self._of, call.args)])  # (what was checked before says nothing)
        if name == "open" and given and not function.startswith("tarfile."):  # exec(open("version.py").read())
            is_code = (uses._text_of((uses._pieces(given[0]) or given)[-1]) or "").endswith(".py")
            return max(self._of(given[0]), _CHECKED) if is_code else _CHECKED
        if _LISTS_RE.fullmatch(name):
            return max(min(map(self._of, given), default=_CHECKED), _CHECKED) if name == "read" else _CHECKED
        if is_method:
            return self._of(owner) if _PART_OF_IT_RE.fullmatch(name) else _WHOLE
        if any(known.fullmatch(name) for known in (_SAME_VALUE_RE, _NO_FILTER_RE, _GOES_ON_RE)):
            level = min(map(self._of, [*call.args, *(k.value for k in call.keywords)]), default=_KNOWN)
            return max(level, _CHECKED) if name == "basename" else level
        return _WHOLE

    def _of_pieces(self, pieces: list[ast.AST]) -> int:
        level, before, others = _KNOWN, "", _KNOWN
        if pieces and _called(pieces[0]) in ("getcwd", "cwd"):  # os.path.join(os.getcwd(), path)
            is_slash = self._uses._text_of([*pieces, None][1]) in ("/", "\\")
            pieces = pieces[2 if is_slash else 1:]
        elif pieces[1:] and self._need == _GOOD_PATH and self._uses._text_of(pieces[0]) in ("/", "./"):  # "/" + path
            pieces = pieces[1:]
        for i, piece in enumerate(pieces):
            found = self._of(piece)
            if i and self._is_address and not _NO_HOST_RE.fullmatch(before):  # (its host is before it)
                found = max(found, _WHOLE)
            elif (i or self._need == _GOOD_TEXT and len(pieces) > 1) and found == _WHOLE:
                found = _PUT_IN
            level, others = min(level, found), min(others, found) if i else others
            before += (self._uses._text_of(piece) or "?") if self._is_address else ""
        is_quoted = self._need == _GOOD_WORD and any(
            _called(piece) == "quote" and self._uses._has_in_it(piece, _QUOTES_RE) for piece in pieces[1:]
        )
        return _KNOWN if is_quoted and others == _KNOWN else level  # command.format(name=quote(name))


def _in_text(part: ast.FormattedValue) -> ast.expr:
    """What is put into an f-string: only a number for `{number:03d}`, only a date for `{day:%Y}`."""
    form = "".join(str(getattr(v, "value", "")) for v in getattr(part.format_spec, "values", ()))
    return ast.Constant(0) if _IN_NUMBERS_RE.fullmatch(form) else part.value


def _put_in(
    text: Optional[str], places: str, values: list[ast.expr], named: dict[Optional[str], ast.expr]
) -> Optional[list[ast.AST]]:
    """The parts of `"https://%s/users" % host`, in their order. None if they can't be told."""
    parts, forms = (re.split(places, text), re.findall(places, text)) if text else ([], [])
    names = [m.group(1) for form in forms for m in [re.match(r"(?:\{|%\()(\w+)", form)] if m]
    if len(names) == len(forms) and all(name in named for name in names):  # "{b}{a}".format(a=1, b=2)
        values = [named[name] for name in names]
    if len(forms) != len(values):
        return None
    is_number = [re.search(r"^%.*[diouxXeEfFgG]$|:[^{}]*[bcdoxXeEfFgGn%]\}$", form) for form in forms]
    values = [ast.Constant(0) if known else value for known, value in zip(is_number, values)]
    pairs = zip(map(ast.Constant, parts), [*values, None])
    return [part for pair in pairs for part in pair if part is not None and getattr(part, "value", 1) != ""]


# ---------------------------------------------------------------------------
# What only the structure of the code tells, for the rules with "scan": "code"
# ---------------------------------------------------------------------------
# Each of these gives the nodes that are wrong, for a rule to report their rows.

_LOCKS_RE = _Regex(  # (those of redis_lock, portalocker or etcd are shared by their name)
    r"(?:(?:threading|_?thread|multiprocessing|asyncio|gevent(?:\.lock)?|eventlet\.semaphore|anyio|trio)\.)?"
    r"(?:R?Lock|(?:Bounded)?Semaphore|allocate_lock)"
)
_MAKES_KEYS_RE = _Regex(  # .. and which argument is the size (the only sizes of ECDSA are good)
    r"(?:.*\.)?(?:(?P<second>rsa\.generate_private_key|dh\.generate_parameters)"
    r"|\w*(?:RSA|(?<!EC)DSA|DSS)(?:Key)?\.(?:generate|gen_key)"
    r"|rsa\.newkeys|dsa\.generate_(?:private_key|parameters))"
)
_SECRETS_RE = _Regex(  # one of them: `tokens` and `hashes` are lists of other things
    r"(?i)(?:\w*_)?(?:passw(?:or)?d|passphrase|pwd|pw|token|secret|hash|digest|hmac|signature|(?:api|secret)_?key"
    r"|(?:user|correct|real|stored|typed|input)_pass|(?:expected|computed|calculated|given|received)_(?:mac|tag))"
    r"(?:_?(?:bytes|str|hash|hex|\d))?|pass_?"
)
_SIGNS_RE = _Regex(r"(?i)hmac|auth|passw|request|secret|sign|verif|check|session|log_?in|api_?key|csrf|jwt")
_EXPECTED_RE = _Regex(r"(?i)(?:expected|real|correct|provided|given|received|computed|calculated|supplied)(?:_\w+)?")
_NOT_SIGNS_RE = _Regex(r"(?i)\w*signature\w*|(?:un|as)?signed|sign_?bit|design\w*")
_FAST_HASH_RE = _Regex(
    r"(?:hashlib\.)?(?:sha(?:224|256|384|512|3_\d+)|blake2[bs])|(?:Crypto(?:dome)?\.Hash\.)?SHA(?:224|256|384|512)\.new"
)
_FAST_HASH_NAME_RE = _Regex(r"(?i)sha-?(?:224|256|384|512)")
_SLOW_HASH_RE = _Regex(
    r"(?i)bcrypt|argon2|scrypt|pbkdf2|hashpw|passwordhasher|cryptcontext|\bpwhash\.|generate_password_hash|make_password"
)
_EXCHANGES_RE = _Regex(r"(?i)hkdf|c?nonce|challenge|scramble")  # HTTP digest authentication, and others
_CIPHERS_RE = _Regex(r"AES\w*|ChaCha20\w*|Fernet")
_PASSWORD_RE = _Regex(  # the name of a password, not `hashed_password` nor `password_file`
    r"(?!(?i:.*(?:hash|crypt|digest|stored)))(?:(?:\w*_)?(?i:passw(?:or)?d|pwd|passphrase|passcode|pw|pswd|psw)"
    r"(?:_?(?i:bytes|b|text|str|string|plain|raw|input|encoded|utf_?8|salted|with_salt|\d))?"
    r"|[a-z]\w*Pass(?:word|phrase))"
)
_HASHES_PASSWORDS_RE = _Regex(  # `hash_password(plain)`, `set_password(self, raw)`
    r"_*(?:(?:hash|set|check|verify|validate|save|make|encrypt|encode|store|compute|create|get)_)+(?:\w+_)?"
    r"(?:password|passwd|pwd|pw)s?(?:_(?:hash|digest|sha\d+))?|(?:password|passwd|pwd|pw)_(?:hash|digest|encode|verify|check)\w*"
)
_PLAIN_RE = _Regex(r"(?i)(?:raw|plain|clear)(?:_?(?:text|str|value|pass|pw))?|text|value|string|s|p|pass_?|candidate|attempt")
_NO_PASSWORD_RE = _Regex(  # what makes something else: `password = sha256(password)`
    r"(?i).*(?:hash|crypt|digest|sha_?\d|md5|derive|kdf|token|generat|random|choice|uuid|cwd).*"
)
_SAME_TEXT_RE = _Regex(
    r"\w*encode|decode|bytes|bytearray|str|unicode|[lr]?strip|join|format|normalize|\w+_(?:bytes|text|str)|\w*escape"
    r"|lower|upper|casefold|title|capitalize|swapcase|[lr]just|zfill|get_secret_value"
)
_SAME_MAC_RE = _Regex(  # `"sha256=" + base64.b64encode(mac.digest()).decode()`
    r"(?:hex)?digest|finalize|hex|encode|decode|\w*b(?:16|32|64)encode|encodebytes|hexlify|bytes|str"
    r"|lower|upper|[lr]?strip|join|format|to_bytes|to_str|force_(?:bytes|str|text)"
)
_MAKES_MAC_RE = _Regex(r"(?:.*\.)?(?:hmac\.(?:new|digest|HMAC)|HMAC\.new)")
_RUNS_CODE_RE = _Regex(
    r"(?:builtins\.|__builtin__\.)?(?:exec|eval)|(?:os|posix|nt)\.(?:system|popen|exec\w+|spawn\w+)|pty\.spawn"
    r"|(?:subprocess|commands)\.(?:Popen|run|call|check_call|check_output|getoutput|getstatusoutput)"
)
_DATABASES_RE = _Regex(
    r"(?i)(?:connect|(?!\w*(?:smb|ssh|https?|ftp|imap|smtp|ldap))\w*(?:connection|pool)|(?:mysql|postgresql)database)"
)
_NO_PASSWORD_AT_RE = _Regex(r"(?:mysql|mariadb|postgres(?:ql)?|mssql|oracle)(?:\+\w+)?://[\w.-]+:?@[^/\s@]")
_DATABASE_PASSWORD_RE = _Regex(r"(?P<of>(?:MYSQL|MARIADB|POSTGRES(?:QL)?|PG|MSSQL|ORACLE|DB)_)(?:DATABASE_)?(?:PASSWORD|PASSWD|PASS)")
_LEAVES_LOOP = (
    ast.Break, ast.Return, ast.Raise, ast.Yield, ast.YieldFrom, ast.Await, ast.AsyncFor, ast.AsyncWith
)
_ORDERS = (ast.Lt, ast.LtE, ast.Gt, ast.GtE)
_GIVES_LIST = (ast.Attribute, ast.Starred, ast.Assign, ast.keyword, ast.Tuple, ast.List, ast.Set, ast.Dict)
_ONLY_ADDS = (*_ADDS, "appendleft", "extendleft", "put")
_ONLY_TAKES = ("pop", "popleft", "popitem", "remove", "discard", "clear", "sort", "reverse")
_LOOKS_AT = frozenset(  # functions that don't change what they get
    "len print str int float range sum min max enumerate sorted zip list tuple set isinstance abs repr format round"
    " any all bool type id hash map filter reversed".split()
)


def _inside_loop(loop: ast.stmt) -> list[ast.AST]:
    return [part for row in loop.body for part in ast.walk(row)]


def _own_locks(uses: _Uses) -> Iterator[ast.AST]:
    """`lock = Lock()` in the function that takes it, or `with Lock():`. Nobody else has it: it keeps nobody out."""
    def makes_lock(node: Optional[ast.AST]) -> bool:
        is_lock = _called(node) != "" and _LOCKS_RE.fullmatch(uses._whole_name(node.func)) is not None
        return is_lock and _called(node) not in uses._classes

    def is_taken(read: ast.AST) -> Optional[bool]:
        """True for `lock.acquire()`. None if somebody else gets the lock there: `Thread(target=lock.acquire)`."""
        user, _, scopes = uses._around[read]
        if isinstance(user, ast.withitem):
            return True
        call, field, _ = uses._around.get(user, (None, "", ()))
        if field != "func" or _last_name(user) not in ("acquire", "release") or isinstance(scopes[-1], ast.Lambda):
            return None
        above = uses._around[call][0]
        is_given = isinstance(above, (ast.Call, ast.keyword, ast.List, ast.Tuple)) and _called(above) != "wait_for"
        return None if is_given else user.attr == "acquire"

    for node in uses._around:
        if isinstance(node, ast.withitem) and makes_lock(node.context_expr):
            yield node.context_expr
        elif _called(node) == "acquire" and makes_lock(_object_of(node)):
            yield node
    # (the functions of a file, and other files, may take one that isn't made by a function)
    is_script = not uses._functions and not uses._classes and "fork" not in map(_called, uses._may_call)
    for (scope, name), values in [*uses._values.items()]:
        reads = uses._read.get((scope, name), ())
        if not reads or not values or not all(map(makes_lock, values)):
            continue
        if any(len(_targets_of(uses._statement_of(value))) > 1 for value in values):  # lock = self.lock = Lock()
            continue
        here = {uses._function_of(uses._around[one][2]) for one in (*reads, *values)}
        if name.isidentifier():
            is_own = here == {scope} and (is_script or scope is not uses._tree)
        else:  # self.lock = Lock()
            is_own = name.startswith("self.") and len(here) == 1 and all(
                isinstance(one, _FUNCTIONS) and one.name not in ("__init__", "__post_init__", "setUp", "run") for one in here
            )
        around = [one for value in values for one in uses._all_around(uses._statement_of(value))]
        tested = [part for one in around if isinstance(one, ast.If) for part in ast.walk(one.test)]
        if any(name.rpartition(".")[2] in (_last_name(part), uses._text_of(part)) for part in tested):
            continue  # if not hasattr(self, "lock"): self.lock = Lock()
        found = [is_taken(read) for read in reads] if is_own else []
        if True in found and None not in found:
            yield values[0]


def _leaves(uses: _Uses, loop: ast.While) -> bool:
    """True if something in a loop may end it, as `break`, but not that of a loop inside it."""
    todo = [(node, False) for node in loop.body]
    while todo:
        node, is_deeper = todo.pop()
        if isinstance(node, (*_FUNCTIONS, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(node, _LEAVES_LOOP) and not (is_deeper and isinstance(node, ast.Break)):
            return True
        if isinstance(node, ast.Call) and (uses._never_returns(node) or _called(node) == "next" and len(node.args) == 1):
            return True
        is_loop = isinstance(node, _LOOPS)
        todo += [(child, is_deeper or is_loop and field != "orelse") for field, child in _children(node)]
    return False


def _endless_loops(uses: _Uses) -> Iterator[ast.AST]:
    """
    `while i < n:` if nothing in it changes `i` or `n`, nor leaves it. If `tries = 0` never
    changes, the loop is reported even if something may leave it: the limit doesn't work.
    """
    def is_plain_value(node: Optional[ast.AST]) -> bool:  # that nothing but a new one can change
        if isinstance(node, (ast.BinOp, ast.UnaryOp)):
            return all(is_plain_value(part) for _, part in _children(node) if isinstance(part, ast.expr))
        if isinstance(node, ast.Call):
            is_same = _called(node) in ("strip", "lower", "upper") and is_plain_value(_object_of(node))
            return is_same or _called(node) in ("int", "float", "str", "len", "input", "raw_input", "getpass", "round")
        is_known = isinstance(node, (ast.Constant, ast.JoinedStr))
        return is_known or isinstance(node, ast.Name) and uses._all_are(is_plain_value, node)

    def stays(loop: ast.While, node: ast.Name, is_order: bool) -> bool:
        here, scope = uses._function_of(uses._around[loop][2]), uses._variable(node)[0] or uses._tree
        if node.id in uses._setters or scope not in (here, uses._tree):
            return False
        if scope is not here and len(uses._values_of(node)) != 1:  # (the main part may change it, for a thread)
            return False
        inside = _inside_loop(loop)
        if any(getattr(part, "id", "") == node.id and not isinstance(part.ctx, ast.Load) for part in inside):
            return False
        is_object = any(  # visited.add(name), subtract(a, b, out=error)
            _dotted(part.value) == node.id for part in inside if isinstance(part, (ast.Attribute, ast.keyword))
        )
        return is_plain_value(node) or is_order and not is_object

    def may_end(loop: ast.While, tests: list[ast.Compare], name: str) -> bool:
        """True if something outside of `while len(x) < 9:` may add to the list, or take from it for `len(x) > 0`."""
        here, inside = uses._function_of(uses._around[loop][2]), {*_inside_loop(loop)}
        node = next(part for part in ast.walk(loop.test) if _dotted(part) == name)
        is_own, sides = uses._variable(node)[0] is here, set()
        for test in tests:
            is_less, is_more = (isinstance(test.ops[0], kinds) for kinds in ((ast.Lt, ast.LtE), (ast.Gt, ast.GtE)))
            if _called(test.left) != "len":  # while 9 > len(x):
                is_less, is_more = is_more, is_less
            sides.add("longer" if is_less else "shorter" if is_more else "")
        no_help = _ONLY_ADDS if sides == {"shorter"} else _ONLY_TAKES if sides == {"longer"} else ()
        for part in ast.walk(here if is_own else uses._tree):
            if part in inside or part not in uses._around or _dotted(part) != name:
                continue
            above, field, scopes = uses._around[part]
            if isinstance(above, ast.Attribute):  # queue.append(job)
                if above.attr not in no_help and above.attr not in ("index", "count", "copy"):
                    return True
            elif isinstance(above, ast.Subscript) and field == "value":
                if not isinstance(above.ctx, ast.Load):
                    return True
            elif is_own:  # Thread(target=work, args=(results, 10)).start()
                is_given = isinstance(above, ast.Call) and _called(above) not in _LOOKS_AT or isinstance(above, _GIVES_LIST)
                is_before = uses._order[uses._statement_of(part)] < uses._order[loop]
                if is_given and is_before and isinstance(getattr(part, "ctx", None), ast.Load):
                    return True
            elif not isinstance(getattr(part, "ctx", ast.Load()), ast.Load):  # self.queue = []
                if isinstance(uses._function_of(scopes), _FUNCTIONS) and uses._function_of(scopes).name != "__init__":
                    return True
        waits = any(_called(part) in ("sleep", "wait", "join") for part in inside)
        return waits and isinstance(here, _FUNCTIONS) and name in _parameters_of(here)  # (who called it may do that)

    def is_same_list(loop: ast.While, name: str) -> bool:
        parts = [part for part in _inside_loop(loop) if part in uses._around]
        if "." in name and any(_dotted(_object_of(part)) in ("self", "cls") for part in parts):
            return False
        for part in [part for part in parts if _dotted(part) == name]:
            above, field, _ = uses._around[part]
            is_changed = isinstance(above, ast.Subscript) and field == "value" and not isinstance(above.ctx, ast.Load)
            is_given = isinstance(above, ast.Call) and _called(above) not in _LOOKS_AT
            is_given = is_given or isinstance(above, _GIVES_LIST)  # Thread(target=work, args=(results, number))
            if is_changed or is_given or not isinstance(part.ctx, ast.Load):
                return False
        return True

    for loop in [node for node in uses._order if isinstance(node, ast.While)]:
        names, lists, others, todo = {}, set(), [], [loop.test]
        while todo:
            part = todo.pop()
            if isinstance(part, ast.Name):
                names[part.id] = part
            elif _called(part) == "len" and len(part.args) == 1 and _dotted(part.args[0]):
                lists.add(_dotted(part.args[0]))
            elif isinstance(part, (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.BinOp)):
                todo += [child for _, child in _children(part) if isinstance(child, ast.expr)]
            elif not isinstance(part, ast.Constant):
                others.append(part)
        tests = [part for part in ast.walk(loop.test) if isinstance(part, ast.Compare)]
        orders = [test for test in tests if all(isinstance(op, _ORDERS) for op in test.ops)]
        if others or not tests or not (names or lists):  # (`while running:` goes on for ever on purpose)
            continue
        is_order = orders == [loop.test] and not lists
        if not all(stays(loop, node, is_order) for node in names.values()):
            continue
        if not all(is_same_list(loop, name) for name in lists):
            continue
        inside = _inside_loop(loop)
        if lists and names and not any(
            isinstance(p, ast.Subscript) and _dotted(p.value) in lists and _dotted(p.slice) in names for p in inside
        ):
            continue  # only `while i < len(x):` with x[i] in it
        if lists and not names:  # while len(queue) > 0:
            if not any(_dotted(part) in lists for part in inside) or any(may_end(loop, tests, name) for name in lists):
                continue
        if _leaves(uses, loop):
            here = uses._function_of(uses._around[loop][2])
            sides = [side for test in orders for side in (test.left, *test.comparators) if isinstance(side, ast.Name)]
            own = [side for side in sides if (uses._variable(side)[0] or uses._tree) is here]
            if not any([type(getattr(v, "value", None)) for v in uses._values_of(one)] in ([int], [float]) for one in own):
                continue
        yield loop


def _is_dict_or_list(uses: _Uses, node: ast.expr) -> str:
    """What the values and the type of a variable say that it is, or nothing."""
    values, kind = [value for value in uses._values_of(node) if value is not None], uses._kinds.get(uses._variable(node))
    words, makers = ast.unparse(kind) if kind is not None else "", {_called(value) for value in values}
    dicts = {"dict", "defaultdict", "Counter", "OrderedDict", "ChainMap"}
    if re.search(r"(?i)dict|mapping|counter", words) or makers & dicts or any(isinstance(v, (ast.Dict, ast.DictComp)) for v in values):
        return "dict"
    lists = {"list", "split", "sorted", "read", "splitlines", "readlines"}
    are_lists = [isinstance(v, (ast.List, ast.ListComp, ast.Tuple, ast.Constant)) or _called(v) in lists for v in values]
    is_list = re.search(r"(?i)list|sequence|tuple|\bstr\b|bytes|array", words) or values != [] and all(are_lists)
    return "list" if is_list else ""


def _past_the_end(uses: _Uses) -> Iterator[ast.AST]:
    """
    `x[i]` in `while i <= len(x):` or in `for i in range(len(x) + 1):`, and `x[i + 1]` in
    `for i in range(len(x)):` or in `for i, item in enumerate(x):`
    """
    def is_only_if(node: ast.AST, loop: ast.AST) -> bool:
        """True for `if x[i] in WITH_ONE_MORE: value = x[i + 1]`, and for what is below `if ..: continue`."""
        while node in uses._around and node is not loop:
            below, (node, field, _) = node, uses._around[node]
            rows = getattr(node, field, None)
            above = rows[:rows.index(below)] if isinstance(below, ast.stmt) and isinstance(rows, list) else ()
            if isinstance(node, _CASE) or isinstance(node, (ast.If, ast.IfExp, ast.BoolOp)) and field != "test":
                return True
            if any(isinstance(row, ast.If) and isinstance(row.body[-1], _LEAVES) for row in above):
                return True
        return False

    def goes_by_one(index: str, inside: list[ast.AST]) -> bool:  # `i += 1`, and nothing else
        sets = [p for p in inside if _dotted(p) == index and not isinstance(getattr(p, "ctx", ast.Load()), ast.Load)]
        rows = [ast.unparse(uses._statement_of(p)) for p in sets]
        return len(rows) == 1 and rows[0] in (f"{index} += 1", f"{index} = {index} + 1")

    def is_as_long(part: ast.AST, name: str) -> bool:  # `x = sorted(x)`, `x = [int(n) for n in x]`
        value = getattr(uses._statement_of(part), "value", None)
        if isinstance(value, ast.ListComp):
            loops = value.generators
            return len(loops) == 1 and not loops[0].ifs and _dotted(loops[0].iter) == name
        if isinstance(value, ast.Subscript) and isinstance(value.slice, ast.Slice):
            return _dotted(value.value) == name and value.slice.lower is value.slice.upper is None
        return _called(value) in ("sorted", "list", "tuple", "array", "asarray") and _dotted(_first_given(value)) == name

    def is_longer(size: ast.expr, loop: ast.AST, name: str) -> bool:  # `n = len(x)`, and `x = " " + x` before the loop
        first, last = (uses._order[uses._statement_of(node)] for node in (size, loop))
        parts = [part for part in ast.walk(uses._function_of(uses._around[size][2])) if _dotted(part) == name]
        changes = [
            part for part in parts if part in uses._around and not isinstance(getattr(part, "ctx", ast.Load()), ast.Load)
            and not is_as_long(part, name) or getattr(uses._around.get(part, (None,))[0], "attr", "") in _ADDS
        ]
        return any(first <= uses._order[uses._statement_of(part)] < last for part in changes)

    for loop in [node for node in uses._around if isinstance(node, (ast.For, ast.While, ast.comprehension))]:
        what, items, index, is_more, start = None, None, "", False, None
        test = getattr(loop, "test", None)
        test = test.values[0] if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) else test
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], _ORDERS):
            left, what = test.left, test.comparators[0]
            if isinstance(test.ops[0], (ast.Gt, ast.GtE)):
                left, what = what, left
            numbers = [getattr(value, "value", None) for value in uses._values_of(left)]
            index, is_more = _dotted(left), isinstance(test.ops[0], (ast.LtE, ast.GtE))
            start = next((n for n in (0, 1) if n in numbers), None)
        elif not isinstance(loop, ast.While) and _called(loop.iter) == "range" and len(loop.iter.args) in (1, 2):
            first, what = (*loop.iter.args[:-1], None)[0], loop.iter.args[-1]
            index, start = _dotted(loop.target), 0 if first is None else getattr(first, "value", None)
            if isinstance(what, ast.BinOp) and isinstance(what.op, ast.Add) and getattr(what.right, "value", None) == 1:
                what, is_more = what.left, True
        elif not isinstance(loop, ast.While) and _called(loop.iter) == "enumerate" and len(loop.iter.args) == 1:
            items, index, start = loop.iter.args[0], _dotted(getattr(loop.target, "elts", [None])[0]), 0
        if isinstance(what, ast.Name) and len(uses._values_of(what)) == 1:  # n = len(x)
            what = uses._values_of(what)[0]
        if _called(what) == "len" and what.args:
            items = what.args[0]
        if not index or not _dotted(items) or start not in (0, 1, None) or start is None and not is_more:
            continue
        kind, name = _is_dict_or_list(uses, items), _dotted(items)
        if kind == "dict" or start != 0 and is_more and kind != "list":  # (the keys may be 1, 2, 3)
            continue
        if isinstance(loop, ast.comprehension):
            whole = uses._around[loop][0]
            parts = [getattr(whole, field) for field in ("elt", "key", "value") if hasattr(whole, field)]
            inside = [part for one in parts if one is not None and not loop.ifs for part in ast.walk(one)]
        else:
            whole, inside = loop, _inside_loop(loop)
            if isinstance(loop, ast.While) and test is not loop.test:  # while i <= len(x) and x[i].isdigit():
                inside += [part for value in loop.test.values[1:] for part in ast.walk(value)]
        at = [p for p in inside if isinstance(p, ast.Subscript) and _dotted(p.value) == name]
        if not is_more:  # x[i + 1]
            at = [p for p in at if isinstance(p.slice, ast.BinOp) and isinstance(p.slice.op, ast.Add)]
            at = [p for p in at if _dotted(p.slice.left) == index and getattr(p.slice.right, "value", None) == 1]
            at = [p for p in at if not is_only_if(p, whole)]
        elif not any(_dotted(p.slice) == index for p in at):
            continue
        if not at or not is_more and isinstance(loop, ast.While) and not goes_by_one(index, inside):
            continue
        # (what is in `x[i] == name` isn't a test of `i`)
        in_items = {part for p in inside if isinstance(p, ast.Subscript) and _dotted(p.value) == name for part in ast.walk(p)}
        is_tested = any(
            isinstance(p, ast.Compare) and any(_dotted(q) == index and q not in in_items for q in ast.walk(p)) for p in inside
        )
        around = [*uses._all_around(whole)]
        is_caught = any(isinstance(node, _TRIES) for node in (*inside, *around)) or any(
            _called(item.context_expr) in ("raises", "suppress", "assertRaises") for n in around for item in getattr(n, "items", ())
            if isinstance(item, ast.withitem)
        )
        grows = any(_dotted(_object_of(p)) == name and _called(p) in _ADDS for p in inside)
        is_set = any(getattr(p, "id", "") == index and not isinstance(p.ctx, ast.Load) for p in inside)
        if is_tested or is_caught or grows or is_set and not isinstance(loop, ast.While):
            continue
        if what is None or not is_longer(what, loop, name):  # (this looks at the whole function)
            yield loop if whole is loop else loop.iter


def _may_be(uses: _Uses, node: Optional[ast.expr], seen: set) -> Iterator[ast.expr]:
    """What a number can be: `size` after `size = 1024 if fast else 2048`, also by a default or an option."""
    if node is None or node in seen:
        return
    seen.add(node)
    parts: list[Optional[ast.expr]] = []
    name, given = _called(node), {k.arg: k.value for k in getattr(node, "keywords", ())}
    if isinstance(node, (ast.IfExp, ast.BoolOp)):  # `size or 1024`
        parts = [node.body, node.orelse] if isinstance(node, ast.IfExp) else node.values
    elif name in ("int", "str"):
        parts = node.args[:1]
    elif name in ("get", "getenv", "getint", "config", "Option", "Field", "option", "add_argument"):
        first = 1 if name in ("get", "getenv", "getint") else len(node.args)
        parts = [*node.args[first:], given.get("default"), given.get("fallback")]
    elif _dotted(node):
        scope, name = uses._variable(node)[:2]
        short = _last_name(node)
        if isinstance(scope, _FUNCTIONS) and name in _parameters_of(scope):
            pairs = [pair for call in uses._calls.get(scope, ()) for pair in _given(scope, call).items()]
            parts = [getattr(value, "value", value) if isinstance(value, ast.keyword) else value for value, n in pairs if n == name]
            parts += _default_of(scope, name)
        # parser.add_argument("--key-size", default=1024), and `key_size: int = 1024` in a class
        for call in uses._may_call if isinstance(node, ast.Attribute) or parts or scope in uses._functions else ():
            if _called(call) in ("add_argument", "option", "add_option"):
                names = [(uses._text_of(arg) or "").lstrip("-").replace("-", "_") for arg in call.args]
                parts += [call] if short in names else []
        parts += uses._values_of(node) + (uses._field_defaults(node) if isinstance(node, ast.Attribute) else [])
    else:
        yield node
    for part in parts:
        yield from _may_be(uses, part, seen)


def _plain(node: Optional[ast.AST]) -> str:
    """What is written there: "1024" for `1024`. Nothing for anything else."""
    return str(node.value) if isinstance(node, ast.Constant) else ""


def _short_keys(uses: _Uses) -> Iterator[ast.AST]:
    """`RSA.generate(bits)` if the program, or a default, says that `bits` are 1024."""
    tests_in: dict[ast.AST, list[ast.stmt]] = {}

    def is_big(name: str, test: ast.expr, is_true: bool) -> bool:
        """
        True if a test that is true, or that isn't, says that a size is of 2048 bits or more, or at least a
        number that the file doesn't have.
        """
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return is_big(name, test.operand, not is_true)
        if isinstance(test, ast.BoolOp):
            told = [is_big(name, part, is_true) for part in test.values]
            return any(told) if isinstance(test.op, ast.And) == is_true else all(told)
        if not isinstance(test, ast.Compare) or len(test.ops) > 1 and not is_true:
            return False
        for left, op, right in zip([test.left, *test.comparators], test.ops, test.comparators):
            is_first = _dotted(left) == name
            other = right if is_first else left
            if not is_first and _dotted(right) != name:
                continue
            others = [part for v in uses._values_of(other) or [other] if v is not None for part in ast.walk(v)]
            sizes = [int(n) for n in map(_plain, others) if n.isdigit()]
            ends = (ast.Gt, ast.GtE) if is_first == is_true else (ast.Lt, ast.LtE)
            is_there = isinstance(op, (*ends, *((ast.In, ast.Eq) if is_true else (ast.NotIn, ast.NotEq))))
            if is_there and min(sizes, default=2048) >= 2047:
                return True
        return False

    def is_refused(size: ast.expr) -> bool:
        """True after `if size < 2048: raise ValueError(size)`, and in `if size >= 2048:`."""
        name, row, here = _dotted(size), uses._statement_of(size), uses._function_of(uses._around[size][2])
        if name and here not in tests_in:
            tests_in[here] = [one for one in ast.walk(here) if isinstance(one, (ast.If, ast.While, ast.Assert))]
        for one in tests_in[here] if name else ():
            if isinstance(one, ast.Assert):
                is_right = uses._order[one] < uses._order[row] and is_big(name, one.test, True)
            elif one in uses._all_around(row):
                is_in_body = any(part in uses._all_around(row) for part in one.body)
                is_right = is_big(name, one.test, is_in_body)
            else:  # (it ends there, or the size gets another value)
                last, sets = one.body[-1], [t for part in one.body for t in (*_targets_of(part), getattr(part, "target", None))]
                stops = _called(getattr(last, "value", None)) in ("exit", "_exit", "error", "abort", "fail")
                is_end = isinstance(last, _LEAVES) or stops or name in map(_dotted, sets)
                is_right = is_end and uses._order[one] < uses._order[row] and is_big(name, one.test, False)
            if is_right:
                return True
        return False

    for call in uses._may_call:
        m, kind = _MAKES_KEYS_RE.fullmatch(uses._whole_name(call.func)), _last_name((*call.args, None)[0])
        if not m and not (_called(call) == "generate_key" and kind in ("TYPE_RSA", "TYPE_DSA")):
            continue
        given = {k.arg: k.value for k in call.keywords}
        at = 0 if m and not m["second"] else 1
        size = given.get("key_size") or given.get("bits") or (*call.args[at:at + 1], None)[0]
        is_plain = isinstance(size, ast.Constant) and (at == 0 and _last_name(call.func) == "generate" or "key_size" in given)
        if size is None or is_plain and _last_name(_object_of(call)) in ("RSA", "DSA", "rsa", "dsa"):
            continue  # (the rules for numbers in the call have it)
        row = uses.set_right_above(size, _dotted(size)) if _dotted(size) else None
        found = _may_be(uses, row.value if isinstance(row, ast.Assign) else size, set())
        is_small = any(re.fullmatch(r"\d{3,4}", n) and 256 <= int(n) < 2048 for n in map(_plain, found))
        if is_small and not is_refused(size):
            yield call


def _payloads(uses: _Uses) -> Iterator[ast.AST]:
    """`return os.system, ("ls",)` in `__reduce__()`: who reads the pickle runs that."""
    for node in uses._returns:
        function = uses._function_of(uses._around[node][2])
        if getattr(function, "name", "") not in ("__reduce__", "__reduce_ex__"):
            continue
        for value in (node.value, *uses._values_of(node.value)):
            parts = getattr(value, "elts", None) or [None]
            name, module = uses._whole_name(parts[0]) if parts[0] is not None else "", getattr(parts[0], "value", None)
            if _called(module) in ("__import__", "import_module") and module.args:  # __import__("os").system
                name = f"{uses._text_of(module.args[0])}.{_last_name(parts[0])}"
            is_code = any(isinstance(p, ast.Name) or uses._text_of(p) for one in parts[1:] for p in ast.walk(one))
            if is_code and _RUNS_CODE_RE.fullmatch(name):
                yield node
                break


def _empty_passwords(uses: _Uses) -> Iterator[ast.AST]:
    """`"PASSWORD": ""` for a database that isn't a file, `connect(host=host, user="root", password="")`."""
    def is_empty(node: Optional[ast.expr]) -> bool:
        values = [node, *uses._values_of(node)] if node is not None else [None]
        return all(getattr(v, "value", None) == "" for v in (values[1:] or values))

    def is_right(node: ast.Constant) -> bool:
        """True if something else tells the password, for a database of the same computer, and for a text to read."""
        text = node.value
        others = "[?&](?:passfile|service|host=/|ssl_?(?:cert|key))"  # (that tell who it is)
        if re.match(r"postgres[^@]*@(?:localhost|127\.0\.0\.1)\b", text) or re.search(others, text):
            return True
        while node in uses._around and not isinstance(node, ast.stmt):
            node, field, _ = uses._around[node]
            if isinstance(node, ast.Compare) or getattr(node, "arg", "") in ("help", "description"):
                return True
            given = {k.arg: k.value for k in getattr(node, "keywords", ())}
            items = {name for name, _ in uses._items_of(given["connect_args"])} if "connect_args" in given else {""}
            if not items or {*given, *items} & {"password", "passwd", "creator", None}:  # (or nobody knows)
                return True
        return isinstance(node, ast.Assert)

    def is_read_after(row: ast.stmt) -> bool:  # app.config.from_pyfile("/etc/shop.cfg")
        return any(uses._order[uses._statement_of(call)] > uses._order[row] for call in reads)

    reads = [
        call for call in uses._may_call if _last_name(_object_of(call)) == "config"
        and (_called(call).startswith("from_") or _called(call) == "update")
    ]
    is_set_later = any(
        isinstance(target, ast.Subscript) and uses._text_of(target.slice) == "PASSWORD"
        for node in uses._around if isinstance(node, ast.Assign) for target in node.targets
    )
    for node in uses._around:
        if isinstance(node, ast.Constant) and _NO_PASSWORD_AT_RE.match(str(node.value)):
            if not is_right(node):
                yield node  # "mysql://root:@localhost/shop"
        elif isinstance(node, ast.Dict):
            items = {uses._text_of(key): value for key, value in zip(node.keys, node.values) if key is not None}
            inside = {uses._text_of(part) for part in ast.walk(node) if isinstance(part, ast.Constant)}
            engine, host = uses._text_of(items.get("ENGINE")) or "", items.get("HOST")
            is_local = is_empty(host) or host is None or (uses._text_of(host) or "").startswith("/")
            if not engine or "lite" in engine or is_set_later or inside & {"passfile", "service"}:
                continue  # (PostgreSQL knows who a user of the same computer is)
            if is_empty(items.get("PASSWORD")) and not is_empty(items.get("USER")) and "USER" in items:
                if not (is_local and "postg" in engine):
                    yield items["PASSWORD"]
        elif isinstance(node, ast.Assign) and is_empty(node.value) and not is_read_after(node):
            # app.config["MYSQL_PASSWORD"] = ""
            for target in [t for t in node.targets if isinstance(t, ast.Subscript) and _last_name(t.value) == "config"]:
                key = _DATABASE_PASSWORD_RE.fullmatch(uses._text_of(target.slice) or "")
                items = [pair for pair in uses._items_of(target.value) if key and (pair[0] or "").startswith(key["of"])]
                is_set = any(name == key[0] and not is_empty(value) for name, value in items)
                if any(re.search("_USER(?:NAME)?$", name) and not is_empty(value) for name, value in items) and not is_set:
                    yield node
        elif isinstance(node, ast.Call) and _DATABASES_RE.fullmatch(_called(node)):
            given = {k.arg: k.value for k in node.keywords}
            is_other = isinstance(given.get("passwd"), ast.Constant)  # (a rule for lines has it)
            for one in [k.value for k in node.keywords if k.arg is None]:  # connect(**config)
                given.update((name, value) for name, value in uses._items_of(one) if name)
            if uses._whole_name(node.func) in ("pymysql.connect", "MySQLdb.connect") and len(node.args) > 2:
                given.update(zip(("host", "user", "password"), node.args))
            password = given.get("password") or given.get("passwd")
            is_other = is_other or not {"unix_socket", "key_filename", "pkey"}.isdisjoint(given)
            is_other = is_other or any(re.search("(?i)ssh", way) for way in uses._names_by_maker(node))
            user = given.get("user") or given.get("username")
            if password is not None and user is not None and not is_other and is_empty(password) and not is_empty(user):
                if "host" in given or not re.search("psycopg|asyncpg|Postg", uses._whole_name(node.func)):
                    yield password


def _has_password(uses: _Uses, node: Optional[ast.AST], seen: set) -> bool:
    """True for a password, and with something else: `password + salt`, `form["password"].encode()`."""
    parts = [node]
    while parts:
        node = parts.pop()
        name, first = _called(node), _first_given(node)
        key = first if re.fullmatch(r"get\w*|pop|setdefault|__getitem__", name) else getattr(node, "slice", None)
        text = uses._text_of(key) if isinstance(key, ast.Constant) else None
        if text and text != "PWD" and _PASSWORD_RE.fullmatch(text) or name == "getpass":
            return True
        if isinstance(node, (ast.BinOp, ast.JoinedStr, ast.FormattedValue, ast.List, ast.Tuple, ast.BoolOp, ast.IfExp)):
            parts += ast.iter_child_nodes(node)
        elif name in ("input", "raw_input", "prompt", "askstring", "text_input"):
            if any(re.search("(?i)passw|passphrase", uses._text_of(arg) or "") for arg in node.args):
                return True
        elif isinstance(node, ast.Call):
            parts += [_object_of(node), *node.args] if _SAME_TEXT_RE.fullmatch(name) else []
        name = _dotted(node)
        if not name or uses._variable(node) in seen:
            continue
        seen.add(uses._variable(node))
        short = _last_name(node.value if _last_name(node) in ("data", "value") and isinstance(node, ast.Attribute) else node)
        row, scope = uses._statement_of(node), uses._variable(node)[0]
        values = [value for value in uses._values_of(node) if value is not None and uses._statement_of(value) is not row]
        if _PASSWORD_RE.fullmatch(short):  # `password = sha256(password)` is one no more
            calls = [[_called(part) for part in ast.walk(value) if _called(part)] for value in values]
            return values == [] or not all(any(map(_NO_PASSWORD_RE.fullmatch, names)) for names in calls)
        if isinstance(scope, _FUNCTIONS) and _HASHES_PASSWORDS_RE.fullmatch(scope.name) and _PLAIN_RE.fullmatch(name):
            return [*_parameters_of(scope), ""][0] == name  # hash_password(plain)
        parts += values
    return False


def _comes_from(uses: _Uses, node: ast.expr, names: tuple[str, ...]) -> bool:
    """True if one of these variables is a part of a value: `line`, for `line.strip()`."""
    parts, seen = [node], set()
    while parts:
        for part in [part for part in ast.walk(parts.pop()) if isinstance(part, ast.Name) and part.id not in seen]:
            if part.id in names:
                return True
            seen.add(part.id)
            parts += [value for value in uses._values_of(part) if value is not None]
    return False


def _is_tried(uses: _Uses, call: ast.Call, given: ast.expr) -> bool:
    """
    True for `digest = sha256(digest + password)` in a loop, which makes it slow, and for
    `sha256(word) == digest` with the words of a list, in a tool that looks for a password.
    """
    row = uses._statement_of(call)
    targets = [target for target in _targets_of(row) if _dotted(target)]
    made = tuple(map(_dotted, targets))
    loops = [node for node in uses._all_around(row) if isinstance(node, _LOOPS)]
    again = [uses._statement_of(value) for target in targets for value in uses._values_of(target) if value is not None]
    for other in [row] if loops else [one for one in again if one is not row]:
        is_in_loop = any(isinstance(node, _LOOPS) for node in uses._all_around(other))
        value = given if other is row else getattr(other, "value", None)  # (none for `if add_user(name, password):`)
        if is_in_loop and made and value is not None and _comes_from(uses, value, made):
            return True
    for loop in loops:
        tests = [part for part in _inside_loop(loop) if isinstance(part, ast.Compare)]
        is_compared = any(part is call or _dotted(part) in made for test in tests for part in ast.walk(test) if part)
        if is_compared and isinstance(loop, (ast.For, ast.AsyncFor)) and _comes_from(uses, given, _variables_in(loop.target)):
            return True
    return False


def _fast_password_hashes(uses: _Uses) -> Iterator[ast.AST]:
    """`sha256(salted.encode())` after `salted = password + salt`."""
    def is_fast(node: Optional[ast.AST]) -> bool:
        name = uses._whole_name(node.func) if _called(node) else ""
        first = _first_given(node)
        if name == "hashlib.new":
            return _FAST_HASH_NAME_RE.fullmatch(uses._text_of(first) or "") is not None
        if name.endswith("hashes.Hash"):  # hashes.Hash(hashes.SHA256())
            return _FAST_HASH_NAME_RE.fullmatch(_called(first)) is not None
        return _FAST_HASH_RE.fullmatch(name) is not None

    def is_compared(call: ast.Call) -> bool:
        """`compare_digest(sha256(a).digest(), sha256(b).digest())`: nobody keeps these."""
        return call in compared

    tests = [test for test in uses._may_call if _called(test) == "compare_digest" and len(test.args) == 2]
    compared = set()
    for test in tests:
        sides = [[*ast.walk(side), *(p for v in uses._values_of(side) if v for p in ast.walk(v))] for side in test.args]
        if all(any(map(is_fast, side)) for side in sides):
            compared.update(part for side in sides for part in side)
    names_in: dict[ast.AST, set[str]] = {}  # the names in a function, or in a class

    for call in [call for call in uses._may_call if _called(call) == "generate_password_hash"]:
        method = [k.value for k in call.keywords if k.arg == "method"] + call.args[1:2]
        if method and re.match(r"(?:plain|md5|sha\d+)\b", uses._text_of(method[0]) or ""):
            yield call
    if any(_SLOW_HASH_RE.search(uses._whole_name(call.func)) for call in uses._may_call):
        return  # (SHA-256 before bcrypt, which reads only 72 bytes)
    for call in uses._may_call:
        given = call.args[:1]
        if _called(call) == "update":  # hasher = sha256(); hasher.update(password)
            owner = _object_of(call)
            given = given if any(map(is_fast, uses._values_of(owner) if owner is not None else ())) else []
        elif not is_fast(call):
            continue
        elif uses._whole_name(call.func) == "hashlib.new":
            given = call.args[1:2]
        if not given or not _has_password(uses, given[0], set()) or _is_tried(uses, call, given[0]) or is_compared(call):
            continue
        near = set()
        for scope in [scope for scope in uses._around[call][2] if isinstance(scope, (*_FUNCTIONS, ast.ClassDef))][:1]:
            if scope not in names_in:
                names_in[scope] = {n.arg if isinstance(n, ast.arg) else _last_name(n) for n in ast.walk(scope)}
            near = names_in[scope]
        if any(map(_CIPHERS_RE.fullmatch, near)) or not any(map(_EXCHANGES_RE.search, near)):
            yield call


_HTML_RE = _Regex(r"<(?:[a-zA-Z]|/[a-zA-Z]|!DOCTYPE)")
_ENVIRONMENT_RE = _Regex(r"(?:self\.|cls\.)?\w*env(?:ironment)?")  # not `app.jinja_env` of Flask, which escapes
_SHOWN_RE = _Regex(r"\{\{-?\s*(\w+)(?![^}]*\|\s*(?:e|escape|forceescape|tojson|int|float|length|count|urlencode)\b)")
_SCRIPT_TAG_RE = _Regex(r"(?i)<(?:\\s[*+?]?|\\?/\??|\((?:\?:)?(?:\w+\|)*)*script\b")
_ANY_TAG_RE = _Regex(r"(?:\(\?\w+\))?<(?:/\??)?(?:\[\^[<>]+\]|\.|\[\\s\\S\])[*+]\??>")
_READS_PAGE_RE = _Regex(  # .. and gives something else than the page
    r"(?i)search|(?:full)?match|findall|finditer|split|len|print|BeautifulSoup|html2text|markdownify|text_content"
    r"|fromstring|document_fromstring|HTML|Selector|PyQuery|feed|handle|count|find|index|html2markdown"
    r"|(?:\w*_)?(?:to|as)_?markdown"
)
_MARKDOWN_RE = _Regex(
    r"(?:markdown2?\.)?markdown|new markdown2?\.Markdown\.convert|(?:commonmark\.)?commonmark|mistune\.html"
)
_CLEANER_RE = _Regex(
    r"(?i)bleach|nh3|sanitiz|strip_?tags|get_text|(?<!full_)clean(?!_?(?:up|slug|name|title|url|e?mail|phone|path|file))"
)


def _open_templates(uses: _Uses) -> Iterator[ast.AST]:
    """`Template("<b>{{ name }}</b>").render(name=name)`: nothing escapes the name there."""
    def is_open(node: Optional[ast.expr], seen: tuple = ()) -> bool:
        names = [value for value in uses._values_of(node) if value is not None and _dotted(value) and value not in seen]
        if names:  # `render(env)` with `render(UNSAFE)`
            return all(is_open(value, (*seen, *names)) for value in names)
        makers = [value for value in (node, *uses._values_of(node)) if _called(value)]
        for maker in makers:
            escapes = [k.value for k in maker.keywords if k.arg in ("autoescape", None)]
            is_off = all(isinstance(value, ast.Constant) and not value.value for value in escapes)
            if not _called(maker).endswith("Environment") or not is_off:
                return False
        return makers != [] or not uses._values_of(node) and _ENVIRONMENT_RE.fullmatch(_dotted(node)) is not None

    def is_page(maker: ast.Call) -> Optional[str]:
        """The text of a template, or "" if only its name tells that it is a page. None if it isn't one."""
        first = (*maker.args, *(k.value for k in maker.keywords), None)[0]
        text, name = uses._text_of(first), _called(maker)
        if name == "Template":
            is_jinja = uses._whole_name(maker.func) in ("jinja2.Template", "Template") or "jinja" in _dotted(maker.func)
            escapes = [k.value for k in maker.keywords if k.arg == "autoescape"]
            if not is_jinja or any(getattr(value, "value", True) for value in escapes):
                return None
        elif name not in ("get_template", "select_template", "from_string") or not is_open(_object_of(maker)):
            return None
        if name in ("get_template", "select_template"):
            return "" if text is None or re.search(r"\.(?:x?html?|xml|svg)\b|^[^.]*$", text) else None
        if text is None:  # Template(open("page.html").read()), not the one of a mail or of a configuration
            found = [first]
            for value in found:  # `text = file.read()`, `with open("page.html") as file`
                names = [part for part in ast.walk(value) if _dotted(part)] if len(found) < 20 else []
                found += [v for part in names for v in uses._sources_of(part) if v is not None and v not in found]
            texts = [part.value for value in found for part in ast.walk(value) if isinstance(getattr(part, "value", None), str)]
            is_file = any(re.search(r"\.(?:x?html?|svg)\b", text) or _HTML_RE.search(text) for text in texts)
            if not is_file and not _Given(uses, maker, _GOOD_TEXT)._is_for_page(uses._function_of(uses._around[maker][2])):
                return None
        return "" if text is None else text if _HTML_RE.search(text) else None

    for call in uses._may_call:
        if _called(call) not in ("render", "render_async", "generate", "stream"):
            continue
        owner = _object_of(call)
        pages = [is_page(maker) for maker in (owner, *uses._values_of(owner)) if _called(maker)]
        if not pages or None in pages:
            continue
        pairs = [(k.arg, k.value) for k in call.keywords if k.arg]
        others = [*call.args, *(k.value for k in call.keywords if k.arg is None)]
        for whole in [one for one in others for one in (one, *uses._values_of(one))]:
            if isinstance(whole, ast.Dict):
                pairs += [(uses._text_of(key), value) for key, value in zip(whole.keys, whole.values)]
        shown = {name for page in pages for name in _SHOWN_RE.findall(page or "")}
        values = [value for name, value in pairs if "" in pages or name is None or name in shown]
        is_known = all(_Given(uses, call, _GOOD_TEXT, value).level() > _WHOLE for value in values)
        if not is_known or any(_Given(uses, call, _GOOD_TEXT, one).level() == _PUT_IN for one in others):
            yield call


_TEST_NAME_RE = _Regex(r"[tT]est(?:s|(?:_|[A-Z\d])\w*)?|\w+(?:Tests?|TestCase)")


def _is_in_test(uses: _Uses, node: ast.AST) -> bool:
    """True below `def test_login():`, `class TestLogin:` or `class LoginTest:`, not in a page `test()`."""
    scopes = [scope for scope in uses._around[node][2] if _TEST_NAME_RE.fullmatch(getattr(scope, "name", ""))]
    return any(len(scope.name) > 4 or not scope.decorator_list for scope in scopes)


def _is_test_file(uses: _Uses) -> bool:
    """True for a file of tests: it has `def test_login():`, or it imports pytest."""
    if "is_test" not in uses._known:
        names = [getattr(node, "name", "") for node in uses._tree.body]
        uses._known["is_test"] = any(name.startswith("test_") for name in names) or any(
            map(_TEST_MODULE_RE.fullmatch, uses._imported.values())
        )
    return uses._known["is_test"]


def _script_filters(uses: _Uses) -> Iterator[ast.AST]:
    """The regex of `re.sub("<script.*?</script>", "", text)`, if nothing else is done to the text."""
    def is_only_read(call: ast.Call) -> bool:
        """True for `html = re.sub(..)` if the program only looks for something in it: `re.search(TITLE, html)`."""
        above, row = uses._around[call][0], uses._statement_of(call)
        if _called(above) and _READS_PAGE_RE.fullmatch(_called(above)):
            return True
        names = [*map(_dotted, _targets_of(row))] if above is row else []
        if len(names) != 1 or not names[0].isidentifier():
            return isinstance(row, ast.Assert)
        reads = [read for read in uses._read.get(uses._variable(_targets_of(row)[0]), ())
                 if uses._order[uses._statement_of(read)] > uses._order[row]]
        for read in reads:
            user, place = uses._around[read][0], uses._statement_of(read)
            is_same = names[0] in map(_dotted, _targets_of(place))  # html = html.replace("\n", " ")
            if not is_same and not is_tested(read) and not (_called(user) and _READS_PAGE_RE.fullmatch(_called(user))):
                return False
        return reads != []

    def is_tested(node: ast.expr) -> bool:  # `if html and ..`, but not `return html or ""`
        above, field, _ = uses._around[node]
        while isinstance(above, ast.BoolOp):
            above, field, _ = uses._around[above]
        return isinstance(above, (ast.Compare, ast.UnaryOp)) or field in ("test", "ifs")

    def regex_in(call: ast.Call) -> list[ast.Constant]:
        """What is written of the regex of a call, also with `SCRIPT = re.compile("<script.*?</script>")`."""
        if call not in regexes:
            regex = _regex_of(call)[0]
            found = [regex, *uses._sources_of(regex)] if _dotted(regex) else [regex]
            parts = [part for value in found if value is not None for part in ast.walk(value)]
            parts += [part for value in parts if _dotted(value) for v in uses._values_of(value) if v for part in ast.walk(v)]
            regexes[call] = [part for part in parts if isinstance(part, ast.Constant)]
        return regexes[call]

    regexes: dict[ast.Call, list[ast.Constant]] = {}
    calls_in: dict = {}  # the calls of each function, with their rows
    for call in uses._may_call:
        if _called(call) not in ("sub", "subn", "replace"):
            continue
        if _called(call) == "replace":  # text.replace("<script>", "")
            first, new = [*map(uses._text_of, call.args[:2]), None, None][:2]
            text = _object_of(call)
            while _called(text) == "replace" and _object_of(text) is not None:
                text = _object_of(text)
            if new is not None and re.fullmatch(r"(?i)<script\b[^>]*>?|</script>", first or "") and "<" not in new:
                if uses._text_of(text) is None:  # (it isn't written in the code)
                    yield call
            continue
        given = _regex_of(call)[1]
        filters = [part for part in regex_in(call) if _SCRIPT_TAG_RE.search(str(part.value))]
        new = uses._text_of(given[0]) if filters and given else None
        if new is None or re.search(r"\\|<|&lt;", new):  # (it is an escape, or the text of the script is kept)
            continue
        here, row = uses._function_of(uses._around[call][2]), uses._order[uses._statement_of(call)]
        if here not in calls_in:
            its = [c for c in ast.walk(here) if _called(c) and c in uses._around]
            calls_in[here] = [(uses._order[uses._statement_of(c)], c) for c in its if _called(c) in ("sub", "subn")
                              or re.search(r"(?i)escape|get_text|strip_?tags|bleach|nh3", uses._whole_name(c.func))]
        later = [c for at, c in calls_in[here] if at >= row]
        texts = [str(part.value) for c in later if _called(c) in ("sub", "subn") for part in regex_in(c)]
        is_clean = any(_called(c) not in ("sub", "subn") for c in later) or any(map(_ANY_TAG_RE.search, texts))
        if not is_clean and not _is_in_test(uses, call) and not is_only_read(call):
            yield from filters


def _markdown_pages(uses: _Uses) -> Iterator[ast.AST]:
    """`markdown.markdown(post.text)`, if nothing takes out the HTML that the text may have."""
    known: dict = {}

    def cleans(place: ast.AST, kept: str = "") -> bool:
        """True for a function, or a row, that calls something that cleans the page, or that takes only its text."""
        if place not in known:
            inside = [part for part in ast.walk(place) if _called(part)]
            inside += [part for one in inside for f in uses._may_call.get(one) or () for part in ast.walk(f) if _called(part)]
            known[place] = [
                part for part in inside if (part.args or part.keywords or _called(part) == "get_text")
                and _CLEANER_RE.search(uses._whole_name(part.func))
            ] + [
                part for part in ast.walk(place)
                if getattr(part, "attr", "") == "text" and "BeautifulSoup" in uses._made_by(part.value)
            ]
        return [part for part in known[place] if not is_about_another(part, kept)] != []

    def is_about_another(part: ast.AST, kept: str) -> bool:
        """True for `self.summary = clean(self.html)`, which leaves `self.html` as it is."""
        row = uses._statement_of(part) if kept and part in uses._around else None
        names = [*map(_dotted, _targets_of(row))] if row is not None else []
        is_from_it = any(_dotted(one) == kept for one in ast.walk(row)) if names else False
        return is_from_it and kept not in names and names[0].startswith("self.")

    def is_cleaned_by(call: ast.Call) -> bool:
        """The same for what calls the function that gives it back."""
        here = uses._function_of(uses._around[call][2])
        return cleans(here if isinstance(here, _FUNCTIONS) else uses._statement_of(call))

    for call in uses._may_call:
        names = [uses._whole_name(call.func), *uses._names_by_maker(call)]
        if uses._may_call[call] or not any(map(_MARKDOWN_RE.fullmatch, names)):
            continue
        given = {k.arg: k.value for k in call.keywords}
        text = (*call.args, given.get("text"), None)[0]
        if "safe_mode" in given or _Given(uses, call, _GOOD_TEXT, text).level() > _WHOLE:
            continue
        here = uses._function_of(uses._around[call][2])
        kept = next((name for name in map(_dotted, _targets_of(uses._around[call][0])) if name.startswith("self.")), "")
        # (a template can call a filter, and a method of a model)
        is_open = any(_name_of(d) not in ("staticmethod", "classmethod") for d in getattr(here, "decorator_list", ()))
        is_model = any(name.endswith("Model") for name in uses._bases_around(call))
        is_open = is_open or is_model and not getattr(here, "name", "").startswith("_")
        calls = uses._calls.get(here, ()) if not is_open else ()
        if not cleans(here, kept) and not (calls and all(map(is_cleaned_by, calls))):
            yield call


def _form_errors(uses: _Uses) -> Iterator[ast.AST]:
    """`HttpResponse(form.errors.as_json())`: a page, if nothing else is said, with what the user typed."""
    for call in [call for call in uses._may_call if _called(call).startswith("HttpResponse")]:
        text = (*call.args, *(k.value for k in call.keywords if k.arg == "content"), None)[0]
        last = uses.set_right_above(text, _dotted(text)) if _dotted(text) else None
        for value in (text, getattr(last, "value", None)):
            errors = _object_of(value) if _called(value) == "as_json" and not value.args and not value.keywords else None
            if _called(value) == "dumps" and value.args:  # json.dumps(form.errors)
                errors = value.args[0]
                row = uses.set_right_above(errors, errors.id) if isinstance(errors, ast.Name) else None
                errors = getattr(row, "value", errors)
                errors = errors if re.search("(?i)form|serializer", _dotted(errors)) else None
            if _last_name(errors) == "errors" and not uses._is_plain(call):
                yield call


_LDAP_CALLS_RE = _Regex(
    r"(?:paged_)?search(?:_ext)?(?:_st?)?|(?:simple_)?bind(?:_s)?|(?:add|modify|delete|compare|rename|modify_dn)(?:_ext)?(?:_s)?"
    r"|Connection|\w*LDAPObject|LDAPSearch(?:Union)?"
)
_LDAP_OWNERS_RE = _Regex(r"(?i)conn|ldap|server|client|directory|(?:^|_)ad$|^[lc]$")
_LDAP_TEXT_RE = _Regex(r"\(\s*[\w.;:-]+\s*[~<>]?=[^()]*\?|(?<![\w&?])(?i:dc|ou|cn|uid|o)=[^,=()?]*\?")


def _ldap_texts(uses: _Uses) -> Iterator[ast.AST]:
    """`conn.search_s(BASE, scope, "(uid=" + name + ")")`: nothing escapes the name in the filter, or in a DN."""
    def has_own_rule(node: ast.expr) -> bool:
        """`"(uid={})".format(name)` is reported where it is, by LDAP-FORMAT-INJECTION-001."""
        return _called(node) == "format" and len(node.args) == 1 and isinstance(node.args[0], ast.Name) and not node.keywords

    for call in uses._may_call:
        if not _LDAP_CALLS_RE.fullmatch(_called(call)) or re.match(r"(?:re|regex)\.", uses._whole_name(call.func)):
            continue
        ways = [_last_name(_object_of(call)), *uses._names_by_maker(call)]
        if re.fullmatch("add|modify|delete|compare|rename", _called(call)) and not any(map(_LDAP_OWNERS_RE.search, ways)):
            continue  # names.add(f"uid={name}"), cache.delete(f"uid={name}")
        for what in (*call.args, *(k.value for k in call.keywords)):
            texts = [uses._ask(lambda: uses._text_given(what), ""), uses._ask(lambda: uses._shown(what, [], True), "")]
            is_text = any(map(_LDAP_TEXT_RE.search, texts))
            if any(map(has_own_rule, (what, *uses._values_of(what)))):
                continue
            if is_text and uses._ask(lambda: _Given(uses, call, _GOOD_WORD, what).level() < _KNOWN, False):
                yield call
                break


def _given_to(call: ast.Call, *names: str) -> Optional[list[Optional[ast.expr]]]:
    """What a call gives to each of these parameters, by name or by place. None if this can't be told."""
    given = {k.arg: k.value for k in call.keywords}
    if None in given or any(isinstance(arg, ast.Starred) for arg in call.args):
        return None
    return [given.get(name, call.args[i] if i < len(call.args) else None) for i, name in enumerate(names)]


def _is_nothing(node: Optional[ast.expr]) -> bool:
    """True for "", for None and for what isn't there."""
    return node is None or isinstance(node, ast.Constant) and not node.value


def _ldap_logins(uses: _Uses) -> Iterator[ast.AST]:
    """`conn.simple_bind_s(name)`, `Connection(server, user=name)`: a server lets in anybody without a password."""
    for call in uses._may_call:
        found, names = None, {k.arg for k in call.keywords}
        if _called(call) in ("simple_bind", "simple_bind_s", "bind_s"):
            found = _given_to(call, "who", "cred")
        elif uses._whole_name(call.func) == "ldap3.Connection" and not re.search("authentication|sasl", str(names)):
            found = (_given_to(call, "server", "user", "password") or [])[1:]
        if found and not _is_nothing(found[0]) and _is_nothing(found[1]):
            yield call


def _ssh_logins(uses: _Uses) -> Iterator[ast.AST]:
    """`transport.connect(username=name, password=password)`: nobody looks at the key of the server."""
    for call in [call for call in uses._may_call if _called(call) == "connect"]:
        makers, found = uses._names_by_maker(call), _given_to(call, "hostkey", "username", "password", "pkey")
        functions = [f for value in uses._values_of(_object_of(call)) for f in uses._may_call.get(value) or ()]
        returned = [node.value for node in uses._returns if uses._function_of(uses._around[node][2]) in functions]
        returned += [value for node in returned for value in uses._values_of(node)]
        makers += [f"new {uses._whole_name(value.func)}.connect" for value in returned if _called(value)]
        by_name = re.search("(?i)transport$", _dotted(_object_of(call))) is not None
        is_transport = any(re.fullmatch(r"new (?:\w+\.)*Transport\.connect", way) for way in makers) if makers else by_name
        if is_transport and found and _is_nothing(found[0]) and any(found[1:]):
            yield call


_OPENS_PATH_RE = _Regex(r"(?:read|write)_(?:text|bytes)|open|unlink|rmdir")
_MAKES_PATH_RE = _Regex(r"(?:pathlib\.)?(?:Pure)?(?:Posix|Windows)?Path|joinpath|resolve|absolute|expanduser|with_(?:name|suffix)")


def _joined_paths(uses: _Uses) -> Iterator[ast.AST]:
    """`(FOLDER / name).read_text()`, `Path(f"{FOLDER}/{name}").unlink()`: a name with `../` in it leaves the folder."""
    def is_path(node: Optional[ast.AST], seen: tuple = ()) -> bool:
        if isinstance(node, ast.BinOp):
            return isinstance(node.op, ast.Div)
        if isinstance(node, ast.Call):
            return _MAKES_PATH_RE.fullmatch(uses._whole_name(node.func)) is not None or _MAKES_PATH_RE.fullmatch(_called(node)) is not None
        name = _dotted(node) if node is not None else ""
        return bool(name) and name not in seen and any(is_path(value, (*seen, name)) for value in uses._values_at(node))

    for call in [call for call in uses._may_call if _OPENS_PATH_RE.fullmatch(_called(call))]:
        path = _object_of(call)
        if is_path(path) and uses._ask(lambda: _Given(uses, call, _GOOD_PATH, path).level() < _WHOLE, False):
            yield call


def _clear_ldap_logins(uses: _Uses) -> Iterator[ast.AST]:
    """`conn.simple_bind_s(name, password)` after `conn = ldap.initialize("ldap://ldap.example.org")`."""
    for call in [call for call in uses._may_call if _called(call) in ("simple_bind", "simple_bind_s", "bind_s")]:
        found = _given_to(call, "who", "cred")
        makers = [v for v in uses._values_of(_object_of(call)) if _called(v) in ("initialize", "open", "LDAPObject")]
        addresses = [uses._text_given(maker.args[0]) for maker in makers if maker.args]
        if found and not any(map(_is_nothing, found)) and any(map(_CLEAR_LDAP_RE.match, addresses)):
            yield call


_CLEAR_LDAP_RE = _Regex(r"(?i)ldap://(?!localhost\b|127\.|\[?::1\b|[/?]|$)")

_TAKES_KEY = (  # the functions that take a key, and where: a place, or a name
    (_Regex(r"(?:Crypto(?:dome)?\.Cipher\.)?(?:AES|DES3?|ARC[24]|Blowfish|CAST|ChaCha20(?:_Poly1305)?|Salsa20)\.new"), 0, "key"),
    (_Regex(r"(?:cryptography\.[\w.]+\.)?algorithms\.(?:AES(?:128|256)?|ChaCha20|TripleDES|Camellia|SM4|Blowfish|CAST5|SEED|IDEA)"), 0, "key"),
    (_Regex(r"(?:cryptography\.[\w.]+\.)?(?:Fernet|AES(?:GCM|CCM|SIV|OCB3|GCMSIV)|ChaCha20Poly1305|hmac\.HMAC)"), 0, "key"),
    (_Regex(r"(?:nacl\.)?secret\.(?:SecretBox|Aead)|(?:nacl\.)?signing\.SigningKey|nacl\.public\.PrivateKey"), 0, "key"),
    (_Regex(r"(?:hashlib\.)?blake2[bs]"), 9, "key"),
    (_Regex(r"(?:Crypto(?:dome)?\.Hash\.)?(?:HMAC|CMAC)\.new|hmac\.(?:new|digest)"), 0, "key"),
    (_Regex(r"(?:Crypto(?:dome)?\.Protocol\.)?KDF\.(?:PBKDF2|scrypt|HKDF)|Crypto(?:dome)?\.Protocol\.KDF\.\w+"), 0, "password"),
    (_Regex(r"(?:itsdangerous\.)?(?:\w+\.)*(?:URLSafe(?:Timed)?|Timed|TimedJSONWebSignature|JSONWebSignature)Serializer"), 0, "secret_key"),
    (_Regex(r"itsdangerous\.(?:\w+\.)*(?:Timestamp)?Signer"), 0, "secret_key"),
    (_Regex(r"(?:jose\.)?jwt\.(?:en|de)code"), 1, "key"),
)
_MAKES_KEY_RE = _Regex(r"new (?:\w+\.)*(?:HKDF(?:Expand)?|PBKDF2HMAC|Scrypt|Argon2id|(?:Concat|X963|KB)KDF\w*)\.derive")
_SAME_KEY = {"encode", "ljust", "rjust", "zfill", "bytes", "bytearray", "fromhex", "unhexlify", "digest", "hexdigest", "str"}
_SAME_KEY |= {"b64encode", "b64decode", "urlsafe_b64encode", "urlsafe_b64decode", "md5", "sha1", "sha256", "sha512", "pad"}


def _texts_written(
    uses: _Uses, node: Optional[ast.AST], same: set[str], seen: tuple = ()
) -> Optional[list[ast.expr]]:
    """
    The constants that a value is, or is made of with the functions in `same`: that of `KEY.encode()`, the
    default of `os.environ.get("KEY", "abc")`, all those of `KEYS[name]`. None if it can be something else.
    """
    def all_of(nodes: Iterable[Optional[ast.AST]]) -> Optional[list[ast.expr]]:
        found = [_texts_written(uses, one, same, seen) for one in nodes]
        return None if not found or None in found else [text for texts in found for text in texts or ()]

    if isinstance(node, ast.Constant):
        return [node] if isinstance(node.value, (str, bytes)) and node.value else None
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):  # os.environ.get("KEY") or "abc"
        return all_of(node.values[-1:])
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):  # KEY[:32]
        return all_of([node.value])
    call, args = _called(node), node.args if isinstance(node, ast.Call) else []
    if call in ("bytes", "bytearray") and args and isinstance(args[0], (ast.List, ast.Tuple)):
        is_written = len(args[0].elts) > 7 and all(isinstance(getattr(n, "value", None), int) for n in args[0].elts)
        return [args[0]] if is_written else None  # bytes([214, 2, 199, ..])
    if call and re.fullmatch(r"(?:\w+\.)*(?:getenv|environ\.get)", uses._whole_name(node.func)):
        return all_of([k.value for k in node.keywords if k.arg == "default"] or args[1:2])
    if call in same:
        return all_of([args[0] if args and call not in _OF_TEXTS else _object_of(node)])
    if call == "get" and args or isinstance(node, ast.Subscript):  # KEYS[name], KEYS.get(name)
        owner, name = (node.value, node.slice) if isinstance(node, ast.Subscript) else (_object_of(node), args[0])
        name = None if _dotted(name) else uses._text_of(name)
        tables = [one for one in uses._values_of(owner) if one is not None] if _dotted(owner) else []
        if _called(owner) == "get" or isinstance(owner, ast.Subscript) or not any(map(_rows_of, tables)):
            return None
        rows = [row for table in tables for row in _rows_of(table) if name is None or row[0] == name]
        return all_of(value for _, value in rows)
    name = _dotted(node) if node is not None else ""
    scope = uses._variable(node)[0] if name else None
    if not name or name in seen or isinstance(scope, _FUNCTIONS) and name in _parameters_of(scope):
        return None  # (a function that gets its key is right)
    seen = (*seen, name)
    return all_of(uses._values_at(node))


_OF_TEXTS = {"encode", "ljust", "rjust", "zfill", "digest", "hexdigest", "strip"}  # (methods, whatever they get)


def _rows_of(table: ast.AST) -> list[tuple[Optional[str], ast.expr]]:
    """What is in `{"anna": "summer24"}`, or in `dict(anna="summer24")`, with the names."""
    if isinstance(table, ast.Dict):
        return [(getattr(key, "value", None), value) for key, value in zip(table.keys, table.values)]
    return [(k.arg, k.value) for k in table.keywords] if _called(table) == "dict" and not table.args else []


def _written_keys(uses: _Uses) -> Iterator[ast.AST]:
    """`AES.new(b"Sixteen byte key", AES.MODE_GCM)`, `jwt.encode(data, KEY)`: whoever reads the code has the key."""
    def is_public(key: ast.expr) -> bool:
        value = getattr(key, "value", "")
        text = value if isinstance(value, str) else value.decode("latin-1")
        return re.search(r"-----BEGIN|^(?:ssh|ecdsa)-|\.(?:pem|pub|key|crt|cer)$", text) is not None  # (or a file)

    done = set()
    for call in uses._may_call:
        name, given = uses._whole_name(call.func), []
        for function, place, word in _TAKES_KEY:
            if function.fullmatch(name):
                given = [k.value for k in call.keywords if k.arg in (word, "key")] or call.args[place:place + 1]
                given = [one for one in given if getattr(one, "value", None) != word]  # jwt.decode(token, "key")
                break
        else:
            if _called(call) == "derive" and any(map(_MAKES_KEY_RE.fullmatch, uses._names_by_maker(call))):
                given = call.args[:1]
        keys = uses._ask(lambda: _texts_written(uses, given[0], _SAME_KEY), None) if given else None
        is_label = keys and _called(call) == "new" and "hmac" in name.lower() and any(
            re.search("(?i)token|secret|key|passw|seed", ast.unparse(arg)[:200]) for arg in call.args[1:2]
        )  # hmac.new(b"WebAppData", bot_token, sha256)  (a name for what the key is for, not a secret)
        if not keys or is_label or any(map(is_public, keys)) or _is_in_test(uses, call) or _is_test_file(uses):
            continue
        yield from (key for key in keys if key not in done)
        done.update(keys)


_IS_PASSWORD_RE = _Regex(r"(?i)(?:\w*_)?(?:passw(?:or)?d|passwd|pwd|pw|pass|psw|pin|secret)(?:_?(?:input|entry|attempt|given|entered))?")
_OF_PASSWORDS_RE = _Regex(r"(?i)\w*(?:passw|credential|creds|logins?\b)\w*")
_HASH_RE = _Regex(r"[0-9a-fA-F]{32,}|\$\w+\$.*|(?:pbkdf2|scrypt|argon2|bcrypt|sha\d+)[:$].*|[\w+/=]{43,}")
_SAME_PASSWORD = {"encode", "strip", "generate_password_hash", "hashpw", "hash"}  # (made from what is in the code)


def _password_tables(uses: _Uses) -> Iterator[ast.AST]:
    """`users = {"anna": "summer24"}`, if `users[name] == password` looks there for who can come in."""
    def table_of(node: ast.expr, is_password: bool) -> Optional[ast.AST]:
        """
        `{"anna": "summer24"}` for `users[name]`, and for what was set to it. Also the one of
        `{"anna": {"pw": "summer24"}}`, for `user["pw"]` after `user = users[name]`.
        """
        node = _object_of(node) if _called(node) in ("encode", "strip") else node
        if _dotted(node) and not isinstance(node, ast.Subscript):
            return next(filter(None, (table_of(one, is_password) for one in uses._values_at(node) if one is not None)), None)
        owner = node.value if isinstance(node, ast.Subscript) else _object_of(node) if _called(node) == "get" else None
        name = node.slice if isinstance(node, ast.Subscript) else [*node.args, None][0] if owner is not None else None
        if owner is None or name is None or not _dotted(owner):
            return None
        field = None if _dotted(name) else uses._text_of(name)
        owners = [owner]
        if field is not None:  # user["pw"], but not data["password"] == data["again"]
            owners = [
                one.value if isinstance(one, ast.Subscript) else _object_of(one) for value in uses._values_at(owner)
                for one in (value.body if isinstance(value, ast.IfExp) else value,)
                if isinstance(one, ast.Subscript) or _called(one) == "get"
            ]
        for one in owners:
            for table in uses._values_of(one) if one is not None and _dotted(one) else ():
                rows = [value for _, value in _rows_of(table)]
                if field is not None:
                    rows = [value for row in rows for key, value in _rows_of(row) if key == field]
                texts = [_texts_written(uses, row, _SAME_PASSWORD) for row in rows]
                is_plain = texts and all(t and isinstance(t[0].value, str) and not _HASH_RE.fullmatch(t[0].value) for t in texts)
                if is_plain and (is_password or _OF_PASSWORDS_RE.fullmatch(_last_name(one))):
                    return table
        return None

    done = set()
    for node in uses._around:
        sides = (node.left, *node.comparators) if isinstance(node, ast.Compare) and len(node.ops) == 1 else ()
        if sides and not isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            continue
        if _called(node) in ("compare_digest", "check_password_hash", "checkpw") and len(node.args) == 2:
            sides = node.args
        for one, other in (sides, sides[::-1]) if sides and not any(isinstance(s, ast.Constant) for s in sides) else ():
            other = _object_of(other) if _called(other) in ("encode", "strip") else other
            key = other.slice if isinstance(other, ast.Subscript) else None  # request.form["password"]
            key = other.args[0] if _called(other) == "get" and other.args else key
            name = (uses._text_of(key) if key is not None else None) or _last_name(other)
            table = uses._ask(lambda: table_of(one, _IS_PASSWORD_RE.fullmatch(name or "") is not None), None)
            if table is not None and table not in done and not _is_in_test(uses, node) and not _is_test_file(uses):
                done.add(table)
                yield table


def _has_safe_loader(uses: _Uses, call: ast.Call) -> bool:
    """True for `yaml.load(text, Loader=loader)` with a loader that only makes texts, numbers, lists and dicts."""
    def is_safe(node: ast.expr) -> bool:
        if isinstance(node, (ast.IfExp, ast.BoolOp)):
            return all(map(is_safe, [node.body, node.orelse] if isinstance(node, ast.IfExp) else node.values))
        if _called(node) == "getattr" and len(node.args) > 1:  # getattr(yaml, "CSafeLoader", yaml.SafeLoader)
            return all(is_safe(part) or _SAFE_LOADER_RE.fullmatch(uses._text_of(part) or "") for part in node.args[1:])
        names = [part.name for part in uses._around if isinstance(part, ast.alias) and part.asname == _dotted(node)]
        if names or _SAFE_LOADER_RE.fullmatch(_last_name(node)):
            return all(map(_SAFE_LOADER_RE.fullmatch, names))
        functions = uses._may_call.get(node) if isinstance(node, ast.Call) else ()
        if functions:  # Loader=get_loader()
            returned = [part.value for one in functions for part in ast.walk(one) if isinstance(part, ast.Return)]
            return returned != [] and all(value is not None and is_safe(value) for value in returned)
        classes = [one for one in uses._meant_by(node) or () if isinstance(one, ast.ClassDef)] if isinstance(node, ast.Name) else []
        if classes:
            return all(any(map(is_safe, one.bases)) for one in classes)
        return _dotted(node) != "" and uses._always(is_safe, node)

    def is_ruamel(node: ast.AST) -> bool:
        """True for `yaml` after `yaml = YAML()`, or for a parameter `yaml: YAML`. (`typ="unsafe"` is reported there)"""
        functions = uses._may_call.get(node) if isinstance(node, ast.Call) else ()
        if functions:
            kinds = [_last_name(one.returns) for one in functions if getattr(one, "returns", None) is not None]
            return kinds == ["YAML"] or any(map(is_ruamel, (
                part.value for one in functions for part in ast.walk(one) if isinstance(part, ast.Return) and part.value
            )))
        if _called(node):
            return _called(node) == "YAML"
        kind = uses._kinds.get(uses._variable(node)) if _dotted(node) else None
        return _last_name(kind) == "YAML" or _dotted(node) != "" and uses._always(is_ruamel, node)

    owner = _object_of(call)
    kind = next((k.value for k in getattr(owner, "keywords", ()) if k.arg == "typ"), None)
    if "unsafe" in map(uses._text_of, getattr(kind, "elts", [kind])):  # YAML(typ="unsafe").load(text)
        return False
    is_other = not re.search(r"\byaml\.load(?:_all)?$", uses._whole_name(call.func))
    if is_other or owner is not None and is_ruamel(owner):
        return True
    given = {k.arg: k.value for k in call.keywords}
    loader = given.get("Loader") or (*call.args[1:2], None)[0]
    return loader is not None and is_safe(loader)


def _has_tls(uses: _Uses, call: ast.Call) -> bool:
    """True for `ldap3.Server(URL)` with `URL = "ldaps://.."`, for the same computer, and if only the settings tell."""
    first = (*call.args, *(k.value for k in call.keywords if k.arg == "host"), None)[0]
    text = uses._text_of(first)
    if text is not None:
        return re.match(r"(?i)ldaps:|(?:ldap://)?(?:localhost|127\.|\[?::1)", text) is not None
    return _SETTINGS_RE.fullmatch(_dotted(first)) is not None or _called(first) == "getenv"


def _has_autoescape(uses: _Uses, call: ast.Call) -> bool:
    """True for `Environment(**options)`, unless the file says that `options` have no `autoescape`."""
    given = [k.value for k in call.keywords if k.arg is None]
    values = [value for one in given for value in (one, *uses._values_of(one)) if value is not None]
    dicts = [part for value in values for part in ast.walk(value) if isinstance(part, ast.Dict)]
    names = [name for one in given for name, _ in uses._items_of(one)]
    is_on = any(k.arg == "autoescape" and getattr(k.value, "value", True) for k in call.keywords)
    return is_on or given != [] and ("autoescape" in names or not dicts)


def _debuggers(uses: _Uses) -> Iterator[ast.AST]:
    """`app.run(debug=True)`, also after `DEBUG = True`, `app.debug = True`, `app.config["DEBUG"] = True`."""
    def is_on(node: Optional[ast.AST]) -> bool:
        is_true = isinstance(node, ast.Constant) and node.value is True
        return is_true or isinstance(node, ast.Name) and uses._all_are(is_on, node)

    for node in uses._around:
        if isinstance(node, ast.Assign) and is_on(node.value):
            for target in node.targets:
                owner = _last_name(getattr(target, "value", None))
                is_field = isinstance(target, ast.Attribute) and target.attr == "debug" and _APPS_RE.fullmatch(owner)
                is_key = isinstance(target, ast.Subscript) and owner == "config" and uses._text_of(target.slice) == "DEBUG"
                if is_field or is_key:
                    yield node
        elif isinstance(node, ast.Call):
            name, given = _called(node), {k.arg: k.value for k in node.keywords}
            is_config = name in ("update", "from_mapping") and _last_name(_object_of(node)) == "config"
            is_config = is_config and is_on(given.get("DEBUG"))
            is_off = getattr(given.get("use_debugger"), "value", True) is False
            is_run = name in ("run", "run_server") and is_on(given.get("debug")) and not is_off
            is_loop = re.match(r"(?:asyncio|anyio|trio|curio|uvloop|loop)\.", uses._whole_name(node.func))
            if is_config or is_run and not is_loop:
                yield node


def _only_waits(uses: _Uses, call: ast.Call) -> bool:
    """True for `time.sleep(random.random())` and `delay = random.uniform(0, 1)`: it doesn't matter who can guess it."""
    row = uses._statement_of(call)
    names = [_last_name(target) for target in getattr(row, "targets", None) or [getattr(row, "target", None)] if target]
    is_wait = names != [] and all(map(_WAITS_RE.fullmatch, names))
    return is_wait or any(_called(one) == "sleep" for one in uses._all_around(call))


_WAITS_RE = _Regex(
    r"(?i)(?!\w*(?:token|key|pin|code|secret|passw|session|otp|nonce|salt))"
    r"(?:\w+_)?(?:delay|jitter|backoff|sleep|wait|pause|interval)(?:_\w+)?"
)
_APPS_RE = _Regex(r"(?i)\w*app(?:lication)?|server|bottle|flask|dash")
_SAFE_LOADER_RE = _Regex(r"\w*(?:Safe|Base|RoundTrip)\w*Loader|C?FullLoader")
_NEAR_RE = _Regex(r"(?i)localhost|127(?:\.\d+){3}|::1")


def _is_near(uses: _Uses, call: ast.Call) -> bool:
    """True if a server is on the same computer, whoever calls the function: `SMTP("localhost")`."""
    host = (_given_to(call, "host") or [None])[0]
    scope = uses._variable(host)[0] if host is not None and _dotted(host) else None
    if host is None or isinstance(scope, _FUNCTIONS) and _dotted(host) in _parameters_of(scope):
        return False
    return _NEAR_RE.fullmatch(uses._text_of(host) or "") is not None


_RIGHT_CALLS = {
    "safe_loader": (("yaml.load", "yaml.load_all", ".load", ".load_all"), _has_safe_loader), "ldap_tls": (("ldap3.Server",), _has_tls),
    "autoescape": (("jinja2.Environment", "Environment"), _has_autoescape),
    "only_waits": (("random", *map("random.{}".format, "random uniform randint randrange getrandbits".split())), _only_waits),
    "near_server": (
        ("smtplib.SMTP", "smtplib.SMTP_SSL", "poplib.POP3", "poplib.POP3_SSL", "imaplib.IMAP4", "imaplib.IMAP4_SSL"),
        _is_near,
    ),
}


def _slow_comparisons(uses: _Uses) -> Iterator[ast.AST]:
    """
    Secrets compared so that the time tells how much of them is right: one character
    after the other until one is wrong, or `hmac.new(..).hexdigest() == signature`.
    """
    def is_mac(node: Optional[ast.AST]) -> bool:
        parts, seen = [node], set()
        while parts:
            node = parts.pop()
            if node is None or node in seen:
                continue
            seen.add(node)
            if isinstance(node, (ast.JoinedStr, ast.FormattedValue)) or isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                parts += ast.iter_child_nodes(node)
            elif isinstance(node, ast.Call):
                functions = uses._may_call.get(node)
                if not functions and _MAKES_MAC_RE.fullmatch(uses._whole_name(node.func)):
                    return True
                if functions:
                    parts += [r.value for r in uses._returns if uses._function_of(uses._around[r][2]) in functions]
                elif _SAME_MAC_RE.fullmatch(_called(node)):
                    parts += [_object_of(node), *node.args]
            else:
                parts += uses._values_of(node)
        return False

    known: dict = {}  # which variables have one

    def has_mac(node: ast.expr) -> bool:
        key = uses._variable(node) if _dotted(node) else node
        if key not in known:
            known[key] = is_mac(node)
        return known[key]

    for test in [node for node in uses._around if isinstance(node, ast.Compare) and len(node.ops) == 1]:
        sides, above = (test.left, test.comparators[0]), uses._around[test][0]
        if not isinstance(test.ops[0], (ast.Eq, ast.NotEq)) or _is_in_test(uses, test):
            continue
        if not any(isinstance(side, ast.Constant) for side in sides) and [*map(has_mac, sides)].count(True) == 1:
            yield test
        is_end = isinstance(above, ast.If) and any(getattr(v.value, "value", None) is False for v in above.body if isinstance(v, ast.Return))
        loop = uses._around[above][0] if is_end else None
        names = [getattr(side, "value", None) for side in sides if isinstance(side, ast.Subscript)]
        here = uses._function_of(uses._around[test][2])
        if isinstance(above, (ast.ListComp, ast.GeneratorExp)) and len(names) == 2:
            if _called(uses._around[above][0]) in ("all", "any") and _are_secrets(uses, names, here):
                yield test  # all(password[i] == typed[i] for i in ..)
        if isinstance(loop, _LOOPS) and _called(getattr(loop, "iter", None)) == "zip":  # for a, b in zip(password, typed)
            names = loop.iter.args if {*map(_dotted, sides)} == {*_variables_in(loop.target)} else []
        if isinstance(loop, _LOOPS) and isinstance(test.ops[0], ast.NotEq) and len(names) == 2 and _are_secrets(uses, names, here):
            yield test


def _are_secrets(uses: _Uses, nodes: list[ast.expr], around: ast.AST) -> bool:
    """True for two things to compare, if one is a secret: `password` and `typed`, not `secret` and `guess`."""
    names = [*map(_last_name, nodes)]
    is_game = "secret" in names and any(re.search("(?i)guess|word|letter", name) for name in names)
    found = [name for name in names if _SECRETS_RE.fullmatch(name)]
    if not found or is_game:
        return False
    is_token = any("token" in name.lower() for name in found)
    if any(map(_EXPECTED_RE.fullmatch, names)) or is_token and (len(found) > 1 or any("stored" in name for name in names)):
        return True  # (what is kept as a signature is often the first bytes of a file)
    if not all(re.fullmatch(r"(?i)\w*(?:token|signature)\w*", name) for name in found) or "hmac" in uses._imported:
        return True
    key = "signs", around  # (a file has a signature too, and a text has tokens)
    if key not in uses._known:
        uses._known[key] = _SIGNS_RE.search(_NOT_SIGNS_RE.sub("", ast.unparse(around))) is not None
    return uses._known[key]


# ---------------------------------------------------------------------------
# Regular expressions that can take for ever
# ---------------------------------------------------------------------------
# If a text doesn't match, Python tries all the ways to read it. With `(a+)+$` there are twice
# as many for each letter more: 30 letters take minutes. This is so for each loop that can read
# the same letters in two ways and be where it was, if there is a text that can't follow them.

_IN_REGEX_RE = _Regex(r"\)(?:[*+]|\{\d*,)")  # `(..)+`, without which no regex is so slow
_NAMES_OF_REGEX = ("compile", "match", "search", "fullmatch", "sub", "subn", "split", "findall", "finditer")
_TAKES_REGEX = ("RegexValidator", "RegexField", "Regexp", "re_path")  # of Django and of WTForms
_REGEX_FLAGS = frozenset("I IGNORECASE S DOTALL X VERBOSE M MULTILINE A ASCII".split())
_FLAGS_AT = {"compile": 1, "Regexp": 1, "split": 3, "sub": 4, "subn": 4}  # .. which argument they are (2 for others)
_ALL_FLAGS_RE = _Regex(r"\(\?[aiLmsux]+\)")  # `(?i)`
_SHORT_TEXT_RE = _Regex(r"\^?\(\?=\.\{\d*,?(?:1?\d|2[0-4])\}(?:\$|\\[Zz])\)")  # `(?=.{3,20}$)`: no attack is so short
_LONGEST_REGEX, _MOST_PLACES, _MOST_LETTERS, _MOST_STEPS = 20_000, 400, 200_000, 40_000  # .. that is looked at
_MOST_LOOPS = 20  # .. one inside the other


class _TooLong(Exception):
    """The regex is too long to look at."""


class _Ways:
    """
    The ways to go through a regex: its places, which are the letters written there, what each
    of them can be, and those that can come next. (Glushkov's automaton) A set of letters is a
    number, with a bit for each of `letters`, which has all that make a difference.
    """
    def __init__(self, pattern: str, flags: int = 0) -> None:
        self._parser = getattr(re, "_parser", None) or __import__("sre_parse")  # (Python 3.10)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = self._parser.parse(pattern, flags)
        self.flags = tree.state.flags
        found = {*"aZ0_ \t\n-./\\\"'<>&!~,;:=@#\0\u00e9\u4e2d"}
        codes = [*self._codes_in(tree)]
        self._ends = [*dict.fromkeys("!\n\0~a0 " + "".join(map(chr, codes[:40])))]  # what an attack can end with
        for code in codes:
            around = [chr(c) for c in (code - 1, code, code + 1) if 0 <= c < 0x110000]
            found.update(letter for one in around for letter in (one, *one.lower(), *one.upper()))
        self.letters = sorted(found)
        self._codes = sorted({ord(one) for a in found for one in (a, a.lower(), a.upper()) if len(one) == 1})
        self._parts_read = self._deep = 0
        self.end = 1 << len(found)  # `$`
        self.can_be: list[int] = []
        self.next: list[dict[int, int]] = []  # with the number of ways: 2 for `(a+)+`, from `a` to `a`
        self.loops: list[set[int]] = []  # the places inside `(..)+`
        self.unknown: set[int] = set()  # those that aren't told here: `\1`, or a loop with `(?!..)`
        self._sets: dict = {}
        _, self.first, last = self._through(tree, self.flags)
        self.last = {*last}

    @staticmethod
    def _parts(name: str, value: Any) -> list:
        """The regexes inside a part of a regex."""
        if name in ("BRANCH", "GROUPREF_EXISTS"):
            return value[1] if name == "BRANCH" else [part for part in value[1:] if part]
        is_one = name in ("SUBPATTERN", "ASSERT", "ASSERT_NOT") or name.endswith("REPEAT")
        return [value] if name == "ATOMIC_GROUP" else [value[-1]] if is_one else []

    def _codes_in(self, tree: Any) -> Iterator[int]:
        for op, value in tree:
            if op.name in ("LITERAL", "NOT_LITERAL"):
                yield value
            elif op.name == "RANGE":
                yield from value
            else:
                for part in [value] if op.name == "IN" else self._parts(op.name, value):
                    yield from self._codes_in(part)

    def _letters_of(self, name: str, value: Any, flags: int) -> int:
        """What a place can be: the letters of `[a-z0-9]`, or of `.`"""
        parts = value if name == "IN" else [(self._parser.LITERAL, value)]
        is_not = name == "NOT_LITERAL" or any(op.name == "NEGATE" for op, _ in parts)
        kinds = [its.name for op, its in parts if op.name == "CATEGORY"]  # CATEGORY_NOT_DIGIT
        codes = {its for op, its in parts if op.name == "LITERAL"}
        for first, last in [its for op, its in parts if op.name == "RANGE"]:
            codes.update(self._codes[bisect_left(self._codes, first):bisect_right(self._codes, last)])

        def is_in(letter: str) -> bool:
            others = {letter, letter.lower(), letter.upper()} if flags & re.IGNORECASE else {letter}
            is_digit, is_word = letter.isdigit(), letter.isalnum() or letter == "_"
            has = {"DIGIT": is_digit, "SPACE": letter.isspace(), "WORD": is_word}
            found = any(len(one) == 1 and ord(one) in codes for one in others)
            return (found or any(has[kind.rpartition("_")[2]] != ("_NOT_" in kind) for kind in kinds)) != is_not

        if name == "ANY":
            return self.end - 1 if flags & re.DOTALL else self.end - 1 - (1 << self.letters.index("\n"))
        key = name, value if name != "IN" else id(value), flags
        if key not in self._sets:
            if len(self._sets) * len(self.letters) > _MOST_LETTERS:  # (thousands of words in Chinese)
                raise _TooLong
            self._sets[key] = sum(1 << i for i, letter in enumerate(self.letters) if is_in(letter))
        return self._sets[key]

    def _place(self, can_be: int) -> tuple[bool, list[int], list[int]]:
        if len(self.can_be) >= _MOST_PLACES:
            raise _TooLong
        self.can_be.append(can_be)
        self.next.append({})
        return False, [len(self.next) - 1], [len(self.next) - 1]

    def _join(self, last: list[int], first: list[int]) -> None:
        for place in last:
            for other in first:
                self.next[place][other] = self.next[place].get(other, 0) + 1

    def _through(self, tree: Any, flags: int) -> tuple[bool, list[int], list[int]]:
        """If a regex also matches "", the places where it can begin, and those where it can end."""
        is_empty, first, last = True, [], []
        for op, value in tree:
            self._parts_read += 1
            if self._parts_read > _MOST_STEPS:  # `(?:(?:(?:\b){9}){9}){9}`
                raise _TooLong
            can_be_empty, its_first, its_last = self._through_part(op.name, value, flags)
            self._join(last, its_first)
            first = first + its_first if is_empty else first
            last = last + its_last if can_be_empty else its_last
            is_empty = is_empty and can_be_empty
        return is_empty, first, last

    def _through_part(self, name: str, value: Any, flags: int) -> tuple[bool, list[int], list[int]]:
        if name in ("LITERAL", "NOT_LITERAL", "ANY", "IN"):
            return self._place(self._letters_of(name, value, flags))
        if name == "SUBPATTERN":
            return self._through(value[-1], (flags | value[1]) & ~value[2])
        if name in ("MAX_REPEAT", "MIN_REPEAT"):
            return self._repeated(*value, flags)
        if name == "AT" and value.name in ("AT_END", "AT_END_STRING"):
            return self._place(self.end)
        if name in ("AT", "ASSERT", "ASSERT_NOT"):
            return True, [], []
        start = len(self.next)
        ways = [self._through(part, flags) for part in self._parts(name, value)] or [self._place(self.end - 1)]
        if name != "BRANCH":  # `(?>..)`, `a++`, which nobody goes back in, and `\1`, which can be anything
            self.unknown.update(range(start, len(self.next)))
        can_be_empty = name != "BRANCH" or any(way[0] for way in ways)
        return can_be_empty, [p for way in ways for p in way[1]], [p for way in ways for p in way[2]]

    def _repeated(self, least: int, most: int, tree: Any, flags: int) -> tuple[bool, list[int], list[int]]:
        """`a+` as `a`, `a{2,4}` as `a(?:a(?:aa?)?)`: up to three times more than it has to be there."""
        is_endless = most == self._parser.MAXREPEAT
        is_empty, first, last, ends, its_first, its_last, start = True, [], [], [], [], [], 0
        self._deep += 1
        if self._deep > _MOST_LOOPS:
            raise _TooLong
        for i in range(max(least, 1) if is_endless else min(most, least + 3)):
            start = len(self.next)
            can_be_empty, its_first, its_last = self._through(tree, flags)
            self._join(last, its_first)
            first = first + its_first if is_empty else first
            last = last + its_last if can_be_empty else its_last
            is_empty = is_empty and can_be_empty
            ends = ends + its_last if can_be_empty or i + 1 >= least else ends
        if is_endless:
            self._join(its_last, its_first)
            loop = {*range(start, len(self.next))}
            self.loops.append(loop)
            self.unknown |= loop if loop & self.unknown or self._has_test(tree) else set()
        self._deep -= 1
        return is_empty or least == 0, first, ends

    def _has_test(self, tree: Any) -> bool:
        """True for `(?!..)` and `$`: they may leave only one way."""
        return any(
            op.name in ("AT", "ASSERT", "ASSERT_NOT") or any(map(self._has_test, self._parts(op.name, value)))
            for op, value in tree
        )

    def attack(self) -> Optional[tuple[str, str, str]]:
        """A text that takes for ever: how it begins, what is there again and again, how it ends."""
        known: set[int] = set()
        for loop in sorted(self.loops, key=len, reverse=True):
            if not loop & self.unknown and not loop <= known:
                known |= loop
                for place, again in islice(self._ways_back(loop), 3):
                    begin = self._lead(self.first, place)
                    end = self._end_of(begin + again * 4)
                    if end is not None:
                        return begin, again, end
        return None

    def _ways_back(self, loop: set[int]) -> Iterator[tuple[int, str]]:
        """The places of a loop to which the same letters lead back in two ways, with these letters."""
        before: dict[tuple[int, int], tuple] = {}
        steps, pairs = 0, [(place, place) for place in sorted(loop)]
        for one, other in pairs:  # two that read the same letters from a place on, until they meet again
            for a, ways in self.next[one].items():
                for b in self.next[other] if a in loop else ():
                    steps += 1
                    pair, both = (min(a, b), max(a, b)), self.can_be[a] & self.can_be[b]
                    if not both or b not in loop or pair in before or a == b and one == other and ways < 2:
                        continue
                    if a != b:
                        before[pair] = (one, other), both
                        pairs.append(pair)
                        continue
                    text, (start, end) = self._letter(both), (one, other)
                    while start != end:
                        (start, end), both = before[start, end]
                        text = self._letter(both) + text
                    yield start, text + (self._lead(self.next[a], start) if a != start else "")
            if steps > _MOST_STEPS:
                return

    def _letter(self, some: int) -> str:
        first = some & -some
        return self.letters[first.bit_length() - 1] if 0 < first < self.end else ""

    def _lead(self, first: Iterable[int], place: int) -> str:
        """The shortest text that leads from one of the first places to another place."""
        before: dict[int, Optional[int]] = dict.fromkeys(first)
        todo = [*before]
        for one in todo:
            for other in self.next[one]:
                if other not in before:
                    before[other] = one
                    todo.append(other)
        text, at = "", place if place in before else None
        while at is not None:
            text, at = self._letter(self.can_be[at]) + text, before[at]
        return text

    def _end_of(self, text: str) -> Optional[str]:
        """What to put after a text so that nothing matches. None if it does already, whatever comes next."""
        def go(places: Iterable[int], letter: int) -> set[int]:
            return {other for one in places for other in self.next[one] if self.can_be[other] & letter}

        letters = [1 << self.letters.index(letter) for letter in text]
        places = {place for place in self.first if self.can_be[place] & letters[0]} if letters else set()
        for letter in letters[1:]:
            places = go(places, letter) if not places & self.last else set()
        tried = [(places, "")] if places and not places & self.last else []
        seen: set[frozenset[int]] = set()
        for places, end in tried:
            if end[-1:] != "\n" and not go(places, self.end) & self.last:  # (`$` is also before the last "\n")
                return end
            for letter in self._ends if len(end) < 2 else "":
                others = go(places, 1 << self.letters.index(letter))
                is_end = others & self.last or letter == "\n" and self.flags & re.MULTILINE
                if not is_end and frozenset(others) not in seen:
                    tried.append((others, end + letter))
                    seen.update([frozenset(others)] if letter != "\n" else [])
        return None


@lru_cache(maxsize=1000)
def _letters_free_in(pattern: str) -> frozenset[str]:
    """The letters that a text can have where a regex lets it choose: not the `/` of "docs/[a-z]+"."""
    try:
        ways = _Ways(pattern)
    except (_TooLong, re.error, RecursionError, OverflowError, AttributeError, KeyError, ValueError):
        return _HARMFUL_LETTERS
    free = reduce(or_, (can_be for can_be in ways.can_be if can_be & (can_be - 1)), 0)
    return frozenset(letter for i, letter in enumerate(ways.letters) if free >> i & 1)


def _lets_in(pattern: str) -> int:
    """What the texts that a regex accepts aren't good for: _GOOD_WORD for `[^/]+\\.pdf`, as they can have a `;`."""
    letters = _letters_free_in(pattern)
    is_up = "\\" in letters or {"/", "."} <= letters  # ("../a")
    is_more = not letters.isdisjoint(";&|$`'\"\n")
    return _GOOD_PATH * is_up | _GOOD_TEXT * ("<" in letters) | _GOOD_WORD * is_more


@lru_cache(maxsize=1000)
def _attack_on(pattern: str, flags: int = 0) -> Optional[tuple[str, str, str]]:
    """See _Ways.attack(). None if there is none, or if nobody can tell."""
    try:
        return _Ways(pattern, flags).attack() if _IN_REGEX_RE.search(pattern) else None
    except (_TooLong, re.error, RecursionError, OverflowError, AttributeError, KeyError, ValueError):
        return None


def _slow_regexes(uses: _Uses) -> Iterator[ast.AST]:
    """`re.match("^([a-z]+ ?)*$", text)`: 30 letters and a `!` keep it busy for minutes."""
    known: dict = {}

    def text_of(node: Optional[ast.AST], deep: int = 0) -> Optional[str]:
        """The text, if the code has all of it: `"^(?:" + WORD + " ?)*$"`."""
        value = getattr(node, "value", None) if isinstance(node, ast.Constant) else None
        if isinstance(value, (str, bytes)):
            return value if isinstance(value, str) else value.decode("latin-1")
        parts = [node.left, node.right] if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) else []
        if isinstance(node, ast.JoinedStr):
            parts = [part.value if isinstance(part, ast.FormattedValue) else part for part in node.values]
        elif _dotted(node):
            key, values = uses._variable(node), uses._values_of(node)
            if key not in known:
                known[key] = None  # (`name = f"^{name}$"`)
                known[key] = text_of(values[0], deep + 1) if len(values) == 1 else None
            return known[key]
        texts = [text_of(part, deep + 1) for part in parts] if deep < 20 else []
        return "".join(texts) if texts and None not in texts and sum(map(len, texts)) < _LONGEST_REGEX else None

    def is_whole(call: ast.Call) -> bool:
        """True for `NAME = re.compile(..)`, if there is `NAME.fullmatch(..)`: the regex has no `$` then."""
        above, field, _ = uses._around[call]
        variables = [uses._variable(target) for target in _targets_of(above)] if field == "value" else []
        reads = [call, *(read for one in variables for read in uses._read.get(one, ()))]
        return any(getattr(uses._around[read][0], "attr", "") == "fullmatch" for read in reads)

    for call in uses._may_call:
        name = _called(call)
        is_regex = name in _NAMES_OF_REGEX and uses._whole_name(call.func) == f"re.{name}"
        given = _given_to(call, "pattern" if is_regex else "regex") if is_regex or name in _TAKES_REGEX else None
        text = text_of(given[0]) if given else None
        if text is None or not _IN_REGEX_RE.search(text) or _is_in_test(uses, call) or _is_test_file(uses):
            continue
        texts = _given_to(call, "pattern", *["repl"] * name.startswith("sub"), "string") if name != "compile" else None
        if is_regex and texts and texts[-1] and uses._is_known(texts[-1]):
            continue  # re.match(WORDS, "1.0 beta")
        at = _FLAGS_AT.get(name, 2)
        others = [*call.args[at:at + 1], *(k.value for k in call.keywords if k.arg == "flags")]
        names = {_last_name(part) for one in others for part in ast.walk(one)} & _REGEX_FLAGS
        flags = reduce(or_, (int(getattr(re, name)) for name in names), 0)
        its_flags = _ALL_FLAGS_RE.match(text)
        its_flags = its_flags.group() if its_flags else ""
        is_verbose = flags & re.VERBOSE or "x" in its_flags
        whole = rf"{its_flags}(?:{text[len(its_flags):]})\Z" if not is_verbose else text
        texts = [whole] if name == "fullmatch" else [text, whole] if name == "compile" and is_whole(call) else [text]
        if not _SHORT_TEXT_RE.match(text) and any(_attack_on(one, flags) for one in texts):
            yield call


# ---------------------------------------------------------------------------
# What a program lets others do, or see
# ---------------------------------------------------------------------------
_CSRF_SETTING_RE = _Regex(r"(?:WTF_)?CSRF_ENABLED|WTF_CSRF_CHECK_DEFAULT|JWT_COOKIE_CSRF_PROTECT")
_FOR_LOGGED_IN_RE = _Regex(  # a page for who has the cookie of a session
    r"\brequest\.(?:user|session)\b|\bcurrent_user\b|\b(?:login|permission|staff_member)_required\b|(?<![.\w])session\["
    r"|\bLoginRequiredMixin\b"
)
_CHANGES_RE = _Regex(  # .. that changes something
    r"\brequest\.(?:POST|body|data|form|FILES|files|json)\b|['\"](?:POST|PUT|PATCH|DELETE)['\"]|\bdef (?:post|put|patch|delete)\b"
)
_OWN_PROOF_RE = _Regex(
    r"(?i)hmac|signature|api_?key|authorization|bearer|jwt|webhook|csrf_?token|check_csrf|verify_token|\btoken_\w+|api_view"
)
_OF_AN_API_RE = _Regex(r".*(?:APIView|ViewSet|Generic\w*View)")  # (of Django REST framework, which asks for the token itself)
# What an app of Flask has against requests that other sites send, or if its users have no cookie
_HAS_CSRF_RE = _Regex(r"(?i).*(?:csrf|seasurf|samesite|flask_?wtf|flaskform|request_loader).*")
_IS_VERIFY_RE = _Regex(r"(?i)(?:ssl_?|tls_?)?verify(?:_?(?:ssl|tls|certs?|certificates?|https|peer|host))?")
_IS_SITE_RE = _Regex(r"(?i)url|uri|host|server|endpoint")
_WEB_MODULES = frozenset("requests httpx aiohttp urllib3 urllib http httplib httplib2 ssl pycurl boto3 botocore".split())
_ASKS_A_SITE_RE = _Regex(  # requests.get(url, verify=verify), Client(url, verify=verify), super().__init__(..)
    r"(?i)(?:.*_)?(?:get|post|put|patch|delete|head|options|request|send|fetch|call|open|connect|stream|urlopen|download)"
    r"|.*(?:client|session|connector|connection|transport|adapter|api|http|request|search).*|__init__|partial|update"
)
_HAS_LOGIN_RE = _Regex(r"(?i)(?:proxy-)?authorization|(?:set-)?cookie|(?:x-)?(?:api-key|auth-token|access-token)")
_HIDES_RE = _Regex(r"(?i).*(?:mask|redact|hide|obfuscate|censor|scrub|sanitize|truncate).*")
# The check that the user is logged in, or may do it, in the name of a decorator, of `Depends(name)`, or of
# a type, `user: AdminUser`,
_ASKS_WHO_RE = _Regex(
    r"(?i).*(?:log(?:ged_?)?_?in|auth|admin|permission|perms|role|jwt|staff|superuser|protect|require|current_\w*(?:user|session)"
    r"|api_?key|verify|scope|access|owner|token|guard|allow|only|get_(?:active_)?user|bearer|credential|identity|security).*"
)
_IS_WHO_RE = _Regex(r"(?i)(?:\w+\.)*(?:current_?\w*user|\w*admin\w*user|super_?user|auth\w*user|logged\w*user|(?:user|auth)_?dep\w*)")
# ... or in the function of the page itself,
_LOOKS_WHO_RE = _Regex(
    r"(?i)current_user|request\.(?:user|headers|state)|\b40[13]\b|permission|authori[sz]|is_admin|authenticat|signature|check_|verify_"
    r"|\bsession(?:\[|\.get\(['\"])|\bin (?:\w+\.)?session\b|require|login|\bg\.\w*user|token(?!s)|api_?key(?!s)"
)
# ... decorators and dependencies that don't ask for it,
_NOT_WHO_RE = _Regex(
    r"(?i)(?:.*_)?(?:db|database|session|settings|config|cached?|redis|repo(?:sitory)?|service|client|logger|pagination|params"
    r"|engine|conn(?:ection)?|cursor|storage|queue|templates|limit(?:er)?|limits|exempt|cross_origin|swag_from|doc|response"
    r"|arguments|marshal_with|expect|use_args|use_kwargs|inject|timed|sessiondep|dbdep|dbsession)"
)
# ... and pages that are for all, or that all can add to
_FOR_ALL_RE = _Regex(
    r"(?i)log_?(?:in|out)|sign_?(?:in|up|out)|register|auth|/token\b|^token$|callback|hook|health|ping|public|reset|forgot"
    r"|password|verify|confirm|contact|subscribe|static|status|setup|install|search|query|metrics|report|session"
    r"|refresh|activate|invite|sso|saml|captcha|anonymous|guest|feedback|track|event"
)
_ADDED_BY_ALL_RE = _Regex(
    r"(?i)comment|cart\b|basket|newsletter|predict|vote|(?:/|_|^)(?:users?|accounts?|open)(?:/?$|_)|/users?\b|^/$|index"
)
# `TestConfig`, `test_login`, `app.testing`, `settings.DEBUG`, but not `latest` and `Contest`
_FOR_TESTS_RE = _Regex(
    r"(?:(?<![A-Za-z])(?i:tests?|testing|fixtures?|debug|dev|development|local)"
    r"|(?<=[a-z0-9])(?:Tests?|Testing|Fixtures?|Debug|Dev|Development|Local))(?![a-z])"
)
_TEST_MODULE_RE = _Regex(r"(?:pytest|unittest|flask_testing|nose|(?:django|rest_framework|tornado|starlette|fastapi)\.test\w*)(?:\..*)?")


def _is_for_tests(uses: _Uses, node: ast.AST) -> bool:
    """
    True for what only the tests have, or who writes the program: in `class TestConfig:`, in a fixture, below
    `if app.debug:` (but not below `if not app.debug:`), near `TESTING = True`.
    """
    if "tests" not in uses._known:
        uses._known["tests"] = any(map(_TEST_MODULE_RE.fullmatch, uses._imported.values()))
    scopes = [*uses._around[node][2][1:], node]
    names = [_name_of(d) for one in scopes for d in getattr(one, "decorator_list", ())]
    names += [getattr(one, "name", "") for one in scopes]
    if uses._known["tests"] or any(map(_FOR_TESTS_RE.search, names)):
        return True
    below = node
    while below in uses._around:
        above, field, _ = uses._around[below]
        if isinstance(above, (ast.If, ast.IfExp)) and field in ("body", "orelse"):
            is_not = isinstance(getattr(above.test, "op", None), ast.Not) or isinstance(
                getattr(above.test, "ops", [None])[0], (ast.NotEq, ast.IsNot, ast.NotIn)
            )
            is_so = (field == "body") is not is_not
            if (_FOR_TESTS_RE if is_so else _Regex("(?i)prod")).search(ast.unparse(above.test)):
                return True
        below = above
    if "testing" not in uses._known:  # the scopes that have `TESTING = True`
        rows = [row for row, name, value in _settings_in(uses) if name == "TESTING" and getattr(value, "value", None) is True]
        uses._known["testing"] = {uses._tree for _ in rows} | {scope for row in rows for scope in uses._around[row][2]}
    return next((one for one in uses._around[node][2][:0:-1] if hasattr(one, "body")), uses._tree) in uses._known["testing"]


def _is_true(uses: _Uses, node: Optional[ast.AST]) -> bool:
    """True for `True` and "true", also by a variable that has nothing else."""
    if isinstance(node, ast.Constant):
        return node.value is True or str(node.value).lower() == "true"

    def is_true(value: ast.AST) -> bool:
        return _is_true(uses, value)

    return node is not None and _dotted(node) != "" and uses._all_are(is_true, node)


def _is_false(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _does_nothing(function: ast.AST, *values: object) -> bool:
    """True if a function only has `return True` (or another one of these values), or `pass`."""
    rows = [row for row in function.body if not isinstance(row, ast.Expr) or not isinstance(row.value, ast.Constant)]
    last = [*rows, ast.Pass()][0]
    value = getattr(last, "value", None)
    is_it = isinstance(last, ast.Pass) and None in values or isinstance(last, ast.Return) and (
        value is None and None in values or isinstance(value, ast.Constant) and any(value.value is one for one in values)
    )
    return is_it and len(rows) < 2


def _settings_in(uses: _Uses) -> Iterator[tuple[ast.AST, str, ast.AST]]:
    """What the file sets by a name: `DEBUG = True`, `app.config["DEBUG"] = True`, `update(DEBUG=True)`, `{"DEBUG": True}`."""
    for node in uses._around:
        pairs: list = []
        if isinstance(node, ast.Assign):
            pairs = [(uses._text_of(t.slice) if isinstance(t, ast.Subscript) else _last_name(t), node.value) for t in node.targets]
        elif isinstance(node, ast.Call):
            pairs = [(k.arg, k.value) for k in node.keywords]
            pairs += [(uses._text_of(node.args[0]), node.args[1])] if _called(node) == "setdefault" and len(node.args) == 2 else []
        elif isinstance(node, ast.Dict):
            pairs = [(uses._text_of(key), value) for key, value in zip(node.keys, node.values) if key is not None]
        yield from ((node, name, value) for name, value in pairs if name)


def _csrf_off(uses: _Uses) -> Iterator[ast.AST]:
    """
    `WTF_CSRF_ENABLED = False`, `@csrf_exempt` on a page for who is logged in, a list of the parts of
    Django with the sessions and without CsrfViewMiddleware, an app of Flask with the logins of
    flask_login, a page that takes a form from who is logged in, and nothing about CSRF in the file:
    other sites can send a form as the user.
    """
    settings = [*_settings_in(uses)]
    told = {name: value for _, name, value in settings}
    texts = {node.value for node in uses._around if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    ways = {part.value for part in ast.walk(told.get("JWT_TOKEN_LOCATION", ast.Constant("cookies"))) if isinstance(part, ast.Constant)}
    is_fine = {  # (the code asks for the token by itself; the login isn't in a cookie, or other sites can't send it)
        "WTF_CSRF_CHECK_DEFAULT": any(_called(call) == "protect" for call in uses._may_call),
        "JWT_COOKIE_CSRF_PROTECT": "cookies" not in ways or "JWT_COOKIE_SAMESITE" in told,
    }

    def is_open(page: ast.AST) -> bool:
        """True for a page for who is logged in that changes something, without another proof of who asks."""
        whole = ast.unparse(page)
        return all(one.search(whole) for one in (_FOR_LOGGED_IN_RE, _CHANGES_RE)) and not _OWN_PROOF_RE.search(whole)

    def has_open_form() -> bool:
        """True if there is a page of Flask that takes a form by itself, without FlaskForm."""
        words = {*texts, *told, *map(_dotted, uses._around), *uses._imported.values()}
        if not any(_called(call) == "Flask" for call in uses._may_call) or any(map(_HAS_CSRF_RE.fullmatch, words)):
            return False
        pages = [f for f in uses._around if isinstance(f, _FUNCTIONS) and any(_name_of(d) in _ROUTES for d in f.decorator_list)]
        others = re.compile(r"\b(?:login_user|validate_on_submit|get_json)\(|\brequest\.json\b")
        return any(is_open(page) and not others.search(ast.unparse(page)) for page in pages)

    found = [node for node, name, value in settings if _is_false(value) and _CSRF_SETTING_RE.fullmatch(name) and not is_fine.get(name)]
    for node, name, value in settings:
        if name in ("MIDDLEWARE", "MIDDLEWARE_CLASSES") and isinstance(node, ast.Assign):
            parts = [uses._text_of(part) or "" for part in getattr(value, "elts", ())]
            is_told = any("csrf" in text.lower() or re.fullmatch(r"tests?(?:\.\w+)*", text) for text in texts)
            if any(part.endswith((".SessionMiddleware", ".AuthenticationMiddleware")) for part in parts) and not is_told:
                found.append(node)
    for node in uses._around:
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            page = node
            if node.name == "dispatch" and isinstance(uses._around[node][2][-1], ast.ClassDef):
                page = uses._around[node][2][-1]
            is_free = re.search(r"\bcsrf_exempt\b|\bcsrf\w*\.exempt\b", " ".join(map(ast.unparse, node.decorator_list)))
            is_api = any(_OF_AN_API_RE.fullmatch(_last_name(base)) for base in getattr(page, "bases", ()))
            if is_free and not is_api and is_open(page) or node.name == "enforce_csrf" and _does_nothing(node, None):
                found.append(page)  # (enforce_csrf: of the sessions in Django REST framework)
    logins = [call for call in uses._may_call if _called(call) == "LoginManager"]
    found += logins if logins and has_open_form() else []
    yield from (node for node in found if not _is_for_tests(uses, node))


def _open_pages(uses: _Uses) -> Iterator[ast.AST]:
    """
    A page that changes something, `@app.delete("/users/<id>")`, and doesn't ask who the user is, as most
    pages of the file do by a decorator, `@login_required`, or by `Depends(current_user)`.
    """
    def asks(name: str) -> Optional[bool]:
        """True if a function asks who the user is, None if nobody knows."""
        inside = " ".join(map(ast.unparse, uses._functions.get(name, ())))
        if _ASKS_WHO_RE.fullmatch(name) or _LOOKS_WHO_RE.search(inside):
            return True
        return False if inside or not name or _NOT_WHO_RE.fullmatch(name.rpartition(".")[2]) else None

    def names_in(node: ast.AST) -> list[str]:
        """The functions given to `Depends()`: `require_role` for `Depends(require_role("admin"))`."""
        given = [part.args[0] for part in ast.walk(node) if _called(part) in ("Depends", "Security") and part.args]
        return [_dotted(one) or _dotted(getattr(one, "func", None)) or _called(one) for one in given]

    def types_in(function: ast.AST) -> list[str]:
        """The same for the types of the parameters: `admin: AdminUser`, by `AdminUser = Annotated[User, Depends(get_admin)]`."""
        given = function.args
        kinds = [arg.annotation for arg in given.posonlyargs + given.args + given.kwonlyargs if arg.annotation is not None]
        names = [name for kind in kinds for value in uses._values_of(kind) if value is not None for name in names_in(value)]
        return names + ["current_user" for kind in kinds if _IS_WHO_RE.fullmatch(_dotted(kind))]

    pages: dict = {}
    for function in (node for node in uses._around if isinstance(node, _FUNCTIONS)):
        routes = [d for d in function.decorator_list if isinstance(d, ast.Call) and _name_of(d) in _ROUTES and _object_of(d)]
        paths = [uses._text_of(d.args[0]) or "" for d in routes if d.args]
        if any("/" in path for path in paths):
            names = [name for one in (function.args, *routes) for name in names_in(one)] + types_in(function)
            names += [_dotted(d) or _dotted(getattr(d, "func", None)) or _name_of(d) for d in function.decorator_list if d not in routes]
            pages[function] = [*map(asks, names)], routes, paths
    asked = sum(True in answers for answers, *_ in pages.values())
    if asked < 3 or asked < 0.6 * len(pages):
        return
    for call in uses._may_call:  # APIRouter(dependencies=[Depends(current_user)]) asks for all of them, and so does
        is_for_all = _called(call) in ("APIRouter", "FastAPI", "include_router") and any(k.arg == "dependencies" for k in call.keywords)
        is_before = _called(call).startswith("before") and call.args  # @app.before_request, bp.before_request(ask_login)
        if is_for_all or is_before or _called(call) == "add_middleware" and _ASKS_WHO_RE.fullmatch(_dotted(_first_given(call))):
            return
    for function in (node for node in uses._around if isinstance(node, _FUNCTIONS)):
        names = [*map(_name_of, function.decorator_list)]
        if any("before" in name for name in names) or "middleware" in names and _LOOKS_WHO_RE.search(ast.unparse(function)):
            return
    for function, (answers, routes, paths) in pages.items():
        listed = [part for d in routes for k in d.keywords if k.arg == "methods" for part in ast.walk(k.value)]
        methods = {_name_of(d) for d in routes} | {str(getattr(part, "value", "")).lower() for part in listed}
        if any(answer is not False for answer in answers) or methods.isdisjoint(("post", "put", "patch", "delete")):
            continue
        is_open = any(map(_FOR_ALL_RE.search, (function.name, *paths)))
        if methods.isdisjoint(("put", "patch", "delete")) and not re.search("(?i)delete|remove|update|edit|change|set_", function.name):
            is_open = is_open or any(map(_ADDED_BY_ALL_RE.search, (function.name, *paths)))
        if not is_open and not any(map(_LOOKS_WHO_RE.search, map(ast.unparse, function.body))) and not _is_for_tests(uses, function):
            yield function


def _open_cors(uses: _Uses) -> Iterator[ast.AST]:
    """
    `CORS(app, supports_credentials=True)`, `allow_origins=["*"], allow_credentials=True`: the scripts of
    any site can ask with the cookies of who visits it, and read the answers.
    """
    def is_all(node: Optional[ast.AST]) -> bool:
        """True for "*", ["*"], a regex for any site, and a variable with it."""
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(map(is_all, node.elts))
        if isinstance(node, ast.Constant):
            return re.fullmatch(r"\*|\^?(?:https?\??:(?://|\\/\\/))?\.[*+]\$?", str(node.value)) is not None
        return node is not None and _dotted(node) != "" and uses._all_are(is_all, node)

    def found() -> Iterator[ast.AST]:
        set_to = {name: node for node, name, _ in settings if isinstance(node, ast.Assign)}
        is_all_of_django = [name for name in ("CORS_ORIGIN_ALLOW_ALL", "CORS_ALLOW_ALL_ORIGINS") if name in set_to]
        if is_all_of_django and _is_true(uses, getattr(set_to.get("CORS_ALLOW_CREDENTIALS"), "value", None)):
            yield from (set_to[name] for name in is_all_of_django if _is_true(uses, set_to[name].value))
        later: dict = {}  # cors = CORS(), and then cors.init_app(app, supports_credentials=True)
        for call in uses._may_call:
            for maker in uses._values_of(_object_of(call)) if _called(call) == "init_app" else ():
                if _called(maker) == "CORS":
                    later.setdefault(maker, []).append(call)
        for call in uses._may_call:
            given = {k.arg: k.value for one in (call, *later.get(call, ())) for k in one.keywords}
            if _called(call) in ("CORS", "cross_origin") and _is_true(uses, given.get("supports_credentials")):
                sites = given.get("resources")
                inside = [part for value in (sites, *uses._values_of(sites)) if value for part in ast.walk(value)]
                origins = [value for part in inside if isinstance(part, ast.Dict) for key, value in zip(part.keys, part.values)
                           if uses._text_of(key) == "origins"]
                origins += [given["origins"]] if "origins" in given else []
                is_told = any(name == "CORS_ORIGINS" for _, name, _ in settings) or None in given
                is_told = is_told or "resources" in given and not inside or any(len(one.args) > 1 for one in (call, *later.get(call, ())))
                if any(map(is_all, origins)) or not origins and not is_told:
                    yield next(one for one in (call, *later.get(call, ())) if any(k.arg == "supports_credentials" for k in one.keywords))
            elif _is_true(uses, given.get("allow_credentials")):
                if any(map(is_all, (given.get("allow_origins"), given.get("allow_origin_regex")))):
                    yield call
                above, _, _ = uses._around[call]  # aiohttp_cors.setup(app, defaults={"*": ResourceOptions(..)})
                if isinstance(above, ast.Dict) and any(is_all(k) for k, v in zip(above.keys, above.values) if v is call):
                    yield call

    settings = [*_settings_in(uses)]
    yield from (node for node in found() if not _is_for_tests(uses, node))


def _open_origins(uses: _Uses) -> Iterator[ast.AST]:
    """
    `def check_origin(self, origin): return True`, `SocketIO(app, cors_allowed_origins="*")`: a script of any
    site can talk with the program as who visits it. `origin.startswith("https://shop.com")` lets in
    https://shop.com.example.org too.
    """
    def is_origin(node: Optional[ast.AST], seen: tuple = ()) -> bool:
        """True for the site that asks: `headers.get("Origin")`, `request.referrer`, or a variable with it."""
        if isinstance(node, ast.BoolOp):
            return is_origin(node.values[0], seen)
        if _called(node) in ("lower", "strip", "rstrip", "decode"):
            return is_origin(_object_of(node), seen)
        if isinstance(node, (ast.Subscript, ast.Call)):
            key = uses._text_of(_first_given(node) if _called(node) == "get" else getattr(node, "slice", None)) or ""
            owner = _last_name(_object_of(node) if isinstance(node, ast.Call) else node.value)
            is_name = re.fullmatch(r"(?i)(?:HTTP_)?(?:origin|referer)", key) is not None
            return is_name and re.fullmatch(r"(?i).*headers?|META|environ|env", owner) is not None
        if node is None or node in seen or not re.fullmatch(r"(?i)(?:\w+_)?(?:origin|referr?er)", _last_name(node)):
            return False
        if isinstance(node, ast.Attribute):
            return _last_name(node.value) in ("request", "req")
        values = [value for value in uses._values_of(node) if value is not None]
        function = uses._variable(node)[0]
        is_given = isinstance(function, _FUNCTIONS) and node.id in _parameters_of(function)
        is_named = is_given and re.search("(?i)origin|cors|referr?er|csrf|trusted|allowed", function.name) is not None
        return is_named or any(is_origin(value, (*seen, node)) for value in values)

    def is_cut(node: Optional[ast.AST], is_begin: bool) -> bool:
        """True for "https://shop.com", which goes on in "https://shop.com.example.org"."""
        if isinstance(node, (ast.Tuple, ast.List)):
            return any(is_cut(part, is_begin) for part in node.elts)
        if re.search(r"\brequest\.(?:base|host)$", _dotted(node)):  # (of CherryPy and Django: without a `/`)
            return is_begin
        text = uses._text_of(node) or ""
        return re.fullmatch(r"https?://[\w?-]+(?:[.:][\w?-]+)*" if is_begin else r"[\w-]+(?:\.[\w-]+)+", text) is not None

    def is_check(node: ast.AST) -> bool:
        """True where somebody is refused, or let in, for it: not for `if referer.startswith("https://search.com"): count()`."""
        function = uses._function_of(uses._around[node][2])
        lets_in = r"\braise\b|\babort\(|\b40[013]\b|(?i:allow-origin|forbidden|denied|\bclose\()|\breturn (?:True|False)\b"
        return isinstance(uses._statement_of(node), ast.Return) or re.search(lets_in, ast.unparse(function)) is not None

    def parts_of(node: ast.AST) -> list[ast.AST]:
        """"*" and "https://shop.com", for `"*" if DEBUG else "https://shop.com"`."""
        return [node.body, node.orelse] if isinstance(node, ast.IfExp) else getattr(node, "elts", [node])

    for node in uses._around:
        if isinstance(node, _FUNCTIONS) and node.name == "check_origin" and _does_nothing(node, True):
            if not _is_for_tests(uses, node):
                yield node
        elif isinstance(node, ast.Call):
            origins = [k.value for k in node.keywords if k.arg == "cors_allowed_origins"]
            if any(uses._text_of(one) == "*" and not _is_for_tests(uses, one) for value in origins for one in parts_of(value)):
                yield node
            if _called(node) in ("startswith", "endswith") and len(node.args) == 1 and is_origin(_object_of(node)):
                if is_cut(node.args[0], _called(node) == "startswith") and is_check(node) and not _is_for_tests(uses, node):
                    yield node


def _unverified(uses: _Uses) -> Iterator[ast.AST]:
    """`def fetch(url, verify=False): return requests.get(url, verify=verify)`: who doesn't ask for it gets no check."""
    def is_given(read: ast.AST) -> bool:
        """True for `requests.get(url, verify=verify)` and `{"verify": verify}`, not for `save(model, verify=verify)`."""
        above, field, _ = uses._around[read]
        if isinstance(above, ast.keyword) and above.arg in ("verify", "verify_ssl", "verify_certs", "ssl"):
            return _ASKS_A_SITE_RE.fullmatch(_called(uses._around[above][0])) is not None
        if isinstance(above, ast.Dict) and field == "values":
            return uses._text_of(above.keys[above.values.index(read)]) in ("verify", "verify_ssl", "verify_certs")
        targets = [*map(_dotted, _targets_of(above))] if field == "value" else []
        if any(re.fullmatch(r"(?:.*session|s|client)\.verify", name) for name in targets):
            return True  # self.session.verify = verify
        fields = [read for name in targets if re.fullmatch(r"self\.\w+", name) for read in uses._read.get((uses._tree, name), ())]
        return any(map(is_given, fields))  # self.verify = verify, and then requests.get(url, verify=self.verify)

    is_web = not _WEB_MODULES.isdisjoint(whole.partition(".")[0] for whole in uses._imported.values())
    for function in [node for node in uses._around if isinstance(node, _FUNCTIONS)]:
        names = [*_parameters_of(function)]
        for name in filter(_IS_VERIFY_RE.fullmatch, names):
            if not any(map(_is_false, _default_of(function, name))) or _is_for_tests(uses, function):
                continue
            if not is_web and not re.search("(?i)ssl|tls|cert|http", name) and not any(map(_IS_SITE_RE.search, names)):
                continue  # def export(model, verify=False)
            if any(map(is_given, uses._read.get((function, name), ()))):
                yield function


def _logged_headers(uses: _Uses) -> Iterator[ast.AST]:
    """`logger.debug("headers: %s", request.headers)`: the cookies and the tokens of the users are in them."""
    def has_login(node: ast.AST) -> bool:
        name = re.sub(r"^(?:self|flask|cherrypy|bottle|handler)\.", "", _dotted(node))
        if re.fullmatch(r"request\.(?:headers|cookies|COOKIES|META)(?:\['(?i:authorization|cookie)'\])?", name):
            return True
        if name.endswith(".request.headers"):  # response.request.headers: those that the program has sent
            calls = [one.value if isinstance(one, ast.Await) else one for one in uses._sources_of(node.value.value)]
            sent = {k.arg: k.value for call in calls if isinstance(call, ast.Call) for k in call.keywords}
            auth = sent.get("auth")
            return getattr(auth, "value", auth) is not None or "headers" in sent and has_login(sent["headers"])
        items = uses._items_of(node) if isinstance(node, (ast.Name, ast.Attribute, ast.Dict)) else ()
        items = [value for key, value in items if _HAS_LOGIN_RE.fullmatch(key or "") and "?" in (uses._text_of(value) or "?")]
        return any(is_there(value, node) for value in items if not _HIDES_RE.fullmatch(_called(value)))

    def is_there(value: ast.expr, headers: ast.expr) -> bool:
        """False for what the function adds only later, and for what another class has in its own `self.headers`."""
        row, its_row = uses._statement_of(headers), uses._statement_of(value)
        scopes, its_scopes = uses._around[row][2], uses._around[its_row][2]
        if uses._function_of(scopes) is uses._function_of(its_scopes):
            is_again = any(isinstance(one, _LOOPS) for one in uses._all_around(row))
            return is_again or uses._order[its_row] <= uses._order[row]
        owner = [one for one in its_scopes if isinstance(one, ast.ClassDef)][-1:] if _dotted(headers).startswith("self.") else []
        return not owner or owner[0] in scopes or owner[0].name in uses._bases_around(headers)

    def parts_of(node: ast.AST) -> Iterator[ast.AST]:
        """What is written: `headers`, for `json.dumps(dict(headers), indent=2)`, but not for `headers["Host"]`."""
        if isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Tuple, ast.List, ast.FormattedValue)):
            for _, part in _children(node):
                yield from parts_of(part)
        elif isinstance(node, ast.Call):
            is_same = _called(node) in ("dumps", "dict", "str", "repr", "list", "pformat", "items", "format", "copy")
            for part in (*node.args, *([_object_of(node)] if _object_of(node) is not None else [])) if is_same else ():
                is_names = _called(node) == "list" and _dotted(part) and uses._items_of(part)  # list(headers): only the names
                yield from () if is_names else parts_of(part)
        else:
            yield node
            pairs = [*zip(node.keys, node.values)] if isinstance(node, ast.Dict) else []  # extra={"headers": request.headers}
            is_hidden = any(_HAS_LOGIN_RE.fullmatch(uses._text_of(key) or "") for key, _ in pairs if key is not None)
            for value in (value for key, value in pairs if key is not None or not is_hidden):  # {**headers, "Cookie": "***"}
                yield from parts_of(value)

    for call in uses._may_call:
        owner, name = _last_name(_object_of(call)), _called(call)
        if name in uses._imported and _object_of(call) is None:  # from logging import info
            owner, _, name = uses._whole_name(call.func).rpartition(".")
        is_log = _LOGGED_RE.fullmatch(name) and _LOGS_RE.fullmatch(owner) or re.fullmatch(r"(?:log_\w+|\w+_log)", name)
        given = [*call.args, *(k.value for k in call.keywords)] if is_log else []
        if any(has_login(part) for arg in given for part in parts_of(arg)) and not _is_in_test(uses, call):
            yield call


def _upload_names(uses: _Uses) -> Iterator[ast.AST]:
    """
    `upload.save(os.path.join(FOLDER, upload.filename))`: who sends the file chooses its name, as `../app.py`.
    Not if the code shows that it comes from a request: REQUEST-ARGS-001 tells that.
    """
    if any(whole.partition(".")[0] == "bottle" for whole in uses._imported.values()):
        return  # (Bottle cleans the name by itself)
    for call in uses._may_call:
        owner, given = _dotted(_object_of(call)), call.args[:1]
        if _called(call) != "save" or not owner or not given or uses._is_upload(_object_of(call)):
            continue
        parts, seen = [given[0]], set()
        while parts:  # `path = os.path.join(FOLDER, upload.filename)` before
            inside = [part for part in ast.walk(parts.pop()) if _dotted(part) and _dotted(part) not in seen]
            seen.update(map(_dotted, inside))
            names = [part for part in inside if isinstance(part, ast.Name)]
            parts += [value for name in names for value in uses._values_of(name) if value is not None]
        if f"{owner}.filename" in seen and _Given(uses, call, _GOOD_PATH, given[0]).level() == _PUT_IN:
            yield call


_CHECKS_OF_CODE = {
    "own_lock": _own_locks, "endless_loop": _endless_loops, "past_the_end": _past_the_end,
    "short_key": _short_keys, "payload": _payloads, "empty_password": _empty_passwords,
    "slow_comparison": _slow_comparisons, "password_hash": _fast_password_hashes,
    "open_template": _open_templates, "script_filter": _script_filters, "markdown": _markdown_pages,
    "form_errors": _form_errors, "debugger": _debuggers, "ldap_text": _ldap_texts, "ldap_login": _ldap_logins,
    "clear_ldap": _clear_ldap_logins, "joined_path": _joined_paths, "written_key": _written_keys, "password_table": _password_tables,
    "ssh_login": _ssh_logins, "slow_regex": _slow_regexes, "csrf_off": _csrf_off, "open_cors": _open_cors,
    "open_page": _open_pages, "open_origin": _open_origins, "unverified": _unverified,
    "logged_headers": _logged_headers, "upload_name": _upload_names,
}


# ---------------------------------------------------------------------------
# EngineResult schema (matches tests/run_engine.py expectations)
# ---------------------------------------------------------------------------
def encode_inline(code: str) -> str:
    """Inline-encode: replace newlines with literal `\\n ` (bash-compat)."""
    return code.replace("\n", "\\n ")


_MARKS = (
    (codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),  # (the first one starts as the next one)
    (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"),
)


def decode(data: bytes) -> str:
    """
    The code in the bytes of a file, with `\\n` at the end of each line.

    UTF-8 always: source files routinely contain en/em dashes, smart
    quotes, and other non-ASCII punctuation in docstrings and string
    literals. Letting Python pick the system code page would mangle
    those characters on Windows and produce different scan results
    than on macOS / Linux. (Some editors on Windows start the file with a
    byte order mark, which is no part of the code. PowerShell writes UTF-16.)
    """
    for mark, encoding in _MARKS:
        if data.startswith(mark):
            return decode(data.decode(encoding, errors="replace").encode(errors="replace"))
    try:
        code = data.decode("utf-8-sig")
    except UnicodeDecodeError:  # an old file, `# -*- coding: latin-1 -*-`
        code = data.decode("latin-1")
    return code.replace("\r\n", "\n").replace("\r", "\n")


def check(code: str, rules: list[Rule]) -> list[dict]:
    """What is wrong in a whole text, as to_engine_result() tells it in `findings`."""
    return _for_editor(scan(code, rules), code, "")


def _for_editor(matches: list[dict], code: str, above: str) -> list[dict]:
    """
    The matches as an editor shows them, in the order of the lines. These are counted
    (from 1) from the start of `above`, which is what the file has before the code.
    """
    rows, others = _rows(code), len(_rows(above))
    found: dict[tuple[int, str], dict] = {}  # (a rule can match a line for more than one variable)
    for m in sorted(matches, key=lambda m: m["line"]):
        found.setdefault((m["line"], m["rule_id"]), {
            "line": others + m["line"],
            "code": rows[m["line"] - 1],
            **{key: m[key] for key in ("rule_id", "cwe", "owasp", "description", "comment")},
        })
    by_line: dict[int, list[dict]] = {}
    for finding in found.values():
        by_line.setdefault(finding["line"], []).append(finding)
    for findings in by_line.values():
        _tell_same(findings)
    return list(found.values())


def _tell_same(findings: list[dict]) -> None:
    """
    More than one rule can report the same defect of a line: one sees a value from a
    request there, others the command that it gets into. `same_as` is then the rule that
    says it best, for all but that one. Only for values that get where they do harm:
    MD5 and SHA-1 on the same line are two defects.
    """
    def is_worse(finding: dict) -> tuple[bool, bool]:
        only_says_where_from = finding["description"].endswith("used without a check")
        return only_says_where_from, finding["comment"] == finding["description"]  # (no advice)

    def kinds(finding: dict) -> list[str]:
        return ["CWE-798" if cwe == "CWE-321" else cwe for cwe in finding["cwe"]]  # (a key is a secret, too)

    best: dict[str, dict] = {}  # for each weakness; of equals the last one
    for finding in sorted(findings, key=is_worse, reverse=True):
        best.update(dict.fromkeys(kinds(finding), finding))
    for finding in findings:
        others = [best[cwe] for cwe in kinds(finding)]
        is_known = all(cwe in _WEAKNESSES or cwe == "CWE-798" for cwe in kinds(finding))
        is_same = is_known and all(other is not finding for other in others)
        finding["same_as"] = others[0]["rule_id"] if others and is_same else None


def to_engine_result(
    matches: list[dict], code: str, rules: list[Rule],
    before: str = "", after: str = "", folder: Optional[Path] = None,
    cell: Optional[tuple[str, str]] = None,
) -> dict:
    """
    Translate matches into the EngineResult schema used by parity tests.
    `cell` is what a notebook cell has before and after the code, when
    `before` and `after` include the other cells: new imports go in the cell.

    `original_code` and `remediated_code` keep the inline encoding of the bash
    engine, which can't be decoded when the code itself contains a literal
    `\\n `. Editors must apply `edit` instead: it is None when there is
    nothing to change.

    `findings` tells for each line (of the file or, with `cell`, of the cell) which
    rule reports it, the text of the line, the weaknesses with their categories,
    what is wrong (`description`) and what to do about it (`comment`, which is the
    description again if the rule has no advice). With `same_as` it is the defect that
    this other rule reports on the same line, and says better. `remaining` are those
    that are left when `edit` is applied, with the lines that they have then.
    """
    if not matches:
        return {
            "status": "safe",
            "vulnerabilities": [],
            "original_code": "",
            "remediated_code": "",
            "comments": [],
            "imports": [],
            "edit": None,
            "error": None,
            "findings": [],
            "remaining": None,
        }

    vuln_set: set[str] = set()
    for m in matches:
        for cat in m.get("owasp", []):
            if cat:
                vuln_set.add(cat)
    vulnerabilities = sorted(vuln_set)

    original_inline = encode_inline(code)

    patched_code, imports_added = remediate(code, matches, rules, before, after, folder)
    remediated_inline = encode_inline(patched_code)

    seen_comments: set[str] = set()
    comments: list[str] = []
    for m in matches:
        c = m.get("comment", "").strip()
        if c and c not in seen_comments:
            seen_comments.add(c)
            comments.append(c)

    above, below = cell or (before, after)
    edit, remaining = build_edit(code, patched_code, imports_added, above, below), None
    if edit:
        left = scan(edit["code"], rules, edit["imports"] + before, after)
        remaining = _for_editor(left, edit["code"], edit["imports"] + above)

    return {
        "status": "vulnerable",
        "vulnerabilities": vulnerabilities,
        "original_code": original_inline,
        "remediated_code": remediated_inline,
        "comments": comments,
        "imports": imports_added,
        "edit": edit,
        "error": None,
        "findings": _for_editor(matches, code, above),
        "remaining": remaining,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description="Redlyne Python engine — Devaic v2.0 schema."
    )
    parser.add_argument("input", type=Path, help="Path to the Python file to scan")
    parser.add_argument(
        "--format",
        choices=["detail", "engine-result"],
        default="detail",
        help=(
            "Output format. 'detail' (default): per-match JSON with rule_id, "
            "line, captures. 'engine-result': normalized schema used by "
            "the parity test."
        ),
    )
    parser.add_argument(
        "--lines", metavar="FIRST:LAST",
        help=(
            "Analyse only these lines (1-based, inclusive). The rest of the "
            "file only tells what their variables hold, and if the patch fits "
            "in it."
        ),
    )
    parser.add_argument(
        "--cell", metavar="FIRST:LAST",
        help=(
            "The file holds the cells of a notebook, and these are the lines "
            "of the one to analyse. `imports_line` and the lines of the "
            "findings are counted from there."
        ),
    )
    parser.add_argument(
        "--folder", type=Path, metavar="DIR",
        help=(
            "Where the file comes from, if the input is a copy of it. Patches "
            "don't import a module that a file in there would hide."
        ),
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print warnings about rules that failed to load (stderr).",
    )
    args = parser.parse_args()

    if not args.input.exists():
        print(f"Input not found: {args.input}", file=sys.stderr)
        sys.exit(1)

    if not hasattr(ast, "unparse"):  # Python 3.8
        print(
            "# this Python is too old to look for SQL injections: use Python 3.10+",
            file=sys.stderr,
        )

    t0 = time.perf_counter()
    rules, load_errors = load_rules(verbose=args.verbose, compiled=re.compile if args.verbose else _Regex)
    t_load = time.perf_counter() - t0

    code = decode(args.input.read_bytes())
    rows = code.split("\n")

    def span(option: str, value: Optional[str], low: int, high: int) -> tuple[int, int]:
        try:
            first, last = (int(n) for n in (value or f"{low}:{high}").split(":"))
        except ValueError:
            parser.error(f"{option} must look like FIRST:LAST")
        if not low <= first <= last <= high:
            parser.error(f"{option} must be within {low}:{high}")
        return first, last

    def around(top: int, bottom: int) -> tuple[str, str]:
        """What these lines have before and after the ones to analyse."""
        return (
            "".join(row + "\n" for row in rows[top - 1:first - 1]),
            "".join("\n" + row for row in rows[last:bottom]),
        )

    cell = span("--cell", args.cell, 1, len(rows))
    first, last = span("--lines", args.lines, *cell)
    code = "\n".join(rows[first - 1:last])

    t1 = time.perf_counter()
    matches = scan(code, rules, *around(1, len(rows)))
    t_scan = time.perf_counter() - t1

    if args.format == "engine-result":
        folder = args.folder or args.input.parent
        output = to_engine_result(
            matches, code, rules, *around(1, len(rows)), folder, around(*cell)
        )
    else:
        for m in matches:
            m["line"] += first - 1
        output = {
            "input": str(args.input),
            "rules_loaded": len(rules),
            "rules_skipped": len(load_errors),
            "matches_found": len(matches),
            "matches": matches,
            "_timing": {
                "load_ms": round(t_load * 1000, 2),
                "scan_ms": round(t_scan * 1000, 2),
                "total_ms": round((t_load + t_scan) * 1000, 2),
            },
        }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
