#!/usr/bin/env python3
"""The questions that .github/workflows/release.yml asks before and after it publishes.

    python scripts/release.py check [--trial]            is there a new version, and is it ready?
    python scripts/release.py notes                      the text of the release, from CHANGELOG.md
    python scripts/release.py packages FOLDER            is the right code in these packages?
    python scripts/release.py online FOLDER [--trial]    is this what people get now?

It publishes nothing and changes nothing. It needs Python and Git, nothing else.
"""
import datetime
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPOSITORY = "redlyne-ai/redlyne"
EXTENSION = "redlyne.redlyne-ai"
GALLERY = "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"
WAIT = 35 * 60  # seconds: Microsoft checks an extension before it shows it


def stop(message: str) -> None:
    print(f"::error::{message}" if "GITHUB_ACTIONS" in os.environ else message, file=sys.stderr)
    raise SystemExit(1)


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


# --- before ---------------------------------------------------------------------


def version() -> str:
    """The version, if it is the same wherever it is written."""
    lock = json.loads(read("package-lock.json"))
    python = re.search(r'^version = "(.+?)"', read("pyproject.toml"), re.M)
    found = {
        "package.json": json.loads(read("package.json"))["version"],
        "package-lock.json": lock["version"],
        "package-lock.json, packages": lock["packages"][""]["version"],
        "pyproject.toml": python and python[1],
    }
    if len(set(found.values())) != 1:
        stop("Not the same version everywhere: " + ", ".join(f"{v} in {k}" for k, v in found.items()))
    if not re.fullmatch(r"\d+\.\d+\.\d+", found["package.json"]):
        stop(f"{found['package.json']} isn't a version like 1.2.3")
    return found["package.json"]


def changes(wanted: str) -> "tuple[str, str]":
    """The date and the text of a version in CHANGELOG.md, where it has to be the first one."""
    first = re.search(r"^## \[(.+?)\](?: - (\S+))?[ \t]*\n(.*?)(?=^## \[|\Z)", read("CHANGELOG.md"), re.M | re.S)
    if not first or first[1] != wanted:
        stop(f"CHANGELOG.md begins with {first[1] if first else 'nothing'}, not with {wanted}")
    try:
        datetime.date.fromisoformat(first[2] or "")
    except ValueError:
        stop(f"CHANGELOG.md has no date for {wanted}: write it as ## [{wanted}] - 2027-01-31")
    if not first[3].strip():
        stop(f"CHANGELOG.md doesn't say what is new in {wanted}")
    return first[2], first[3].strip() + "\n"


def notes() -> str:
    # GitHub shows each line of a release as a line of its own, so the lines of a paragraph are joined.
    return re.sub(r"(?<=\S)\n *(?=[^\s#|])(?![-*] |\d+\. )", " ", changes(version())[1])


def released() -> "list[str]":
    """The versions that are out: the release on GitHub, with its tag, is the last step."""
    tags = subprocess.run(
        ["git", "ls-remote", "--tags", "--refs", "origin", "v*"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    return re.findall(r"refs/tags/v(\d+\.\d+\.\d+)$", tags, re.M)


def check(trial: bool) -> None:
    new, out = version(), released()
    if new in out:
        publish = "trial" if trial else "no"
        print(f"{new} is already out. " + ("This only tries the steps." if trial else "Nothing to publish."))
    else:
        number = lambda v: [int(n) for n in v.split(".")]
        if out and number(new) < max(map(number, out)):
            stop(f"{new} is older than {max(out, key=number)}, which is already out")
        date = changes(new)[0]
        today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
        if date != today:
            print(f"::warning::CHANGELOG.md says that {new} is of {date}, but today is {today}.")
        publish = "yes"
        print(f"{new} is new: to publish.")
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write(f"version={new}\npublish={publish}\n")


# --- the packages ---------------------------------------------------------------


def names(v: str) -> "list[str]":
    return [f"redlyne-ai-{v}.vsix", f"redlyne-{v}-py3-none-any.whl", f"redlyne-{v}.tar.gz"]


def contents(package: str, data: bytes) -> "dict[str, bytes]":
    """What is in a package, by name. Built twice, the files are the same, the package is not (it has dates)."""
    if package.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            return {m.name: archive.extractfile(m).read() for m in archive.getmembers() if m.isfile()}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {n: archive.read(n) for n in archive.namelist() if not n.endswith("/")}


def without_links(text: bytes) -> bytes:
    """vsce completes the links of the readme and of the changelog, and changes nothing else."""
    return re.sub(rb'\]\([^)]*\)|(?:src|href)="[^"]*"', b"", text.replace(b"\r\n", b"\n"))


def packages(folder: Path) -> None:
    v = version()
    there = sorted(p.name for p in folder.iterdir())
    if there != sorted(names(v)):
        stop(f"These should be the packages of {v}: {', '.join(there) or 'none'}")
    tracked = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
    ).stdout.decode("utf-8").split("\0")[:-1]
    code = {n: (ROOT / n).read_bytes() for n in tracked if (ROOT / n).is_file()}
    extension, wheel, source = (contents(n, (folder / n).read_bytes()) for n in names(v))
    wrong = []

    def same(where: str, got: "dict[str, bytes]", origin, needed) -> None:
        """Each file of a package comes from Git as it is, and the ones it needs are there."""
        found = set()
        for name, data in got.items():
            original = origin(name)
            if original is None:
                continue
            found.add(original)
            links = where == "extension" and original in ("README.md", "CHANGELOG.md")
            if original not in code:
                wrong.append(f"{where}: {name} isn't in the repository")
            elif data != code[original] and not (links and without_links(data) == without_links(code[original])):
                wrong.append(f"{where}: {name} isn't the one in the repository")
        wrong.extend(f"{where}: {n} is missing" for n in sorted(set(needed) - found))

    renamed = {"readme.md": "README.md", "changelog.md": "CHANGELOG.md"}  # (by vsce)
    engine = [n for n in code if n.startswith("launch_tool/")]
    rules = [n for n in engine if n.startswith("launch_tool/rules/")]
    legal = ["LICENSE.md", "NOTICE"]
    same(
        "extension", extension,
        lambda n: None if n in ("[Content_Types].xml", "extension.vsixmanifest")
        else renamed.get(n[len("extension/"):], n[len("extension/"):]) if n.startswith("extension/") else n,
        ["package.json", "extension.js", "README.md", "CHANGELOG.md", "images/icon.png", *legal, *rules,
         "launch_tool/goals.json", "launch_tool/redlyne.py", "launch_tool/redlyne_engine.py",
         *(n for n in code if n.startswith("src/"))],
    )
    info = f"redlyne-{v}.dist-info/"
    same(
        "wheel", wheel,
        lambda n: n[len(info + "licenses/"):] if n.startswith(info + "licenses/")
        else None if n.startswith(info)
        else "launch_tool/" + n[len("redlyne/"):] if n.startswith("redlyne/") else n,
        [*legal, *engine],
    )
    top = f"redlyne-{v}/"
    same(
        "source", source,
        lambda n: None if n in (top + "PKG-INFO", top + "setup.cfg") or n.startswith(top + "redlyne.egg-info/")
        else n[len(top):] if n.startswith(top) else n,
        [*legal, *engine, "pyproject.toml"],
    )
    if f"\nVersion: {v}\n" not in wheel.get(info + "METADATA", b"").decode("utf-8"):
        wrong.append(f"wheel: the version isn't {v}")
    if wrong:
        stop("The packages aren't right. " + "; ".join(wrong))
    print(f"The packages of {v} have the code of the repository, and nothing else:")
    for name, package in zip(names(v), (extension, wheel, source)):
        print(f"  {name}: {len(package)} files, sha256 {hashlib.sha256((folder / name).read_bytes()).hexdigest()}")


# --- after ----------------------------------------------------------------------


def get(url: str, body: "dict | None" = None) -> bytes:
    headers = {"User-Agent": "release-check"}
    if body is not None:
        headers.update({"Content-Type": "application/json", "Accept": "application/json;api-version=7.2-preview.1"})
    if url.startswith("https://api.github.com/") and "GH_TOKEN" in os.environ:
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    request = urllib.request.Request(url, None if body is None else json.dumps(body).encode(), headers)
    with urllib.request.urlopen(request, timeout=60) as answer:
        return answer.read()


def on_marketplace(v: str) -> "dict[str, str]":
    found = json.loads(get(GALLERY, {
        "filters": [{"criteria": [{"filterType": 7, "value": EXTENSION}]}],
        "flags": 1 | 2 | 16,  # the versions, their files, and if they have been checked
    }))["results"][0]["extensions"]
    for one in found[0]["versions"] if found else []:
        if one["version"] == v and "validated" in str(one.get("flags", "")):
            return {names(v)[0]: f["source"] for f in one["files"] if f["assetType"].endswith(".VSIXPackage")}
    return {}


def on_pypi(v: str) -> "dict[str, str]":
    return {f["filename"]: f["url"] for f in json.loads(get(f"https://pypi.org/pypi/redlyne/{v}/json"))["urls"]}


def on_github(v: str) -> "dict[str, str]":
    release = json.loads(get(f"https://api.github.com/repos/{REPOSITORY}/releases/tags/v{v}"))
    return {a["name"]: a["browser_download_url"] for a in release["assets"]}


def online(folder: Path, trial: bool, wait: float = WAIT, pause: float = 30) -> None:
    v = version()
    extension, wheel, source = names(v)
    end = time.monotonic() + wait
    for place, look, files in [
        ("PyPI", on_pypi, [wheel, source]),
        ("GitHub", on_github, [extension]),
        ("VS Code Marketplace", on_marketplace, [extension]),
    ]:
        while True:
            problem = ""
            try:
                urls = look(v)
                if set(files) <= set(urls):
                    # In a trial they are the packages of a version that came out before.
                    different = [] if trial else [
                        n for n in files if contents(n, get(urls[n])) != contents(n, (folder / n).read_bytes())
                    ]
                    if different:
                        stop(f"{place}: what is online isn't what was built: {', '.join(different)}")
                    break
            except urllib.error.HTTPError as error:
                problem = "" if error.code == 404 else f" ({error})"
            except OSError as error:
                problem = f" ({error})"
            if time.monotonic() > end:
                stop(f"{place} doesn't have {v} yet{problem}. Look at it by hand, then run this job again.")
            print(f"{place} doesn't have {v} yet{problem}: waiting.", flush=True)
            time.sleep(pause)
        print(f"{place}: {v} is there{'' if trial else ', and it is what was built'}.", flush=True)
    summary = (
        f"Trial: {v} was already out, and nothing has been published.\n" if trial else
        f"**Redlyne {v} is out**: [Marketplace](https://marketplace.visualstudio.com/items?itemName={EXTENSION}), "
        f"[PyPI](https://pypi.org/project/redlyne/{v}/), "
        f"[GitHub](https://github.com/{REPOSITORY}/releases/tag/v{v}).\n\n"
        "If the website has a pull request for this version, it can be merged now.\n"
    )
    print(summary)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary)


def main(arguments: "list[str]") -> None:
    trial = "--trial" in arguments
    what, *rest = [a for a in arguments if a != "--trial"] or [""]
    if what == "check" and not rest:
        check(trial)
    elif what == "notes" and not rest:
        sys.stdout.buffer.write(notes().encode("utf-8"))
    elif what == "packages" and len(rest) == 1:
        packages(Path(rest[0]))
    elif what == "online" and len(rest) == 1:
        online(Path(rest[0]), trial)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
