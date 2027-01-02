"""What scripts/release.py answers to .github/workflows/release.yml, which publishes each version.

Nothing here uses the network: the repository is a small copy, and what is online is made up.
"""
import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = (REPO_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
COPIED = ["package.json", "package-lock.json", "pyproject.toml", "CHANGELOG.md", "README.md", "LICENSE.md", "NOTICE",
          "extension.js", "images/icon.png", "src", "launch_tool"]


def git(folder, *arguments):
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "core.autocrlf=false", *arguments],
        cwd=folder, check=True, capture_output=True,
    )


@pytest.fixture(scope="module")
def prepared(tmp_path_factory):
    """A copy of the repository, where 0.3.0 is out, and the one that is online. Made once: it takes a while."""
    folder = tmp_path_factory.mktemp("prepared")
    root = folder / "repository"
    root.mkdir()
    for name in COPIED:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        if (REPO_ROOT / name).is_dir():
            unwanted = shutil.ignore_patterns("__pycache__", "generated_file", "script_py", ".DS_Store")
            shutil.copytree(REPO_ROOT / name, root / name, ignore=unwanted)
        else:
            shutil.copy(REPO_ROOT / name, root / name)
    git(folder, "init", "--bare", "-q", "online.git")
    git(root, "init", "-q")
    git(root, "remote", "add", "origin", "../online.git")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "0.3.0")
    for tag in ["v0.2.0", "v0.3.0", "v0.10.0-draft", "other"]:
        git(root, "tag", tag)
    git(root, "push", "-q", "origin", "--tags")
    return folder


@pytest.fixture
def release(prepared, tmp_path, monkeypatch):
    """scripts/release.py in that copy, where 0.3.1 is next."""
    shutil.copytree(prepared, tmp_path, dirs_exist_ok=True)
    root = tmp_path / "repository"
    spec = importlib.util.spec_from_file_location("release_script", REPO_ROOT / "scripts/release.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ROOT", root)
    for name in ["GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY", "GH_TOKEN"]:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    module.output = tmp_path / "output"
    set_version(module, "0.3.1")
    (root / "CHANGELOG.md").write_text(
        "# Change Log\n\n## [0.3.1] - 2027-01-20\n\n### Fixed\n- **One.** A line\n  that goes on.\n- Two\n\n"
        "## [0.3.0] - 2027-01-02\n\n- Old\n", encoding="utf-8")
    return module


def set_version(module, version, *names):
    for name in names or ["package.json", "package-lock.json", "pyproject.toml"]:
        file = module.ROOT / name
        text = file.read_text(encoding="utf-8")
        if name == "package-lock.json":
            lock = json.loads(text)
            lock["version"] = lock["packages"][""]["version"] = version
            text = json.dumps(lock)
        else:
            text = re.sub(r'^(\s*"version": |version = )".+?"', rf'\g<1>"{version}"', text, count=1, flags=re.M)
        file.write_text(text, encoding="utf-8")


def refused(capsys, call, *arguments, **options):
    with pytest.raises(SystemExit) as stopped:
        call(*arguments, **options)
    assert stopped.value.code == 1
    return capsys.readouterr().err


# --- is there a new version? ----------------------------------------------------


def test_a_new_version_is_published(release):
    release.check(trial=False)
    assert release.output.read_text() == "version=0.3.1\npublish=yes\n"


@pytest.mark.parametrize("trial, publish", [(False, "no"), (True, "trial")])
def test_a_version_that_is_out_is_not_published_again(release, trial, publish):
    set_version(release, "0.3.0")
    release.check(trial)
    assert release.output.read_text() == f"version=0.3.0\npublish={publish}\n"


def test_run_workflow_on_a_new_version_publishes_it_too(release):
    release.check(trial=True)
    assert release.output.read_text().endswith("publish=yes\n")


@pytest.mark.parametrize("name", ["package.json", "package-lock.json", "pyproject.toml"])
def test_the_version_must_be_the_same_everywhere(release, capsys, name):
    set_version(release, "0.3.2", name)
    assert "Not the same version everywhere" in refused(capsys, release.check, False)
    assert not release.output.exists()


def test_a_version_older_than_the_last_is_refused(release, capsys):
    set_version(release, "0.2.9")
    assert "0.2.9 is older than 0.3.0" in refused(capsys, release.check, False)


@pytest.mark.parametrize("heading, problem", [
    ("## [Unreleased]", "begins with Unreleased, not with 0.3.1"),
    ("## [0.3.0] - 2027-01-02", "begins with 0.3.0, not with 0.3.1"),
    ("## [0.3.1]", "no date"),
    ("## [0.3.1] - soon", "no date"),
    ("## [0.3.1] - 2027-01-20\n\n## [0.3.0] - 2027-01-02", "doesn't say what is new"),
])
def test_the_changelog_must_be_ready(release, capsys, heading, problem):
    (release.ROOT / "CHANGELOG.md").write_text(f"# Change Log\n\n{heading}\n\n- Text\n", encoding="utf-8")
    assert problem in refused(capsys, release.check, False)
    assert not release.output.exists()


def test_the_text_of_the_release(release):
    assert release.notes() == "### Fixed\n- **One.** A line that goes on.\n- Two\n"


# --- is the right code in the packages? -----------------------------------------


def packed(files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return data.getvalue()


@pytest.fixture
def built(release, tmp_path):
    """The three packages of 0.3.1, as vsce and build make them, and a way to spoil them."""
    git(release.ROOT, "add", ".")
    code = {}
    for name in COPIED:
        file = release.ROOT / name
        for one in sorted(file.rglob("*")) if file.is_dir() else [file]:
            if one.is_file():
                code[one.relative_to(release.ROOT).as_posix()] = one.read_bytes()
    engine = {n: d for n, d in code.items() if n.startswith("launch_tool/")}
    legal = {n: code[n] for n in ["LICENSE.md", "NOTICE"]}
    only_pip = ["launch_tool/__init__.py", "launch_tool/__main__.py", "launch_tool/cli.py", "launch_tool/mcp_server.py",
                "launch_tool/new_lines.py", "launch_tool/README.md", "package-lock.json", "pyproject.toml"]
    extension = {"[Content_Types].xml": b"", "extension.vsixmanifest": b""}
    for name, data in code.items():
        if name not in only_pip:
            extension["extension/" + {"README.md": "readme.md", "CHANGELOG.md": "changelog.md"}.get(name, name)] = data
    complete = extension["extension/readme.md"].replace(b"](LICENSE.md)", b"](https://github.com/x/LICENSE.md)")
    assert complete != extension["extension/readme.md"]
    extension["extension/readme.md"] = complete
    wheel = {"redlyne/" + n[len("launch_tool/"):]: d for n, d in engine.items()}
    wheel.update({f"redlyne-0.3.1.dist-info/licenses/{n}": d for n, d in legal.items()})
    wheel["redlyne-0.3.1.dist-info/METADATA"] = b"Metadata-Version: 2.4\nName: redlyne\nVersion: 0.3.1\n"
    source = {f"redlyne-0.3.1/{n}": d for n, d in {**engine, **legal, "pyproject.toml": code["pyproject.toml"]}.items()}
    source["redlyne-0.3.1/PKG-INFO"] = b""
    folder = tmp_path / "packages"
    folder.mkdir()

    def write():
        (folder / "redlyne-ai-0.3.1.vsix").write_bytes(packed(extension))
        (folder / "redlyne-0.3.1-py3-none-any.whl").write_bytes(packed(wheel))
        with tarfile.open(folder / "redlyne-0.3.1.tar.gz", "w:gz") as archive:
            for name, data in source.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        return folder

    write()
    return {"extension": extension, "wheel": wheel, "source": source, "write": write, "folder": folder}


def test_right_packages(release, built, capsys):
    release.packages(built["folder"])
    assert "nothing else" in capsys.readouterr().out


@pytest.mark.parametrize("package, name", [
    ("extension", "extension/test.py"), ("extension", "extension/.env"), ("extension", "extension/website/index.html"),
    ("extension", "secret.txt"), ("wheel", "redlyne/notes.txt"), ("wheel", "other/file.py"), ("source", "redlyne-0.3.1/.env"),
])
def test_a_file_that_is_not_in_the_repository(release, built, capsys, package, name):
    (release.ROOT / "test.py").write_text("private")
    built[package][name] = b"private"
    assert f"{package}: {name} isn't in the repository" in refused(capsys, release.packages, built["write"]())


@pytest.mark.parametrize("package, name", [
    ("extension", "extension/src/Diagnostics.js"), ("extension", "extension/readme.md"),
    ("extension", "extension/launch_tool/redlyne_engine.py"), ("wheel", "redlyne/redlyne_engine.py"),
    ("wheel", "redlyne-0.3.1.dist-info/licenses/LICENSE.md"), ("source", "redlyne-0.3.1/launch_tool/cli.py"),
])
def test_a_file_that_was_changed(release, built, capsys, package, name):
    built[package][name] += b"\nmore\n"
    assert f"{package}: {name} isn't the one in the repository" in refused(capsys, release.packages, built["write"]())


@pytest.mark.parametrize("package, name, original", [
    ("extension", "extension/launch_tool/goals.json", "launch_tool/goals.json"),
    ("extension", "extension/launch_tool/rules/sql.json", "launch_tool/rules/sql.json"),
    ("extension", "extension/src/AskAssistant.js", "src/AskAssistant.js"),
    ("wheel", "redlyne/mcp_server.py", "launch_tool/mcp_server.py"),
    ("wheel", "redlyne/goals.json", "launch_tool/goals.json"),
    ("source", "redlyne-0.3.1/NOTICE", "NOTICE"),
])
def test_a_file_that_is_missing(release, built, capsys, package, name, original):
    del built[package][name]
    assert f"{package}: {original} is missing" in refused(capsys, release.packages, built["write"]())


def test_the_packages_of_another_version(release, built, capsys):
    (built["folder"] / "redlyne-ai-0.3.0.vsix").write_bytes(b"")
    assert "should be the packages of 0.3.1" in refused(capsys, release.packages, built["folder"])


# --- is it online? --------------------------------------------------------------


@pytest.fixture
def world(release, built, monkeypatch):
    """What the three places answer. `late` says how many times each of them doesn't have the version yet."""
    files = {p.name: p.read_bytes() for p in built["folder"].iterdir()}
    state = {"files": files, "late": {}, "flags": "validated", "asked": []}

    def get(url, body=None):
        state["asked"].append(url)
        if url.startswith("file:"):
            return state["files"][url[5:]]
        place = "pypi" if "pypi.org" in url else "github" if "api.github.com" in url else "marketplace"
        here = state["late"].get(place, 0) <= 0
        state["late"][place] = state["late"].get(place, 0) - 1
        if place == "marketplace":
            new = [{"version": "0.3.1", "flags": state["flags"], "files": [
                {"assetType": "Microsoft.VisualStudio.Services.VSIXPackage", "source": "file:redlyne-ai-0.3.1.vsix"}]}]
            return json.dumps({"results": [{"extensions": [{"versions": (new if here else []) + [
                {"version": "0.3.0", "flags": "validated", "files": []}]}]}]}).encode()
        if not here:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        if place == "pypi":
            return json.dumps({"urls": [{"filename": n, "url": "file:" + n} for n in files if "ai" not in n]}).encode()
        return json.dumps({"assets": [{"name": n, "browser_download_url": "file:" + n} for n in files if "ai" in n]}).encode()

    monkeypatch.setattr(release, "get", get)
    return state


def test_it_is_online(release, built, world, capsys):
    world["late"] = {"pypi": 1, "marketplace": 3}
    release.online(built["folder"], trial=False, wait=60, pause=0)
    out = capsys.readouterr().out
    assert out.count("and it is what was built") == 3
    assert out.count("waiting") == 4
    assert "Redlyne 0.3.1 is out" in out


def test_packages_built_twice_are_the_same(release, built, world):
    """(run again, the job builds them again, with other dates)"""
    with zipfile.ZipFile(built["folder"] / "redlyne-ai-0.3.1.vsix", "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in built["extension"].items():
            archive.writestr(zipfile.ZipInfo(name, (2030, 1, 1, 0, 0, 0)), data)
    assert (built["folder"] / "redlyne-ai-0.3.1.vsix").read_bytes() != world["files"]["redlyne-ai-0.3.1.vsix"]
    release.online(built["folder"], trial=False, wait=60, pause=0)


@pytest.mark.parametrize("name", ["redlyne-ai-0.3.1.vsix", "redlyne-0.3.1-py3-none-any.whl"])
def test_something_else_is_online(release, built, world, capsys, name):
    world["files"][name] = packed({"other": b""})
    assert f"isn't what was built: {name}" in refused(capsys, release.online, built["folder"], False, wait=60, pause=0)


def test_microsoft_has_not_checked_it_yet(release, built, world, capsys):
    world["flags"] = "none"
    assert "VS Code Marketplace doesn't have 0.3.1 yet" in refused(
        capsys, release.online, built["folder"], False, wait=0, pause=0)


def test_a_trial_says_that_nothing_was_published(release, built, world, capsys):
    world["files"]["redlyne-ai-0.3.1.vsix"] = packed({"older": b""})
    release.online(built["folder"], trial=True, wait=60, pause=0)
    assert "nothing has been published" in capsys.readouterr().out


# --- the workflow ---------------------------------------------------------------


def job(name):
    return re.search(rf"^  {name}:\n(.*?)(?=^  \w+:\n|\Z)", WORKFLOW, re.M | re.S)[1]


def test_nothing_is_published_without_tests_and_approval():
    publish = job("publish")
    assert "needs: [tests, packages]" in publish
    assert re.search(r"environment:\n\s+name: release\n", publish)
    assert "required_reviewers" in job("packages") and "exit 1" in job("packages")
    for other in ["tests", "packages", "online"]:
        assert "id-token" not in job(other) and "contents: write" not in job(other)
    assert "github.ref == 'refs/heads/main'" in job("packages")


def test_no_secrets_and_no_surprises_where_it_publishes():
    assert "secrets." not in WORKFLOW
    assert "pull_request" not in WORKFLOW
    for action in re.findall(r"uses: (\S+)", WORKFLOW):
        assert action.startswith(("actions/", "./")) or re.fullmatch(r"[\w/.-]+@[0-9a-f]{40}", action), action
    lock = json.loads((REPO_ROOT / ".github/vsce/package-lock.json").read_text(encoding="utf-8"))["packages"]
    wanted = json.loads((REPO_ROOT / ".github/vsce/package.json").read_text(encoding="utf-8"))["dependencies"]
    assert lock["node_modules/@vscode/vsce"]["version"] == wanted["@vscode/vsce"]
    assert all(one["integrity"] for name, one in lock.items() if name)


def test_the_tools_of_a_release_are_not_in_the_extension():
    ignored = (REPO_ROOT / ".vscodeignore").read_text(encoding="utf-8").split()
    assert "scripts/**" in ignored and ".github/**" in ignored


def test_usage():
    wrong = subprocess.run([sys.executable, "scripts/release.py"], cwd=REPO_ROOT, capture_output=True, text=True)
    assert wrong.returncode == 1 and "release.py check" in wrong.stderr
