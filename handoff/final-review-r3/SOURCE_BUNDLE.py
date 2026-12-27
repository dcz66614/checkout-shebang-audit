# P120 review copy. Run the individual source files from the package.

# =================================================================
# src/core.py
# =================================================================

"""Measure Linux interpreter entry across two authentic Git checkouts."""

from dataclasses import dataclass
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from urllib.parse import unquote, urlsplit
from uuid import uuid4

PATH = "/usr/bin:/bin"
ENV = "/usr/bin/env"
PYTHON = "/usr/bin/python3"
SHELL = "/bin/sh"
EXCLUDED = {"test", "tests", "fixture", "fixtures", "example", "examples",
            "vendor", "third_party", "node_modules"}
RANK = {"E-BIN": 0, "E-ACTION": 0, "E-DOC": 1, "E-LOADER": 1,
        "E-BINPATH": 2, "E-ROOT": 2, "E-PLUGIN": 3, "E-SCRIPTS": 4}
PRECEDENCE = ("F", "D", "T", "A", "U", "B", "X", "E", "N")
NO_LAUNCHER = "no eligible launcher"
WEAK_NAME = re.compile(r"(?:^|[_.-])(?:tests?|ci)(?:[_.-]|$)", re.I)
TOKEN_EDGE = r"A-Za-z0-9_.\-/"

# The namespace helper is already running before the mount. execve gives us
# the kernel errno without a shell's ENOEXEC fallback to script evaluation.
NAMESPACE_HELPER = """
import errno
import os
import subprocess
import sys

shim, target, launcher, interpreter, missing = sys.argv[1:]
mounted = subprocess.run(['/usr/bin/mount', '--bind', '--', shim, target],
                         check=False)
if mounted.returncode:
    print('P120_NAMESPACE_FAIL=mount', file=sys.stderr)
    sys.exit(125)

try:
    if missing:
        try:
            os.lstat(interpreter)
        except FileNotFoundError:
            pass
        else:
            print('P120_NAMESPACE_FAIL=missing-interpreter-present', file=sys.stderr)
            sys.exit(126)
    elif not os.path.samefile(interpreter, shim):
        print('P120_NAMESPACE_FAIL=mount-identity', file=sys.stderr)
        sys.exit(126)
    os.execve(launcher, [launcher], os.environ)
except OSError as error:
    print('P120_EXEC_ERRNO=' + str(error.errno), file=sys.stderr)
    sys.exit(127 if error.errno == errno.ENOENT else 126)
"""
PY_SHIM = """#!/usr/bin/python3 -IS
import os
import sys
with open(os.environ["P120_MARKER"], "wb") as marker:
    for arg in sys.argv:
        marker.write(os.fsencode(arg) + b"\\0")
"""
SH_SHIM = """#!/bin/sh
printf '%s\\0' "$0" "$@" > "$P120_MARKER"
"""


class NamespaceUnavailable(RuntimeError):
    """The private bind mount could not be established."""


class GitError(RuntimeError):
    """Git could not materialize the requested source or pin."""


@dataclass(frozen=True)
class Shebang:
    form: str
    interpreter: str
    target: str
    arg: str | None


def parse_shebang(line):
    """Parse a Linux shebang. The optional direct argument is one argv item."""
    if not line.startswith(b"#!") or len(line) >= 256 or b"\0" in line:
        return None
    fields = re.split(rb"[ \t]+", line.removesuffix(b"\n")[2:].strip(b" \t"), maxsplit=1)
    interpreter = os.fsdecode(fields[0])
    if not interpreter.startswith("/"):
        return None
    intended = interpreter.removesuffix("\r")
    target = os.path.realpath(intended)
    arg = os.fsdecode(fields[1]) if len(fields) == 2 else None
    if intended == ENV:
        if not arg or arg.startswith("-") or any(ch in arg for ch in "= \t"):
            return None
        return Shebang("env", interpreter, target, arg)
    if target == os.path.realpath(ENV) or same_file(target, ENV):
        return None
    return Shebang("direct", interpreter, target, arg)


def same_file(first, second):
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def package_bin_paths(content):
    try:
        value = json.loads(content)
    except (ValueError, RecursionError):
        return set()
    field = value.get("bin") if isinstance(value, dict) else None
    values = field.values() if isinstance(field, dict) else [field]
    return {val.removeprefix("./") for val in values if isinstance(val, str)}


def classify_evidence(path, documents, bins, actions, loaders):
    """Return distribution categories for one base-eligible launcher."""
    parts = path.split("/")
    directory, _, basename = path.rpartition("/")
    categories = []
    if path in bins:
        categories.append("E-BIN")
    if any(path in text for text in actions):
        categories.append("E-ACTION")
    if any(part.startswith(".") or part == "ci" for part in parts) or WEAK_NAME.search(basename):
        return sorted(categories)

    forms = "|".join(re.escape(value) for value in ("./" + path, path, basename))
    token = re.compile(rf"(?<![{TOKEN_EDGE}])(?:{forms})(?![{TOKEN_EDGE}])")
    if any(token.search(text) for text in documents):
        categories.append("E-DOC")
    if any(token.search(text) for text in loaders):
        categories.append("E-LOADER")
    if parts[0] == "bin":
        categories.append("E-BINPATH")
    if not directory:
        categories.append("E-ROOT")
    if parts[0] in {"plugin", "plugins", "after"}:
        categories.append("E-PLUGIN")
    if directory in {"scripts", "script"}:
        categories.append("E-SCRIPTS")
    return sorted(categories)


def document_kind(path):
    directory, _, name = path.rpartition("/")
    if directory == "plugin" and name.endswith(".vim"):
        return "loader"
    if directory:
        return None
    lower = name.lower()
    if name in {"pyproject.toml", "setup.py", "setup.cfg"} or (
        lower.startswith("readme") and Path(lower).suffix in {"", ".md", ".rst", ".txt"}
    ):
        return "doc"
    if name == "package.json":
        return "package"
    if name in {"action.yml", "action.yaml"}:
        return "action"
    if name.endswith((".tmux", ".plugin.zsh", ".zsh-theme")):
        return "loader"
    return None


def select_launchers(evidenced, full_name):
    def order(row):
        path = row["path"]
        directory, _, name = path.rpartition("/")
        return (min(RANK[cat] for cat in row["categories"]),
                Path(name).stem != full_name.rsplit("/", 1)[-1],
                directory not in {"", "bin", "scripts"},
                path.count("/"),
                hashlib.sha256(os.fsencode(full_name + "\0" + path)).hexdigest())

    return sorted(evidenced, key=order)[:5]


class Budget:
    def __init__(self, seconds=600):
        self.deadline = time.monotonic() + seconds

    def remaining(self, limit):
        seconds = min(limit, self.deadline - time.monotonic())
        if seconds <= 0:
            raise subprocess.TimeoutExpired("repository budget", 0)
        return seconds


def stop(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def invoke(command, *, env, cwd, timeout):
    with subprocess.Popen(command, env=env, cwd=cwd, start_new_session=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        try:
            out, err = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            stop(process)
            process.communicate()
            raise
        return process.returncode, out, err


def read_prefix(command, *, env, cwd, timeout, limit):
    deadline = time.monotonic() + timeout
    with subprocess.Popen(command, env=env, cwd=cwd, start_new_session=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process, selectors.DefaultSelector() as ready:
        ready.register(process.stdout, selectors.EVENT_READ)
        data = bytearray()
        try:
            while len(data) < limit:
                remaining = max(0, deadline - time.monotonic())
                if not ready.select(remaining):
                    raise subprocess.TimeoutExpired(command, timeout)
                chunk = os.read(process.stdout.fileno(), limit - len(data))
                if not chunk:
                    if process.wait(timeout=max(0, deadline - time.monotonic())):
                        raise GitError("Git could not read a pinned blob")
                    break
                data.extend(chunk)
        finally:
            if process.poll() is None:
                stop(process)
                process.wait()
    return bytes(data)


def git_env(scratch):
    return {"PATH": PATH, "HOME": str(scratch), "XDG_CONFIG_HOME": str(scratch),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ATTR_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
            "GIT_PROTOCOL_FROM_USER": "0", "GIT_NO_LAZY_FETCH": "1", "LC_ALL": "C"}


def git(scratch, budget, cwd, *args, prefix=None):
    command = ["/usr/bin/git", "-c", "core.hooksPath=/dev/null",
               "-c", "init.templateDir=", "-c", "protocol.allow=never",
               "-c", "protocol.file.allow=always", "-c", "protocol.https.allow=always",
               "-c", "protocol.http.allow=always", "-c", "protocol.git.allow=always",
               "-c", "protocol.ssh.allow=always", "-c", "http.followRedirects=false",
               "-c", "submodule.recurse=false"]
    command.extend(map(str, args))
    env = git_env(scratch)
    if prefix is not None:
        return read_prefix(command, env=env, cwd=cwd, timeout=budget.remaining(120), limit=prefix)
    code, out, _ = invoke(command, env=env, cwd=cwd, timeout=budget.remaining(120))
    if code:
        # Do not echo clone URLs or Git's potentially credential-bearing diagnostic.
        operation = next((str(arg) for arg in args if arg in {
            "clone", "checkout", "rev-parse", "update-ref", "ls-files", "init", "add", "commit"
        }), "operation")
        raise GitError(f"Git {operation} failed (exit {code})")
    return out


def source_identity(source):
    path = Path(source).expanduser()
    if path.exists():
        path = path.resolve()
        return str(path), f"{path.parent.name}/{path.name.removesuffix('.git')}"
    url = urlsplit(source)
    if "://" in source:
        if url.scheme not in {"file", "http", "https", "git", "ssh"}:
            raise ValueError("Unsupported Git clone URL scheme")
        if url.scheme == "file" and (url.netloc not in {"", "localhost"}
                                     or not Path(unquote(url.path)).is_absolute()):
            raise ValueError("file URL must name an absolute local path")
        identity = unquote(url.path)
    elif re.fullmatch(r"(?:[\w.-]+@)?[\w.-]+:.+", source) and "::" not in source:
        identity = source.split(":", 1)[1]
    else:
        raise ValueError("Source must be a local Git repository or a supported clone URL")
    parts = identity.strip("/").removesuffix(".git").split("/")
    return source, "/".join(parts[-2:])


def resolve_commit(scratch, budget, cache, ref):
    def resolve(name):
        return git(scratch, budget, cache, "rev-parse", "--verify", "--end-of-options",
                   name + "^{commit}").strip().decode("ascii")

    if ref is None:
        return resolve("HEAD")
    try:
        return resolve(ref)
    except GitError:
        # Non-default branches in a fresh clone usually exist as tracking refs.
        branch = ref.removeprefix("refs/heads/")
        if not branch or branch.startswith("refs/"):
            raise
        return resolve("refs/remotes/origin/" + branch)


def make_checkout(scratch, budget, cache, destination, sha, value):
    git(scratch, budget, scratch, "clone", "--no-local", "--no-checkout", "--", cache, destination)
    git(scratch, budget, destination, "-c", f"core.autocrlf={value}",
        "checkout", "--detach", sha)
    head = git(scratch, budget, destination, "rev-parse", "HEAD").strip().decode("ascii")
    if head != sha:
        raise GitError("Checkout pin verification failed")
    return {"head": head, "core.autocrlf": value}


def discover_launchers(scratch, budget, checkout, full_name):
    listing = git(scratch, budget, checkout, "ls-files", "-s", "-z")
    files = {}
    for record in listing.split(b"\0"):
        header, sep, path = record.partition(b"\t")
        if sep:
            mode, oid, stage = header.split()
            if stage == b"0":
                files[os.fsdecode(path)] = (mode, oid.decode("ascii"))

    def blob(path, limit):
        return git(scratch, budget, checkout, "cat-file", "blob", files[path][1], prefix=limit)

    paths = sorted(path for path, (mode, _) in files.items() if mode == b"100755")
    eligible = [path for path in paths[:200]
                if not EXCLUDED.intersection(path.split("/")) and blob(path, 2) == b"#!"]
    metadata = {"doc": [], "action": [], "loader": []}
    bins = set()
    if eligible:
        candidates = [(path, kind) for path in sorted(files)
                      if files[path][0] in {b"100644", b"100755"} and (kind := document_kind(path))]
        for path, kind in candidates[:24]:
            content = blob(path, 262144).decode(errors="replace")
            if kind == "package":
                bins = package_bin_paths(content)
            else:
                metadata[kind].append(content)
    evidenced = []
    for path in eligible:
        cats = classify_evidence(path, metadata["doc"], bins, metadata["action"], metadata["loader"])
        if cats:
            evidenced.append({"path": path, "categories": cats})
    selected = select_launchers(evidenced, full_name)
    counts = {"executables": len(paths), "executables_outside_cap": max(0, len(paths) - 200),
              "base_eligible": len(eligible), "evidenced": len(evidenced),
              "evidenced_untested": len(evidenced) - len(selected)}
    return selected, counts


def launcher_line(path):
    if not stat.S_ISREG(path.lstat().st_mode) or not os.access(path, os.X_OK):
        raise OSError(errno.EACCES, "Launcher is not a regular executable")
    with path.open("rb") as stream:
        return stream.readline(256)


def executable(path):
    return os.path.isfile(path) and os.access(path, os.X_OK)


def absent(path):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def env_locations(arg, cwd):
    if "/" in arg:
        return [cwd / arg]
    return [Path(directory) / arg for directory in PATH.split(":")]


def launch(scratch, launcher, parsed, budget, cwd, *, missing=False, env_failure=False):
    """Launch directly through a bound shim or the guarded real env lookup."""
    marker = scratch / "entry-marker"
    marker.unlink(missing_ok=True)
    env = {"PATH": PATH, "HOME": str(scratch), "P120_MARKER": str(marker), "LC_ALL": "C"}
    kind = None
    if env_failure:
        # Controlled lookup only: fixed PATH, no path separator in the
        # program name, candidate absent from /usr/bin and /bin.
        if (parsed.form != "env" or parsed.interpreter != ENV or not parsed.arg
                or not parsed.arg.endswith("\r") or "/" in parsed.arg
                or not all(absent(Path(directory) / parsed.arg)
                           for directory in PATH.split(":"))):
            raise ValueError("Unsafe unshimmed env lookup")
        command = [str(launcher)]
    else:
        # Avoid re-entering an interpreter hidden by its own bind mount.
        kind = "sh" if same_file(PYTHON, parsed.target) or parsed.form == "env" else "python"
        command = ["/usr/bin/unshare", "--map-root-user", "--mount", "--propagation", "private",
                   PYTHON, "-IS", "-c", NAMESPACE_HELPER, str(scratch / f"shim-{kind}"),
                   parsed.target, str(launcher), parsed.interpreter, "1" if missing else ""]

    result = {"shim": kind, "exit_code": None, "timeout": False,
              "reached": False, "argv": None, "exec_errno": None, "success": False}
    try:
        code, _, err = invoke(command, env=env, cwd=cwd, timeout=budget.remaining(5))
    except subprocess.TimeoutExpired:
        return {**result, "timeout": True}
    except OSError as exc:
        if not env_failure:
            raise NamespaceUnavailable(f"Cannot start namespace helper (errno {exc.errno})") from exc
        return {**result, "exec_errno": exc.errno}
    result.update(exit_code=code, stderr=err.decode(errors="replace")[:500])
    if not env_failure:
        if not marker.exists() and (code in {1, 125} or b"P120_NAMESPACE_FAIL=" in err):
            raise NamespaceUnavailable(result["stderr"].strip() or "Cannot establish the private bind mount")
        match = re.search(rb"^P120_EXEC_ERRNO=(\d+)$", err, re.M)
        if match:
            result["exec_errno"] = int(match[1])
        if code == 0 and marker.is_file():
            parts = marker.read_bytes().split(b"\0")
            if parts[-1] == b"":
                argv = list(map(os.fsdecode, parts[:-1]))
                expected = [str(launcher)] if parsed.arg is None else [parsed.arg, str(launcher)]
                result.update(argv=argv, reached=bool(argv) and argv[1:] == expected)
                result["success"] = result["reached"] and all("\r" not in arg for arg in argv)
    return result


def measure_launcher(scratch, ref, treat, entry, budget):
    path = entry["path"]
    row = {**entry, "code": "X", "confirmed": False, "exposure": False}
    ref_file, treat_file = ref / path, treat / path

    def finish(code, reason=None):
        return {**row, "code": code, "confirmed": code == "F", "reason": reason}

    try:
        reference, treatment = launcher_line(ref_file), launcher_line(treat_file)
    except OSError:
        return finish("X", "launcher_unavailable")
    converted = treatment.count(b"\r") > reference.count(b"\r")
    row.update(ref_shebang_hex=reference.hex(), treat_shebang_hex=treatment.hex(), exposure=converted)
    rp, tp = parse_shebang(reference), parse_shebang(treatment)
    if rp is None or tp is None:
        return finish("U", "unsupported_shebang")
    row.update(form=rp.form, bind_target=rp.target)
    intended = executable(rp.target) and (rp.form != "env" or any(
        executable(candidate) for candidate in env_locations(rp.arg.removesuffix("\r"), ref)
    ))
    row["intended_interpreter_exists"] = intended
    if not intended or rp.interpreter.endswith("\r"):
        return finish("B", "reference_interpreter_unavailable")
    def observe(launcher, parsed, cwd, **options):
        try:
            return launch(scratch, launcher, parsed, budget, cwd, **options)
        except NamespaceUnavailable as exc:
            exc.evidence = finish("X", "namespace_unavailable")
            raise

    row["reference"] = observe(ref_file, rp, ref)
    if row["reference"]["timeout"]:
        return finish("T", "reference_launch_timeout")
    if not row["reference"]["success"]:
        return finish("B", "reference_shim_not_clean")
    if (tp.target, tp.form) != (rp.target, rp.form):
        return finish("X", "treatment_changed_interpreter")

    missing = tp.interpreter.endswith("\r")
    if missing and not absent(tp.interpreter):
        return finish("X", "cr_bearing_interpreter_exists")
    env_cr = tp.form == "env" and tp.arg.endswith("\r")
    row["treatment"] = call = observe(treat_file, tp, treat, missing=missing)
    if call["timeout"]:
        return finish("T", "treatment_launch_timeout")
    if not converted:
        return finish("N") if call["success"] else finish("X", "treatment_shim_not_clean")

    if not missing and not env_cr:
        if call["success"]:
            return finish("E")
        if call["reached"]:
            return finish("X", "treatment_entry_not_clean")
        return finish("X", "unexpected_treatment_result")

    direct_failure = missing and not call["reached"] and call["exec_errno"] == errno.ENOENT
    if not direct_failure and not (env_cr and not missing and call["reached"]):
        return finish("X", "unexpected_interpreter_result")

    reversed_file = scratch / "reversed-launcher"
    reversed_line = treatment.replace(b"\r", b"")
    reversed_parsed = parse_shebang(reversed_line)
    if not reversed_parsed or (reversed_parsed.target, reversed_parsed.form) != (rp.target, rp.form):
        return finish("X", "unsupported_reversal")
    with treat_file.open("rb") as source, reversed_file.open("wb") as dest:
        source.seek(len(treatment))
        dest.write(reversed_line)
        shutil.copyfileobj(source, dest)
    reversed_file.chmod(0o700)
    row["reversal"] = observe(reversed_file, reversed_parsed, treat)
    if row["reversal"]["timeout"]:
        return finish("T", "reversal_launch_timeout")
    if not row["reversal"]["success"]:
        return finish("X", "reversal_shim_not_clean")

    if direct_failure:
        return finish("F")
    if "/" in tp.arg:
        return finish("X", "unsafe_env_program_path")
    if not all(absent(Path(directory) / tp.arg) for directory in PATH.split(":")):
        return finish("X", "cr_bearing_env_program_exists")
    row["unshimmed"] = failure = observe(treat_file, tp, scratch, env_failure=True)
    if failure["timeout"]:
        return finish("T", "env_lookup_timeout")
    return finish("F") if failure["exit_code"] == 127 else finish("X", "unexpected_env_lookup")


def aggregate(launchers):
    codes = {row["code"] for row in launchers}
    return next((code for code in PRECEDENCE if code in codes), NO_LAUNCHER)


def audit(source, ref=None, *, scratch_parent=None):
    budget = Budget()
    result = {"launchers": [], "checkout": {}, "code": "X", "reason": None}
    try:
        source, full_name = source_identity(source)
        with tempfile.TemporaryDirectory(prefix="p120-audit-", dir=scratch_parent) as directory:
            scratch = Path(directory).resolve()
            cache, reference, treatment = (scratch / name for name in ("cache", "reference", "treatment"))
            git(scratch, budget, scratch, "clone", "--no-local", "--no-checkout", "--", source, cache)
            sha = resolve_commit(scratch, budget, cache, ref)
            # A requested ref can differ from cache HEAD. Anchor that commit for the local clones.
            git(scratch, budget, cache, "update-ref", f"refs/heads/p120-pin-{uuid4().hex}", sha)
            result.update(commit=sha, identity=full_name)
            result["checkout"]["reference"] = make_checkout(scratch, budget, cache, reference, sha, "false")
            selected, counts = discover_launchers(scratch, budget, reference, full_name)
            result["discovery"] = counts
            if selected:
                result["checkout"]["treatment"] = make_checkout(scratch, budget, cache, treatment, sha, "true")
                for kind, content in (("python", PY_SHIM), ("sh", SH_SHIM)):
                    shim = scratch / f"shim-{kind}"
                    shim.write_text(content, encoding="ascii")
                    shim.chmod(0o700)
                for entry in selected:
                    try:
                        row = measure_launcher(scratch, reference, treatment, entry, budget)
                    except NamespaceUnavailable as exc:
                        result["launchers"].append({**entry, **exc.evidence})
                        raise
                    result["launchers"].append(row)
            result["code"] = aggregate(result["launchers"])
            if result["code"] == NO_LAUNCHER:
                result["reason"] = "no_distribution_evidenced_launcher"
            elif result["code"] not in {"F", "E", "N"}:
                result["reason"] = next(row["reason"] for row in result["launchers"]
                                        if row["code"] == result["code"])
    except NamespaceUnavailable as exc:
        result.update(code="X", reason="namespace_unavailable", detail=str(exc))
    except ValueError as exc:
        result.update(code="X", reason="bad_input", detail=str(exc))
    except GitError as exc:
        result.update(code="A", reason="git_source_or_ref_unavailable", detail=str(exc))
    except subprocess.TimeoutExpired:
        result.update(code="T", reason="repository_or_git_timeout")
    except OSError as exc:
        result.update(code="X", reason="local_operation_failed", detail=str(exc))
    result["exposure"] = any(row["exposure"] for row in result["launchers"])
    result["confirmed"] = result["code"] == "F"
    return result

# =================================================================
# src/cli.py
# =================================================================

"""Command-line entry point for the CheckoutShebang auditor."""

import argparse
import json

from core import audit


def main():
    parser = argparse.ArgumentParser(description="Audit interpreter entry after Git checkout conversion.")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("audit", help="Audit a repository at one commit")
    command.add_argument("source", metavar="repo-path-or-clone-url")
    command.add_argument("--ref", metavar="SHA", help="Commit or ref in the clone (default HEAD)")
    command.add_argument("--json", action="store_true", help="Print machine-readable observations")
    args = parser.parse_args()
    result = audit(args.source, args.ref)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if result.get("commit"):
            print(f"Commit {result['commit']}")
        for row in result["launchers"]:
            categories = ", ".join(row["categories"])
            exposure = "exposed" if row["exposure"] else "unexposed"
            reason = f" ({row['reason']})" if row.get("reason") else ""
            print(f"{row['path']!r}  {row['code']}  {categories}  {exposure}{reason}")
        print(f"Repository verdict {result['code']}")
        if result.get("reason"):
            print(result["reason"])
        if result.get("detail"):
            print(result["detail"])
    return {"N": 0, "E": 0, "F": 1}.get(result["code"], 2)


if __name__ == "__main__":
    raise SystemExit(main())

# =================================================================
# tests/test_core.py
# =================================================================

"""Known-answer and integration tests for the production auditor."""

import errno
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import core


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix=".p120-test-", dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.scratch = Path(self.temp.name)
        self.repo = self.scratch / "fixture-repo"
        self.repo.mkdir()
        self.git("init", "-q")

    def git(self, *args):
        return core.git(self.scratch, core.Budget(), self.repo,
                        "-c", "user.name=P120 Tests", "-c", "user.email=p120@example.invalid",
                        "-c", "core.autocrlf=false", *args)

    def write(self, path, content, mode=0o644):
        file = self.repo / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(content)
        file.chmod(mode)

    def commit(self):
        self.git("add", "--", ".")
        self.git("commit", "-qm", "Fixture")
        return self.git("rev-parse", "HEAD").strip().decode()

    def fixture(self, line=b"#!/bin/sh\n", *, body=b"exit 42\n", attrs=None,
                path="launch.sh", mode=0o755):
        self.write(path, line + body, mode)
        if attrs:
            self.write(".gitattributes", attrs)
        return self.commit()

    def audit(self, expected, **kwargs):
        result = core.audit(str(self.repo), scratch_parent=self.scratch, **kwargs)
        self.assertEqual(result["code"], expected, result)
        return result

    def cli(self, *args):
        env = {**os.environ, "TMPDIR": str(self.scratch), "PYTHONDONTWRITEBYTECODE": "1"}
        return subprocess.run([sys.executable, str(ROOT / "src/cli.py"), *args],
                              capture_output=True, text=True, env=env, timeout=30)

    def test_direct_failure(self):
        sha = self.fixture()
        result = self.audit("F")
        self.assertEqual(result["checkout"], {
            "reference": {"head": sha, "core.autocrlf": "false"},
            "treatment": {"head": sha, "core.autocrlf": "true"},
        })
        row = result["launchers"][0]
        self.assertTrue(row["reference"]["success"])
        self.assertEqual(row["treatment"]["exec_errno"], errno.ENOENT)
        self.assertNotIn("unshimmed", row)
        self.assertTrue(row["reversal"]["success"])

    def test_python_interpreter(self):
        self.fixture(b"#!/usr/bin/python3\n", body=b"raise SystemExit(42)\n")
        self.assertEqual(self.audit("F")["launchers"][0]["reference"]["shim"], "sh")

    def test_env_failure(self):
        self.fixture(b"#!/usr/bin/env python3\n", body=b"raise SystemExit(42)\n")
        row = self.audit("F")["launchers"][0]
        self.assertEqual(row["treatment"]["argv"][1], "python3\r")
        self.assertEqual(row["unshimmed"]["exit_code"], 127)
        self.assertIsNone(row["unshimmed"]["shim"])

    def test_eol_protection(self):
        self.fixture(attrs=b"*.sh text eol=lf\n")
        self.assertFalse(self.audit("N")["exposure"])

    def test_binary_protection(self):
        self.fixture(attrs=b"*.sh binary\n")
        self.assertFalse(self.audit("N")["exposure"])

    def test_env_protection(self):
        self.fixture(b"#!/usr/bin/env python3\n", attrs=b"*.sh text eol=lf\n")
        self.assertFalse(self.audit("N")["exposure"])

    def test_missing_interpreter(self):
        self.fixture(b"#!/nonexistent/p120/interpreter\n")
        self.assertTrue(self.audit("B")["exposure"])

    def test_crlf_already_in_blob(self):
        self.fixture(b"#!/bin/sh\r\n", body=b"exit 42\r\n")
        self.assertFalse(self.audit("B")["exposure"])

    def test_unsupported_env_flags(self):
        self.fixture(b"#!/usr/bin/env -S python3 -u\n")
        self.audit("U")

    def test_no_shebang(self):
        self.fixture(b"")
        self.audit(core.NO_LAUNCHER)

    def test_non_executable_excluded(self):
        self.fixture(mode=0o644)
        self.audit(core.NO_LAUNCHER)

    def test_test_segment_excluded(self):
        self.fixture(path="test/launch.sh")
        self.audit(core.NO_LAUNCHER)

    def test_body_never_runs(self):
        marker = self.scratch / "body-ran"
        self.fixture(body=f": > {shlex.quote(str(marker))}\nexit 42\n".encode(),
                     attrs=b"*.sh text eol=lf\n")
        self.audit("N")
        self.assertFalse(marker.exists())

    def test_contaminated_argument_is_not_exposed_functional(self):
        # Conversion reaches the shim with a CR-bearing argument. Clean
        # entry is not established, so this is X, not E.
        self.fixture(b"#!/bin/sh -e\n")
        row = self.audit("X")["launchers"][0]
        self.assertTrue(row["exposure"])
        self.assertEqual(row["treatment"]["argv"][1], "-e\r")
        self.assertFalse(row["treatment"]["success"])
        self.assertEqual(row["reason"], "treatment_entry_not_clean")
        self.assertNotIn("unshimmed", row)

    def test_env_guard_rejects_unsafe_lookup(self):
        budget = core.Budget()
        for line in (b"#!/usr/bin/env ../python3\r\n", b"#!/usr/bin/env python3\n"):
            parsed = core.parse_shebang(line)
            with self.assertRaises(ValueError):
                core.launch(self.scratch, self.scratch / "launcher.sh", parsed,
                            budget, self.scratch, env_failure=True)

    def test_namespace_mount_identity_failure_fails_closed(self):
        self.fixture()
        original = core.invoke

        def bad_mount(command, **kwargs):
            if command[0] == "/usr/bin/unshare":
                return 126, b"", b"P120_NAMESPACE_FAIL=mount-identity"
            return original(command, **kwargs)

        with patch.object(core, "invoke", bad_mount):
            result = self.audit("X")
        self.assertEqual(result["reason"], "namespace_unavailable")

    def test_cli_zero_json_file_url_and_pin(self):
        sha = self.fixture(attrs=b"*.sh text eol=lf\n")
        self.write(".gitattributes", b"\n")
        self.commit()
        run = self.cli("audit", self.repo.as_uri(), "--ref", sha, "--json")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        result = json.loads(run.stdout)
        self.assertEqual((result["commit"], result["code"]), (sha, "N"))

    def test_cli_one(self):
        self.fixture()
        run = self.cli("audit", str(self.repo))
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("Repository verdict F", run.stdout)

    def test_cli_two(self):
        self.fixture(path="test/launcher.sh")
        for source in (str(self.repo), str(self.repo / "missing")):
            run = self.cli("audit", source, "--json")
            self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
            self.assertIn(json.loads(run.stdout)["code"], {core.NO_LAUNCHER, "X"})

    def test_cli_help(self):
        run = self.cli("--help")
        self.assertEqual(run.returncode, 0)
        self.assertIn("audit", run.stdout)

    def test_evidence_from_pinned_tree(self):
        for name in ("top.sh", "scripts/setup.sh", "tools/bin.sh", ".github/task.sh", "bin/run",
                     "plugins/boot", "custom/load"):
            self.write(name, b"#!/bin/sh\n", 0o755)
        self.write("package.json", b'{"bin":{"tool":"./tools/bin.sh","hidden":".github/task.sh"}}')
        self.write("action.yml", b"run: custom/load\n")
        self.write("README.md", b"Use top.sh and .github/task.sh. ignore tools/bin.sh.bak\n")
        self.write("plug.plugin.zsh", b"./custom/load\n")
        self.commit()
        self.write("package.json", b"{}")
        rows = self.audit("F")["launchers"]
        evidence = {row["path"]: row["categories"] for row in rows}
        self.assertEqual(len(rows), 5)
        self.assertEqual(evidence["tools/bin.sh"], ["E-BIN"])
        self.assertEqual(evidence["top.sh"], ["E-DOC", "E-ROOT"])
        self.assertEqual(evidence[".github/task.sh"], ["E-BIN"])
        self.assertEqual(evidence["custom/load"], ["E-ACTION", "E-LOADER"])
        self.assertNotIn("scripts/setup.sh", evidence)
        self.assertEqual(core.classify_evidence("scripts/setup.sh", [], set(), [], []), ["E-SCRIPTS"])

    def test_weak_evidence_disqualifiers(self):
        self.assertEqual(core.classify_evidence(".github/run.sh", ["Run .github/run.sh"],
                                                set(), [], ["run.sh"]), [])
        self.assertEqual(core.classify_evidence("bin/ci-run", ["ci-run"], set(), [], []), [])
        self.assertEqual(core.classify_evidence("bin/run", [], set(), [], []), ["E-BINPATH"])
        self.assertEqual(core.classify_evidence("plugins/boot", [], set(), [], []), ["E-PLUGIN"])

    def test_namespace_unavailable_fails_closed(self):
        marker = self.scratch / "body-ran"
        self.fixture(body=f": > {shlex.quote(str(marker))}\n".encode())
        original = core.invoke

        def unavailable(command, **kwargs):
            if command[0] == "/usr/bin/unshare":
                return 1, b"", b"unshare unavailable"
            return original(command, **kwargs)

        with patch.object(core, "invoke", unavailable):
            result = self.audit("X")
        self.assertEqual(result["reason"], "namespace_unavailable")
        self.assertTrue(result["exposure"])
        self.assertFalse(marker.exists())

    def test_shebang_parser(self):
        direct = core.parse_shebang(b"#!  /bin/sh\t-a -b  \n")
        self.assertEqual((direct.form, direct.interpreter, direct.arg), ("direct", "/bin/sh", "-a -b"))
        env = core.parse_shebang(b"#!/usr/bin/env python3\r\n")
        self.assertEqual((env.form, env.arg), ("env", "python3\r"))
        for bad in (b"#!/usr/bin/env\n", b"#!/usr/bin/env A=B\n", b"#!/usr/bin/env p q\n",
                    b"#!/usr/bin/env -S p\n", b"#!bin/sh\n", b"#!/bin/sh\0\n", b"#!/bin/" + b"a" * 249,
                    b"exit 0\n"):
            self.assertIsNone(core.parse_shebang(bad), bad)
        self.assertIsNotNone(core.parse_shebang(b"#!/bin/" + b"a" * 248))

    def test_aggregation(self):
        for index, code in enumerate(core.PRECEDENCE):
            rows = [{"code": lesser} for lesser in reversed(core.PRECEDENCE[index:])]
            self.assertEqual(core.aggregate(rows), code)
        self.assertEqual(core.aggregate([]), core.NO_LAUNCHER)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CoreTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    failures = len(result.failures) + len(result.errors) + len(result.skipped)
    print(f"{result.testsRun - failures}/{result.testsRun}", flush=True)
    sys.exit(0 if not failures and result.testsRun else 1)

# =================================================================
# scripts/verify.py
# =================================================================

"""Fail-closed checks for the P120 review and release package."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ZIP = "release/checkout-shebang-p120.zip"
SUMS = "release/SHA256SUMS"
LOG = "release/VERIFY_LOG.txt"
HANDOFF = "handoff/final-review-r3"
DOCS = ("BRIEF.md", "SPEC_FREEZE.md", "NOVELTY_REVIEW.md", "RESULTS_SUMMARY.md",
        "RECORDS_DIGEST.md", "AUDIT_EVIDENCE.md", "README.md", "paper/paper.tex")
SOURCE_FILES = ("src/core.py", "src/cli.py", "tests/test_core.py", "scripts/verify.py",
                "scripts/revalidate_eligibility.py", "scripts/verify_historical.py")
HANDOFF_FILES = {name: name for name in DOCS[:6]} | {
    "SOURCE_BUNDLE.py": "SOURCE_BUNDLE.py", "summary.json": "summary.json",
    "paper.pdf": "paper/paper.pdf", "paper.tex.txt": "paper/paper.tex",
}
PACKAGE = (*DOCS, *SOURCE_FILES, "scripts/build_release.py", "SOURCE_BUNDLE.py",
           "summary.json", "data/frame_digest.json", "data/revalidation_digest.json",
           "manual_audit/audit_digest.json",
           "paper/paper.pdf", *(f"{HANDOFF}/{name}" for name in HANDOFF_FILES))
CODES = "FENBUTADX"


def load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def bytes_at(name):
    return (ROOT / name).read_bytes()


def source_bundle():
    header = "# P120 review copy. Run the individual source files from the package.\n"
    return header + "".join(
        f"\n# {'=' * 65}\n# {name}\n# {'=' * 65}\n\n"
        + (ROOT / name).read_text(encoding="utf-8") for name in SOURCE_FILES
    )


def fraction(pair):
    return f"{pair[0]}/{pair[1]}"


def outcome_math(s):
    m, pilot = s["main"], s["pilot"]
    d, n, a = m["run1"], m["size"], s["audit"]
    f, e, clean = (d[key] for key in "FEN")
    conclusive = f + e + clean
    h = m["exposure"][0]
    q = sum(d[key] for key in "BUTADX")
    distributions = (d, m["run2"], s["sensitivities"]["paired_D"]["distribution"])
    correct_distributions = all(
        set(row) == set(CODES) and sum(row.values()) == n
        and all(type(value) is int and value >= 0 for value in row.values())
        for row in distributions
    )
    stable, complete, first, paired = (s["sensitivities"][key]
                                       for key in ("stable", "complete_case", "first_launcher", "paired_D"))

    def rate(num, den):
        return round(100 * num / den, 1)

    return {
        "pilot kept separate": (
            pilot["size"] == 36 == sum(pilot[key] for key in "FBN")
            and not pilot["pooled"] and not pilot["distribution_evidence_required"]
            and pilot["F"] <= pilot["exposure"] <= pilot["size"]
            and pilot["reference_launch"] <= pilot["size"]
            and pilot["repeatability"] == pilot["size"] and pilot["controls"] == [12, 12]
            and pilot["minimum_additional_eligible_pins"] == 3 * pilot["minimum_additional_per_stratum"]
        ),
        "run distributions and replay": (
            n == 240 and correct_distributions and d == m["run2"] == paired["distribution"]
            and paired["disagreements"] == n - m["agreement"] == 0
            and m["exposure"] == [h, h] and m["exposure_agreement"] == n
            and m["positive_replay"] == m["same_launcher_path"] == [f, f]
            and f <= h <= n and 0 < m["confirmed_owners"] <= min(f, s["frame"]["owners"])
        ),
        "conclusive coverage and bounds": (
            m["conclusive"] == [conclusive, conclusive] and m["Q"] == q == n - conclusive
            and m["bounds"] == [[f, n], [f + q, n]]
            and m["rates_percent"] == {"confirmed": rate(f, n), "exposure": rate(h, n),
                                       "conclusive": rate(conclusive, n),
                                       "bounds": [rate(f, n), rate(f + q, n)]}
        ),
        "static baseline accounting": (
            s["static_baseline"]["TP"] + s["static_baseline"]["FP"] == h
            and s["static_baseline"]["TP"] + s["static_baseline"]["FN"] == f
            and s["static_baseline"]["TP"] == f and s["static_baseline"]["FN"] == 0
            and s["static_baseline"]["TN"] + h == n and s["static_baseline"]["N"] == clean
            and s["static_baseline"]["FP_E"] == e and s["static_baseline"]["FP_N"] == 0
            and e + s["static_baseline"]["FP_unresolved"] == s["static_baseline"]["FP"]
            and 0 <= s["static_baseline"]["FP_unresolved"] <= q
        ),
        "stratum accounting": (
            set(s["strata"]) == set(s["frame"]["strata"]) == {"S1", "S2", "S3"}
            and all(row["sampled"] == row["agreement"] == 80
                    and row["run1"] == row["run2"]
                    and set(row["run1"]) == set(CODES) and sum(row["run1"].values()) == 80
                    and row["run1"]["F"] <= row["exposure_run1"] <= 80
                    for row in s["strata"].values())
            and all(sum(row["run1"][key] for row in s["strata"].values()) == d[key] for key in CODES)
            and sum(row["exposure_run1"] for row in s["strata"].values()) == h
        ),
        "stable, complete-case and first-launcher arithmetic": (
            stable["size"] == complete["size"] == conclusive and stable["F"] == complete["F"] == f
            and stable["rate_percent"] == complete["rate_percent"] == rate(f, conclusive)
            and stable["excluded"] == {key: d[key] for key in "BUTADX" if d[key]}
            and complete["label"] == "sensitivity only"
            and first["size"] == n and first["dependent_positives"] == [f - first["F"], f]
            and first["rate_percent"] == rate(first["F"], n)
        ),
        "owner-removal arithmetic": all(
            row["remaining_sampled"] == n - row["removed_sampled"]
            and row["remaining_positives"] == f - row["removed_positives"]
            and row["rate_percent"] == rate(row["remaining_positives"], row["remaining_sampled"])
            and 0 <= row["removed_positives"] <= row["removed_sampled"]
            for row in (s["sensitivities"]["largest_positive_owner"], s["sensitivities"]["largest_sample_owner"])
        ),
        "audit and reason arithmetic": (
            a["positive_checked"] == f and a["non_positive_checked"] == 30
            and a["total"] == a["initial_agreed"] + a["disagreements"] == f + 30
            and a["disagreements"] == 0 and a["confirmation_conditions"] == 8
            and a["ledger_complete"] == a["ledger_total"] == n
            and a["unresolved_with_reason"] == a["unresolved_reason_total"] == 2 * q
            and a["controller"] and a["script_assisted"] and not a["blind"]
            and a["independent_of_summary_code"]
        ),
    }


def check_strict(summary):
    strict, main, static = (summary[key] for key in ("strict_clean_entry", "main", "static_baseline"))
    size = main["size"]
    first, second = (main[key] for key in ("run1", "run2"))
    expected_runs = [{**row, "E": row["E"] - 1, "X": row["X"] + 1} for row in (first, second)]
    f, clean = first["F"], first["N"]
    conclusive = f + clean
    unresolved = size - conclusive
    exposure = main["exposure"][0]
    rate = summary["gates"]["B8"]["required"]["F_rate"]
    return (
        strict["reclassified"] == {
            "repository": "kdeldycke/meta-package-manager", "path": "packaging/ppa/debian/rules",
            "argument": "-f\r", "reached": True, "success": False,
            "reason": "Treatment shim argv contained a carriage return.",
        }
        and [strict["run1"], strict["run2"]] == expected_runs
        and strict["run1"]["E"] == 0 and strict["run1"]["X"] == 1
        and strict["unresolved"] == [unresolved, unresolved]
        and strict["conclusive"] == [conclusive, conclusive]
        and strict["bounds"] == [[f, size], [f + unresolved, size]]
        and strict["complete_case"] == [f, conclusive]
        and strict["complete_case_rate_percent"] == round(100 * f / conclusive, 1)
        and strict["exposed_unresolved"] == [static["FP"], exposure]
        and strict["static_FP"] == {"E": 0, "unresolved": static["FP"], "N": 0}
        and strict["B4"] == {"observed": [conclusive, size], "status": "pass"}
        and conclusive >= summary["gates"]["B4"]["required"][0]
        and strict["B8"] == {"stable": [conclusive, size], "F": [f, conclusive], "status": "pass"}
        and conclusive >= summary["gates"]["B8"]["required"]["stable"]
        and rate[1] * f >= rate[0] * conclusive
        and strict["S7"] == [2 * unresolved, 2 * unresolved]
    )


def check_revalidation(summary):
    digest = load("data/revalidation_digest.json")
    affected, unverified = digest["affected"], digest["unverified_repositories"]
    selection = [row for row in affected if row["historical_selection"] != row["strict_selection"]]
    selected = [row for row in selection if row["frame_selected"]]
    skipped_selected = sum(row["frame_selected"] for row in unverified)
    return (
        summary["eligibility_revalidation"] == {key: value for key, value in digest.items()
                                                 if key not in {"affected", "unverified_repositories"}}
        and digest["total"] == 249 == digest["checked"] + digest["unverified"]
        and digest["unverified"] == len(unverified)
        and digest["affected_repositories"] == len(affected) <= digest["checked"]
        and len({row["name"] for row in affected + unverified}) == len(affected) + len(unverified)
        and all(row["status"] == "checked" and
                (row["removed_paths"] or row["added_paths"] or row["category_changes"] or row in selection)
                for row in affected)
        and all(row["status"] == "unverified" and row["reason"] for row in unverified)
        and digest["evidenced_set_changes"] == sum(bool(row["removed_paths"] or row["added_paths"])
                                                  for row in affected)
        and digest["evidence_category_changes"] == sum(bool(row["category_changes"]) for row in affected)
        and digest["selected_launcher_changes"] == len(selection)
        and digest["frame_selected_launcher_changes"] == len(selected)
        and digest["selected_repos_losing_all_evidenced_launchers"] == sum(
            not row["strict_selection"] for row in selected)
        and digest["spare_passers_affected"] == sum(not row["frame_selected"] for row in affected)
        and digest["frame_selected_unverified"] == skipped_selected
        and 0 <= digest["frame_selected_confirmed_unverified"] <= skipped_selected
        and 0 <= digest["frame_selected_confirmed_with_selection_changes"] <= len(selected)
    )


def check_strict_eligibility(summary):
    """Validate summary strict_eligibility_sensitivity against the packaged
    revalidation digest and strict clean-entry arithmetic. The 9/10 retained
    split itself is independently recomputed from archived run/audit records
    by verify_historical.py; here we fail closed on any inconsistency between
    the digest, the summary field, and the combined bounds/gates."""
    sens = summary["strict_eligibility_sensitivity"]
    digest = load("data/revalidation_digest.json")
    strict = summary["strict_clean_entry"]
    size = summary["main"]["size"]
    selected = [row for row in digest["affected"]
                if row["frame_selected"] and row["historical_selection"] != row["strict_selection"]]
    evicted = [row["name"] for row in selected if not row["strict_selection"]]
    combined = sens["combined_strict_clean_entry_and_eligibility"]
    lose = sens["lose_all_confirmed_launchers"]
    f = strict["complete_case"][0] - lose
    conclusive = strict["conclusive"][0] - lose
    unresolved = strict["unresolved"][0] + lose
    b4_required = summary["gates"]["B4"]["required"][0]
    b8 = summary["gates"]["B8"]["required"]
    rate_num, rate_den = b8["F_rate"]
    return (
        sens["selection_changed_locked"] == len(selected)
        == digest["frame_selected_launcher_changes"]
        and sens["selection_changed_confirmed"] == len(selected)
        == digest["frame_selected_confirmed_with_selection_changes"]
        and sens["retain_confirmed_launcher_in_strict_top5"] + lose == len(selected)
        and lose == len(evicted) == digest["selected_repos_losing_all_evidenced_launchers"]
        and evicted == [sens["evicted_repository"]]
        and sens["spare_promoted"] is False
        and combined == {
            "denominator": size, "F": f, "unresolved": unresolved,
            "conclusive": conclusive, "stable": conclusive,
            "bounds": [[f, size], [f + unresolved, size]],
            "complete_case": [f, conclusive],
            "B4": "pass" if conclusive >= b4_required else "fail",
            "B8": "pass" if conclusive >= b8["stable"]
                  and rate_den * f >= rate_num * conclusive else "fail",
        }
        and combined["B4"] == combined["B8"] == "pass"
        and f + unresolved == combined["bounds"][1][0] <= size
    )


def check_frame(s):
    frame = s["frame"]
    strata = frame["strata"]
    screened = sum(row["screened_additional"] + row["screened_unscreened"] for row in strata.values())
    previous = sum(min(row["selected"], row["additional_pass"]) for row in strata.values())
    return (frame["size"] == s["main"]["size"] == sum(row["selected"] for row in strata.values())
            and frame["screened"] == screened and frame["selected_additional"] == previous
            and frame["selected_top_up"] == frame["size"] - previous
            and frame["shortfall"] == frame["pilot_overlap"] == frame["post_lock_replacements"] == 0
            and len(frame["pre_lock_replacements"]) == 1
            and all(row["shortfall"] == 0 and row["selected"] == s["strata"][key]["sampled"]
                    and 0 <= row["additional_pass"] <= row["screened_additional"]
                    and 0 <= row["unscreened_pass"] <= row["screened_unscreened"]
                    and row["additional_pass"] + row["unscreened_pass"] >= row["selected"]
                    for key, row in strata.items()))


def check_gates(s):
    m, n, gates = s["main"], s["main"]["size"], s["gates"]
    f = m["run1"]["F"]
    owners = m["confirmed_owners"]
    fs = [row["run1"]["F"] for row in s["strata"].values()]
    removed, stable = (s["sensitivities"][key] for key in ("largest_positive_owner", "stable"))
    left, size = removed["remaining_positives"], removed["remaining_sampled"]
    r, total = m["positive_replay"]
    expected = [
        ([f, n], [12, 240], f >= 12),
        (owners, 8, owners >= 8),
        (fs, {"min_F": 2, "min_strata": 2}, sum(count >= 2 for count in fs) >= 2),
        ([m["conclusive"][0], n], [216, 240], m["conclusive"][0] >= 216),
        ([m["agreement"], n], [228, 240], m["agreement"] >= 228),
        ([r, total], [19, 20], 20 * r >= 19 * total),
        ([left, size], [1, 25], 25 * left >= size),
        ({"stable": stable["size"], "F": stable["F"]}, {"stable": 216, "F_rate": [1, 25]},
         stable["size"] >= 216 and 25 * stable["F"] >= stable["size"]),
        ([f, f], "all positives satisfy all eight confirmation conditions", m["all_conditions"] == [f, f]),
        (m["controls"], [12, 12], m["controls"] == [[12, 12], [12, 12]]),
        ([f, f], "all positives authentic at the pin in both runs",
         m["authentic_pinned_treatment_both_runs"] == [f, f]),
    ]
    return (set(gates) == {f"B{i}" for i in range(1, 12)}
            and all(passed and gates[f"B{i}"] == {"observed": observed, "required": required, "status": "pass"}
                    for i, (observed, required, passed) in enumerate(expected, 1))
            and m["track_b"] == "pass" and m["track_a"] == "not_invoked"
            and m["track_a_only_unmet_criterion"] == "eligibility")


def check_secondary(s):
    sec, m, a = s["secondary"], s["main"], s["audit"]
    n = m["size"]
    h, agree = m["exposure"][0], m["exposure_agreement"]
    audit_agree, total = a["initial_agreed"], a["total"]
    expected = {
        "S1": ([h, n], [24, 240], h >= 24),
        "S2": ([agree, n], [228, 240], agree >= 228),
        "S3": ({"positive": a["positive_checked"], "non_positive": a["non_positive_checked"]},
               "all positives and 30 seeded non-positives", a["non_positive_checked"] == 30),
        "S4": ([audit_agree, total], [19, 20], 20 * audit_agree >= 19 * total),
        "S6": ([a["ledger_complete"], a["ledger_total"]], [240, 240], a["ledger_complete"] == n),
        "S7": ([a["unresolved_with_reason"], a["unresolved_reason_total"]],
               "all unresolved outcomes in both runs", a["unresolved_with_reason"] == 2 * m["Q"]),
    }
    s5 = sec["S5"]
    return (set(sec) == set(expected) | {"S5"}
            and all(passed and sec[key] == {"observed": observed, "required": required, "status": "pass"}
                    for key, (observed, required, passed) in expected.items())
            and s5["status"] == "not_evaluated" and s5["required"] == "cross-environment replay"
            and "single VM" in s5["observed"])


def plain(source):
    source = re.sub(r"\\(?:textbf|texttt|emph)\{([^{}]+)\}", r"\1", source)
    return " ".join(source.replace("**", "").replace(r"\%", "%").split())


def claims_are_conditional(source):
    # Match assertive language separately from boundary terms. A clause
    # containing a boundary term must explicitly limit or negate the claim.
    source = plain(source).lower()
    scope = re.compile(
        r"github[- ]wide prevalence|(?:user[- ]incident|maintainer[- ]defect) rates?"
        r"|natural category proportions|\b(?:rising|increasing|growing) incidence\b"
        r"|\b(?:upward|rising|time) trend\b|\btrend (?:claim|verification|in incidence)\b"
    )
    denied = re.compile(
        r"\b(?:not|no|never|outside|unknown|unverified|unestablished|doesn't|don't|cannot|can't)\b"
    )
    asserted = re.compile(
        r"\b(?:incidence|frequency|rate|problem|failure(?:s)?) (?:has been |is |are )?"
        r"(?:rising|increasing|growing|surging|accelerating)\b"
        r"|\b(?:rising|increasing|growing|surging) (?:trend|failure rates?|frequency|incidence)\b"
        r"|\b(?:prevalence|incident rate|defect rate) (?:on|across|throughout) github\b"
        r"|\b(?:is|are|were) (?:a |the )?maintainer defects?\b"
        r"|\b(?:confirm|show|demonstrate|establish|verify)s? (?:an? |the )?(?:upward )?trend\b"
    )
    for clause in re.split(r"(?<=[.!?;])\s+|\b(?:but|however|yet)\b", source):
        if (scope.search(clause) or asserted.search(clause)) and not denied.search(clause):
            return False
    return True


def percentages_match(source):
    source = plain(source)
    for occurrence in re.finditer(r"(\d+(?:\.\d+)?)\s*%", source):
        prefix = source[:occurrence.start()]
        pair = re.search(r"\b(\d+)/(\d+)\b\s*(?:\(\s*|at\s+)?$", prefix)
        if not pair or not int(pair[2]):
            return False
        places = len(occurrence[1].partition(".")[2])
        if f"{100 * int(pair[1]) / int(pair[2]):.{places}f}" != occurrence[1]:
            return False
    return True


def doc_checks(s, docs):
    m, frame, a, static = (s[key] for key in ("main", "frame", "audit", "static_baseline"))
    n, f = m["size"], m["run1"]["F"]
    brief, results, spec, records, audit, novelty, readme, paper = (
        plain(docs[name]) for name in ("BRIEF.md", "RESULTS_SUMMARY.md", "SPEC_FREEZE.md",
                                      "RECORDS_DIGEST.md", "AUDIT_EVIDENCE.md", "NOVELTY_REVIEW.md",
                                      "README.md", "paper/paper.tex")
    )
    core_headline = f"{f}/{n} ({m['rates_percent']['confirmed']}%)"
    bounds = "[" + ", ".join(map(fraction, m["bounds"])) + "]"
    s5 = "s5 cross-environment replay was not evaluated"
    static_values = tuple(static[key] for key in ("TP", "FP", "FN", "TN"))
    run_rows = [f"| {code} | {m['run1'][code]} | {m['run2'][code]} | {m['run1'][code]} |" for code in CODES]
    strata_markdown, strata_tex = [], []
    for key, row in s["strata"].items():
        line = [key, f"{row['run1']['F']}/{row['sampled']}",
                f"{row['exposure_run1']}/{row['sampled']}", *(str(row["run1"][c]) for c in "ENBU")]
        strata_markdown.append("| " + " | ".join(line) + " |")
        strata_tex.append(" & ".join(line))
    screening_rows = []
    for key, row in frame["strata"].items():
        top_up = (f"{row['unscreened_pass']}/{row['screened_unscreened']}"
                  if row["screened_unscreened"] else "Not needed (0 screened)")
        screening_rows.append(f"| {key} | {row['additional_pass']}/{row['screened_additional']} | "
                              f"{top_up} | {row['selected']} |")
    resource_rows = []
    for number in (1, 2):
        row = s["resources"][f"run{number}"]
        resource_rows.append(f"| Run {number} | {row['sum_repo_seconds']:.3f} | "
                             f"{row['max_repo_seconds']:.3f} | {row['controls_wall_seconds']:.3f} |")
    rate_sens = []
    for key in ("largest_positive_owner", "largest_sample_owner"):
        row = s["sensitivities"][key]
        rate_sens.append(f"{row['remaining_positives']}/{row['remaining_sampled']} ({row['rate_percent']}%)")
    for key in ("stable", "first_launcher"):
        row = s["sensitivities"][key]
        rate_sens.append(f"{row['F']}/{row['size']} ({row['rate_percent']}%)")
    return {
        "conditional headline and bounds": (
            all(core_headline in doc for doc in (brief, results, paper, readme))
            and all(bounds in doc for doc in (brief, results, paper))
            and all("checkout-induced direct-launch incompatibility" in doc.lower()
                    and "core.autocrlf=true" in doc and "core.autocrlf=false" in doc
                    for doc in (brief, results, paper, readme))
        ),
        "claim boundaries and trend wording": (
            all(claims_are_conditional(doc) for doc in docs.values())
            and "github-wide prevalence" in brief.lower()
            and "trend verification was not established" in novelty.lower()
            and s["novelty"]["trend"] == "not_verified"
        ),
        "percentages match adjacent counts": all(percentages_match(doc) for doc in docs.values()),
        "S5 disclosed in paper, brief, results and freeze": (
            all(s5 in doc.lower() and "fresh clones" in doc.lower()
                and ("one vm" in doc.lower() or "same vm" in doc.lower())
                for doc in (brief, results, paper))
            and "s5 cross-environment replay was not evaluated" in spec.lower()
            and "shared one vm" in spec.lower()
        ),
        "static baseline in paper, brief and results": (
            all(f"{name} {value}" in paper for name, value in zip(("TP", "FP", "FN", "TN"), static_values))
            and f"| Conversion observed | TP {static_values[0]} | FP {static_values[1]} |" in results
            and f"| No conversion observed | FN {static_values[2]} | TN {static_values[3]} |" in results
            and all(f"{value} {label}" in brief for value, label in
                    zip(static_values, ("true positives", "false positives", "false negatives", "true negatives")))
            and all(f"{static['FP']}/{m['exposure'][0]}" in doc for doc in (paper, brief, results))
        ),
        "reported distributions, strata and sensitivities": (
            all(row in results for row in (*run_rows, *strata_markdown))
            and all(row in paper for row in strata_tex)
            and all(" & ".join([label, *(str(m["run1"][code]) for code in CODES)]) in paper
                    for label in ("Run 1", "Run 2", "Paired D"))
            and all(rate in results and rate in paper for rate in rate_sens)
            and "complete-case sensitivity" in results.lower() and "complete-case sensitivity" in paper.lower()
        ),
        "eligibility, launch observation and construct-validity disclosures": (
            all("whole-token" in doc and "substring" in doc
                for doc in (spec, brief, results, paper, readme))
            and all("15/194" in doc for doc in (spec, brief, results, paper))
            and all(f"Static revalidation checked {s['eligibility_revalidation']['checked']}/249 passers."
                    in doc and f"{s['eligibility_revalidation']['unverified']}/249 were unverified."
                    in doc for doc in (spec, results, brief, paper))
            and all(all(word in doc for word in ("172 direct-form", "279 env-form", "ENOENT", "127",
                                                 "child exit status", "mount namespace"))
                    for doc in (spec, paper, readme))
            and all(s["construct_validity"] in doc for doc in (brief, paper))
        ),
        "strict clean-entry reporting": all(
            all(value in doc for value in ("0/240", "1/240", "17/240", "223/240", "[194/240, 211/240]",
                                           "194/223 (87.0%)", "14/208", "34/34",
                                           "kdeldycke/meta-package-manager"))
            for doc in (brief, results, spec, readme, paper)
        ),
        "strict eligibility sensitivity reporting": (
            all(all(value in doc for value in ("193/240", "18/240", "222/240",
                                               "[193/240, 211/240]", "193/222 (86.9%)",
                                               "matheusml/zsh-ai"))
                for doc in (brief, results, spec, readme, paper))
            and all("9 retain" in doc for doc in (brief, results, spec, readme, paper))
            and "193/240" in audit and "[193/240, 211/240]" in audit
            and "historically screened frame" in paper
            and "repository attributes were respected" in paper
        ),
        "screening, resources, audit and freeze records": (
            all(row in records for row in screening_rows + resource_rows)
            and all(f"| {key} | {value} |" in records for key, value in frame["selected_evidence_counts"].items())
            and all(entry["sha256"] in spec for entry in s["hashes"].values())
            and s["hashes"]["protocol"]["frozen_utc"] in spec
            and s["hashes"]["frame_lock"]["locked_utc"] in spec
            and f"{a['initial_agreed']}/{a['total']}" in audit
            and f"{a['unresolved_with_reason']}/{a['unresolved_reason_total']}" in audit
            and f"{s['resources']['run2_restart_after']}/{n}" in spec
            and all(re.search(rf"\| {key} .*? \| PASS \|", docs["SPEC_FREEZE.md"])
                    for key in (*s["gates"], *(key for key in s["secondary"] if key != "S5")))
        ),
    }


def verify_release():
    path = ROOT / HANDOFF
    entries = list(path.iterdir())
    flat = set(entry.name for entry in entries) == set(HANDOFF_FILES) and all(
        entry.is_file() and not entry.is_symlink() and os.access(entry, os.R_OK) for entry in entries
    )
    sums = hashlib.sha256(bytes_at(ZIP)).hexdigest() + "  " + Path(ZIP).name + "\n"
    with zipfile.ZipFile(ROOT / ZIP) as archive:
        names = archive.namelist()
        contents = (len(names) == len(PACKAGE) and set(names) == set(PACKAGE)
                    and all(archive.read(name) == bytes_at(name) for name in PACKAGE))
    return {
        "ten flat readable handoff files": flat,
        "handoff paper.tex.txt byte identity": bytes_at(f"{HANDOFF}/paper.tex.txt") == bytes_at("paper/paper.tex"),
        "all handoff copies match": flat and all(bytes_at(f"{HANDOFF}/{name}") == bytes_at(original)
                                                 for name, original in HANDOFF_FILES.items()),
        "source bundle matches current sources": bytes_at("SOURCE_BUNDLE.py") == source_bundle().encode("utf-8"),
        "release archive matches package files": contents,
        "release SHA-256": bytes_at(SUMS) == sums.encode("ascii"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", action="store_true", help="Write the verification log after checks")
    options = parser.parse_args()
    lines = []

    def check(name, passed):
        line = f"{'PASS' if passed else 'FAIL'} {name}"
        lines.append(line)
        print(line, flush=True)

    def group(name, run):
        try:
            for label, passed in run().items():
                check(label, passed)
        except (OSError, ValueError, TypeError, KeyError, IndexError, ArithmeticError,
                subprocess.SubprocessError, zipfile.BadZipFile) as error:
            check(f"{name} ({error})", False)

    try:
        summary = load("summary.json")
        docs = {name: (ROOT / name).read_text(encoding="utf-8") for name in DOCS}
    except (OSError, ValueError) as error:
        check(f"package input ({error})", False)
        return 1

    group("outcome arithmetic", lambda: outcome_math(summary))
    group("strict sensitivity and revalidation", lambda: {
        "strict clean-entry arithmetic and gate thresholds": check_strict(summary),
        "strict eligibility sensitivity vs digest and combined gates": check_strict_eligibility(summary),
        "static eligibility revalidation digest": check_revalidation(summary),
    })
    group("gates and digests", lambda: {
        "frame arithmetic": check_frame(summary),
        "Track B B1–B11 pass and Track A ineligible": check_gates(summary),
        "secondary gates and S5 not_evaluated": check_secondary(summary),
        "frame and audit digests match summary": (
            load("data/frame_digest.json") == summary["frame"]
            and load("manual_audit/audit_digest.json") == summary["audit"]
        ),
    })
    group("documents", lambda: doc_checks(summary, docs))
    group("release artifacts", verify_release)

    def page_check():
        output = subprocess.check_output(["pdfinfo", str(ROOT / "paper/paper.pdf")], text=True, timeout=15)
        match = re.search(r"^Pages:\s+(\d+)$", output, re.M)
        return {"paper has exactly 3 pages": bool(match and int(match[1]) == 3)}

    group("paper pages", page_check)

    def test_check():
        run = subprocess.run([sys.executable, str(ROOT / "tests/test_core.py")], cwd=ROOT,
                             env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, text=True,
                             capture_output=True, timeout=360)
        match = re.search(r"^(\d+)/(\d+)\s*$", run.stdout, re.M)
        passed = run.returncode == 0 and bool(match and match[1] == match[2] and int(match[1]) > 0)
        if not passed:
            print(run.stdout + run.stderr, end="", flush=True)
        return {f"production tests ({match[0].strip() if match else 'no count'})": passed}

    group("production tests", test_check)

    upstream = ROOT.parent / "p120-checkout-shebang"
    historical_pass = True
    historical_log = ""
    if upstream.exists():
        try:
            run = subprocess.run(
                [sys.executable, str(ROOT / "scripts/verify_historical.py"), str(upstream)],
                cwd=ROOT, capture_output=True, text=True, timeout=30,
            )
            historical_pass = run.returncode == 0
            historical_log = run.stdout
            print(run.stdout + run.stderr, end="", flush=True)
        except (OSError, subprocess.SubprocessError) as error:
            historical_pass = False
            print(f"FAIL historical validation ({error})", flush=True)
    else:
        print("Historical validation skipped (upstream not in package)", flush=True)

    all_pass = all(line.startswith("PASS ") for line in lines)
    expected = "\n".join([*lines, "PASS verification log", "PASS package verification"]) + "\n"
    if options.record and all_pass and historical_pass:
        (ROOT / LOG).write_text(expected + ("\n" + historical_log if historical_log else ""), encoding="utf-8")
    log_matches = False
    if all_pass and (ROOT / LOG).is_file():
        recorded = (ROOT / LOG).read_text(encoding="utf-8")
        aggregate, marker, historical = recorded.partition("\nHistorical validation\n")
        log_matches = aggregate == expected and (
            not marker or not historical_log or "Historical validation\n" + historical == historical_log
        )
    check("verification log", log_matches)
    check("package verification", log_matches and historical_pass)
    return 0 if log_matches and historical_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())

# =================================================================
# scripts/revalidate_eligibility.py
# =================================================================

"""Compare historical screening against frozen eligibility using only pinned Git blobs."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from core import (Budget, EXCLUDED, GitError, classify_evidence, document_kind,
                  git_env, invoke, package_bin_paths, read_prefix, select_launchers)

CHECKPOINTS = ROOT / "revalidation"
PROXY_KEYS = {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, row):
    temporary = path.with_suffix(".json.part")
    temporary.write_text(json.dumps(row, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def candidates(main):
    selected = read(main / "frame_lock.json")["repositories"]
    passers = {}
    for path in sorted((main / "rescreen").glob("*.json")):
        row = read(path)
        if row["status"] == "pass":
            key = row["full_name"], row["sha"]
            if key in passers:
                raise ValueError(f"Duplicate screening passer: {key}")
            passers[key] = row

    for row in selected:
        screened = passers.pop((row["full_name"], row["sha"]))
        if any(row[key] != screened[key] for key in ("url", "evidenced", "selected_launchers")):
            raise ValueError(f"Frame and screening evidence differ: {row['full_name']}")
        yield row, True
    records = list(passers.values())
    if len(selected) != 240 or len(records) != 9 or any(row["counted"] for row in records):
        raise ValueError("Expected 240 locked repositories and nine uncounted passers")
    for row in sorted(records, key=lambda row: row["full_name"]):
        yield row, False


def inspect(directory, row, budget):
    sha, name, url = (row[key] for key in ("sha", "full_name", "url"))
    if (not re.fullmatch(r"[0-9a-f]{40}", sha)
            or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", name)
            or url != f"https://github.com/{name}.git"):
        raise ValueError(f"Unexpected pin or public source for {name}")

    env = git_env(directory)
    env.update({key: value for key, value in os.environ.items()
                if key.lower() in PROXY_KEYS or key == "GIT_SSL_CAINFO"})
    base = ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c", "init.templateDir=",
            "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
            "-c", "http.followRedirects=false", "-c", "submodule.recurse=false",
            "-c", "gc.auto=0", "-c", "maintenance.auto=false"]

    def git(*args, prefix=None):
        command = [*base, *args]
        timeout = budget.remaining(120)
        if prefix is not None:
            return read_prefix(command, env=env, cwd=directory, timeout=timeout, limit=prefix)
        code, out, _ = invoke(command, env=env, cwd=directory, timeout=timeout)
        if code:
            raise GitError(f"git {args[0]} failed (exit {code})")
        return out

    git("init", "--bare", "--quiet")
    git("fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", url, sha)
    if git("rev-parse", "FETCH_HEAD^{commit}").strip().decode("ascii") != sha:
        raise GitError("Fetched commit differs from pin")
    files = {}
    for record in git("ls-tree", "-r", "-z", sha).split(b"\0"):
        if record:
            header, path = record.split(b"\t", 1)
            mode, kind, oid = header.split()
            if kind == b"blob":
                files[os.fsdecode(path)] = mode, oid.decode("ascii")

    def blob(path, size):
        return git("cat-file", "blob", files[path][1], prefix=size)

    executable = sorted(path for path, (mode, _) in files.items() if mode == b"100755")
    eligible = [path for path in executable[:200]
                if not EXCLUDED.intersection(path.split("/")) and blob(path, 2) == b"#!"]
    if not eligible:
        return []
    documents = {"doc": [], "loader": [], "action": []}
    bins = set()
    metadata = [(path, kind) for path in sorted(files)
                if files[path][0] in {b"100644", b"100755"} and (kind := document_kind(path))]
    for path, kind in metadata[:24]:
        content = blob(path, 262144).decode(errors="replace")
        if kind == "package":
            bins = package_bin_paths(content)
        else:
            documents[kind].append(content)
    evidenced = []
    for path in eligible:
        categories = classify_evidence(path, documents["doc"], bins,
                                       documents["action"], documents["loader"])
        if categories:
            evidenced.append({"path": path, "categories": categories})
    return evidenced


def revalidate(candidate, retry_unverified):
    row, selected = candidate
    name, sha = row["full_name"], row["sha"]
    identity = {"name": name, "sha": sha, "frame_selected": selected}
    key = hashlib.sha256(f"{name}\0{sha}".encode()).hexdigest()
    checkpoint = CHECKPOINTS / f"{key}.json"
    if checkpoint.exists():
        result = read(checkpoint)
        if any(result[key] != value for key, value in identity.items()):
            raise ValueError(f"Checkpoint identity mismatch for {name}")
        if result["status"] == "checked" or not retry_unverified:
            return result
    try:
        budget = Budget(120)
        with tempfile.TemporaryDirectory(prefix="scratch-", dir=CHECKPOINTS) as directory:
            evidenced = inspect(Path(directory), row, budget)
    except subprocess.TimeoutExpired:
        result = {**identity, "status": "unverified", "reason": "120-second repository timeout"}
    except GitError as error:
        result = {**identity, "status": "unverified", "reason": str(error)}
    except OSError:
        result = {**identity, "status": "unverified", "reason": "local I/O error"}
    else:
        old = {entry["path"]: entry["categories"] for entry in row["evidenced"]}
        new = {entry["path"]: entry["categories"] for entry in evidenced}
        selected_now = [entry["path"] for entry in select_launchers(evidenced, name)]
        result = {
            **identity, "status": "checked",
            "removed_paths": sorted(old.keys() - new.keys()),
            "added_paths": sorted(new.keys() - old.keys()),
            "category_changes": {path: {"before": old[path], "after": new[path]}
                                 for path in sorted(old.keys() & new.keys()) if old[path] != new[path]},
            "historical_selection": row["selected_launchers"],
            "strict_selection": selected_now,
        }
    save(checkpoint, result)
    return result


def digest(rows, historical_f):
    checked = [row for row in rows if row["status"] == "checked"]
    unverified = [row for row in rows if row["status"] == "unverified"]

    def changed_set(row):
        return bool(row["removed_paths"] or row["added_paths"])

    def changed_selection(row):
        return row["historical_selection"] != row["strict_selection"]

    affected = [row for row in checked
                if changed_set(row) or row["category_changes"] or changed_selection(row)]
    selected_changes = [row for row in checked if row["frame_selected"] and changed_selection(row)]
    return {
        "total": len(rows), "checked": len(checked), "unverified": len(unverified),
        "affected_repositories": len(affected),
        "frame_selected_unverified": sum(row["frame_selected"] for row in unverified),
        "frame_selected_confirmed_unverified": sum(
            row["frame_selected"] and row["name"] in historical_f for row in unverified),
        "evidenced_set_changes": sum(changed_set(row) for row in checked),
        "evidence_category_changes": sum(bool(row["category_changes"]) for row in checked),
        "selected_launcher_changes": sum(changed_selection(row) for row in checked),
        "frame_selected_launcher_changes": len(selected_changes),
        "frame_selected_confirmed_with_selection_changes": sum(
            row["name"] in historical_f for row in selected_changes),
        "selected_repos_losing_all_evidenced_launchers": sum(
            row["frame_selected"] and not row["strict_selection"] for row in checked),
        "spare_passers_affected": sum(not row["frame_selected"] for row in affected),
        "affected": affected, "unverified_repositories": unverified,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", nargs="?", type=Path, default=ROOT.parent / "p120-checkout-shebang")
    parser.add_argument("--retry-unverified", action="store_true")
    options = parser.parse_args()
    upstream = options.upstream.resolve() / "main"
    records = list(candidates(upstream))
    historical_f = {row["full_name"] for row in map(read, (upstream / "run1").glob("*.json"))
                    if row["code"] == "F"}
    CHECKPOINTS.mkdir(exist_ok=True)
    with (CHECKPOINTS / ".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Another eligibility revalidation is using the checkpoints.")
        with ThreadPoolExecutor(max_workers=3) as pool:
            rows = []
            for row in pool.map(lambda candidate: revalidate(candidate, options.retry_unverified), records):
                rows.append(row)
                if len(rows) % 25 == 0 or len(rows) == len(records):
                    print(f"{len(rows)}/{len(records)} checkpoints read or written", flush=True)
        result = digest(rows, historical_f)
        save(ROOT / "data/revalidation_digest.json", result)
    print(json.dumps({key: value for key, value in result.items() if not isinstance(value, list)}))


if __name__ == "__main__":
    main()

# =================================================================
# scripts/verify_historical.py
# =================================================================

"""Validate historical P120 accounting from read-only archived JSON records."""

import argparse
from collections import Counter
import errno
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
CODES = "FENBUTADX"
PRECEDENCE = "FDTAUBXEN"
DOC_LOADER = {"E-DOC", "E-LOADER"}
LOCATION = {"E-BINPATH", "E-ROOT", "E-PLUGIN", "E-SCRIPTS"}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def require(condition, label):
    if not condition:
        raise ValueError(label)


def distribution(codes):
    counts = Counter(codes)
    return {code: counts[code] for code in CODES}


def clean_entry(call, suffix):
    argv = call.get("argv")
    return (call.get("reached") is True and call.get("success") is True
            and call.get("exit_code") == 0 and call.get("timeout") is False
            and call.get("exec_errno") is None and bool(call.get("shim"))
            and isinstance(argv, list) and len(argv) in {2, 3}
            and all(isinstance(arg, str) and "\r" not in arg for arg in argv)
            and argv[-1].startswith("/") and argv[-1].endswith(suffix))


def treatment_fields(line):
    return re.split(rb"[ \t]+", line.removesuffix(b"\n")[2:].strip(b" \t"), maxsplit=1)


def confirm(raw, launcher, categories):
    path = launcher["path"]
    ref = bytes.fromhex(launcher["ref_shebang_hex"])
    treat = bytes.fromhex(launcher["treat_shebang_hex"])
    require(bool(categories) and path in raw["evidenced"]
            and clean_entry(launcher["reference"], f"/reference/{path}")
            and ref.startswith(b"#!") and treat.startswith(b"#!")
            and treat.endswith(b"\r\n") and treat[:-2] + b"\n" == ref
            and launcher["exposure"] is True and launcher["intended_interpreter_exists"] is True
            and clean_entry(launcher["reversal"], "/reversed-launcher")
            and not (raw.get("reason") or launcher.get("reason")),
            f"confirmation prerequisites for {raw['full_name']}:{path}")

    form = launcher["form"]
    call, additional = launcher["treatment"], launcher["unshimmed"]
    fields = treatment_fields(treat)
    require(launcher["treatment_prediction"] == form and bool(call["shim"])
            and call["timeout"] is False and call["exec_errno"] is None
            and additional["shim"] is None and additional["reached"] is False
            and additional["timeout"] is False and additional["success"] is False,
            f"treatment and additional attempt for {raw['full_name']}:{path}")
    if form == "direct":
        failure = (fields[0].endswith(b"\r") and call["reached"] is False
                   and call["exit_code"] == 127 and additional["exec_errno"] == errno.ENOENT
                   and additional["exit_code"] is None)
    elif form == "env":
        argv = call["argv"]
        failure = (len(fields) == 2 and fields[0] == b"/usr/bin/env" and b"\r" in fields[1]
                   and call["reached"] is True and call["exit_code"] == 0 and len(argv) == 3
                   and argv[1].encode() == fields[1] and argv[-1].startswith("/")
                   and argv[-1].endswith(f"/treatment/{path}")
                   and additional["exit_code"] == 127 and additional["exec_errno"] is None)
    else:
        failure = False
    require(failure, f"interpreter-resolution failure for {raw['full_name']}:{path}")
    return form


def read_run(main, number, frame):
    paths = sorted((main / f"run{number}").glob("*.json"))
    require(len(paths) == len(frame), f"run {number} checkpoint count")
    records, positives, strict, reclassified = {}, {}, {}, {}
    attempts = Counter()
    for path in paths:
        raw = read(path)
        name = raw["full_name"]
        require(name in frame and name not in records, f"run {number} unique frame identity: {name}")
        locked = frame[name]
        require(raw["run"] == number and all(raw[key] == locked[key]
                for key in ("index", "owner", "stratum", "spdx", "sha")),
                f"run {number} pinned identity: {name}")
        for role, autocrlf in (("reference", "false"), ("treatment", "true")):
            check = raw["checkout"][role]
            require(check["head"] == locked["sha"] and check["core.autocrlf"] == autocrlf,
                    f"run {number} {role} checkout pin and mode: {name}")

        launchers = raw["launchers"]
        selected = locked["selected_launchers"]
        categories = {row["path"]: row["categories"] for row in locked["evidenced"]}
        require([row["path"] for row in launchers] == selected
                and raw["evidenced"] == categories,
                f"run {number} frozen selection: {name}")
        codes, strict_codes, paths_f = [], [], {}
        for launcher in launchers:
            code, launcher_path = launcher["code"], launcher["path"]
            require(code in CODES and len(code) == 1 and launcher["confirmed"] is (code == "F"),
                    f"run {number} launcher code: {name}:{launcher_path}")
            codes.append(code)
            if code == "F":
                attempts[confirm(raw, launcher, categories[launcher_path])] += 1
                paths_f[launcher_path] = categories[launcher_path]
            if code == "E" and not clean_entry(launcher["treatment"], f"/treatment/{launcher_path}"):
                call = launcher["treatment"]
                if raw["code"] == "E":
                    reclassified[name] = {"path": launcher_path, "argument": call["argv"][1],
                                          "reached": call["reached"], "success": call["success"],
                                          "reason": "Treatment shim argv contained a carriage return."}
                code = "X"
            strict_codes.append(code)
        require(raw["code"] == min(codes, key=PRECEDENCE.index)
                and raw["exposure"] is any(row["exposure"] for row in launchers)
                and raw["confirmed"] is bool(paths_f), f"run {number} repository aggregation: {name}")
        records[name] = raw
        strict[name] = min(strict_codes, key=PRECEDENCE.index)
        if paths_f:
            positives[name] = paths_f
    return records, positives, strict, reclassified, dict(attempts)


def strict_summary(main, runs, ledger, reclassified, historical_summary):
    first, second = runs
    records, _, codes, _, _ = first
    strict_distributions = [distribution(run[2].values()) for run in runs]
    size, f = main["size"], strict_distributions[0]["F"]
    conclusive = [sum(row[code] for code in "FEN") for row in strict_distributions]
    stable = sum(code in "FEN" and code == second[2][name] for name, code in codes.items())
    unresolved = [size - count for count in conclusive]
    exposed_unresolved = sum(raw["exposure"] and codes[name] not in "FEN" for name, raw in records.items())
    reasons = [
        sum(code not in "FEN" and
            bool(run[3][name]["reason"] if name in run[3] else ledger[name]["reason"][f"run{number}"])
            for name, code in run[2].items())
        for number, run in enumerate(runs, 1)
    ]
    b4 = historical_summary["gates"]["B4"]["required"][0]
    b8 = historical_summary["gates"]["B8"]["required"]
    rate_num, rate_den = b8["F_rate"]
    return {
        "reclassified": {"repository": next(iter(reclassified)), **next(iter(reclassified.values()))},
        "run1": strict_distributions[0], "run2": strict_distributions[1],
        "unresolved": unresolved, "conclusive": conclusive,
        "bounds": [[f, size], [f + unresolved[0], size]],
        "complete_case": [f, conclusive[0]],
        "complete_case_rate_percent": round(100 * f / conclusive[0], 1),
        "exposed_unresolved": [exposed_unresolved, main["exposure"][0]],
        "static_FP": {"E": strict_distributions[0]["E"], "unresolved": exposed_unresolved, "N": 0},
        "B4": {"observed": [conclusive[0], size], "status": "pass" if conclusive[0] >= b4 else "fail"},
        "B8": {"stable": [stable, size], "F": [f, stable],
               "status": "pass" if stable >= b8["stable"] and rate_den * f >= rate_num * stable else "fail"},
        "S7": [sum(reasons), sum(unresolved)],
    }


def verify(main, summary):
    for filename, key in (("MAIN_PROTOCOL.md", "protocol"), ("frame_lock.json", "frame_lock")):
        require(hashlib.sha256((main / filename).read_bytes()).hexdigest()
                == summary["hashes"][key]["sha256"], f"archived {filename} SHA-256")
    repositories = read(main / "frame_lock.json")["repositories"]
    frame = {repo["full_name"]: repo for repo in repositories}
    m = summary["main"]
    require(len(frame) == len(repositories) == m["size"]
            and len({row["owner"] for row in repositories}) == summary["frame"]["owners"],
            "unique frame repositories and owners")
    runs = [read_run(main, number, frame) for number in (1, 2)]
    (one, f_one, strict_one, reclassified, _), (two, f_two, strict_two, replay_reclassified, _) = runs
    require(len(reclassified) == 1 and reclassified == replay_reclassified
            and all(one[name]["code"] == two[name]["code"] == "E"
                    and strict_one[name] == strict_two[name] == "X" for name in reclassified),
            "sole historical E reclassification in both runs")
    agreement = sum(one[name]["code"] == two[name]["code"] for name in frame)
    exposure_agreement = sum(one[name]["exposure"] == two[name]["exposure"] for name in frame)
    same_path = {name for name in f_one.keys() & f_two.keys() if f_one[name].keys() & f_two[name].keys()}
    agreeing_codes = [one[name]["code"] if one[name]["code"] == two[name]["code"] else "D"
                      for name in frame]
    require(distribution(agreeing_codes) == summary["sensitivities"]["paired_D"]["distribution"],
            "paired-D distribution")
    require(m["agreement"] == agreement and m["exposure_agreement"] == exposure_agreement
            and m["positive_replay"] == [len(f_one.keys() & f_two.keys()), len(f_one)]
            and m["same_launcher_path"] == m["all_conditions"]
            == m["authentic_pinned_treatment_both_runs"] == [len(same_path), len(f_one)]
            and m["confirmed_owners"] == len({frame[name]["owner"] for name in f_one}),
            "outcome and exposure agreement; positive and same-launcher replay")

    baseline = summary["static_baseline"]
    confusion = Counter((row["exposure"], row["code"] == "F") for row in one.values())
    require([baseline[key] for key in ("TP", "FP", "FN", "TN")]
            == [confusion[key] for key in ((True, True), (True, False), (False, True), (False, False))],
            "static baseline confusion counts")
    for stratum, expected in summary["strata"].items():
        require(sum(row["stratum"] == stratum and row["code"] == two[name]["code"]
                    for name, row in one.items()) == expected["agreement"],
                f"stratum {stratum} outcome agreement")

    for index, (records, positives, _, _, attempts) in enumerate(runs):
        number = index + 1
        observed = distribution(row["code"] for row in records.values())
        exposure = sum(row["exposure"] for row in records.values())
        require(m[f"run{number}"] == observed and m["exposure"][index] == exposure
                and m["conclusive"][index] == sum(observed[code] for code in "FEN"),
                f"run {number} distribution, exposure and conclusive coverage")
        confirmation = summary["historical_observations"][f"run{number}"]
        require(confirmation == {"confirming_launchers": sum(attempts.values()),
                                 "additional_attempts": attempts},
                f"run {number} confirming launchers and additional attempts")
        for stratum, expected in summary["strata"].items():
            subset = [row for row in records.values() if row["stratum"] == stratum]
            require(len(subset) == expected["sampled"] and
                    distribution(row["code"] for row in subset) == expected[f"run{number}"]
                    and sum(row["exposure"] for row in subset) == expected["exposure_run1"],
                    f"run {number} stratum {stratum} accounting")
        for allowed, key in ((DOC_LOADER, "doc_loader_only"), (LOCATION, "location_only")):
            count = sum(all(set(categories) <= allowed for categories in paths.values())
                        for paths in positives.values())
            require(summary["historical_observations"][key] == [count, len(positives)],
                    f"run {number} {key} positive repositories")

    audit = read(main / "audit.json")
    audited = audit["rows"]
    audited_f = {row["full_name"]: row for row in audited if row["kind"] == "positive"}
    audited_other = {row["full_name"]: row for row in audited if row["kind"] == "nonpositive_sample"}
    details = summary["audit"]
    require(audited_f.keys() == f_one.keys() and audited_other.keys() == set(audit["nonpositive_sample"])
            and not (audited_f.keys() & audited_other.keys())
            and len(audited_f) == details["positive_checked"]
            and len(audited_other) == details["non_positive_checked"]
            and len(audited) == audit["audited"] == details["total"] == len(audited_f) + len(audited_other)
            and sum(row["audit_confirms"] is True for row in audited)
            == audit["audit_confirmed"] == details["initial_agreed"], "controller audit coverage and agreement")
    for name, row in audited_f.items():
        require(row["recorded_code"] == one[name]["code"]
                and set(row["confirmed_paths"]) == set(f_one[name]) == set(f_two[name])
                and row["evidence_categories"] == f_one[name]
                and row["checks"]["authentic_checkout"] is True
                and all(len(row["checks"][path]) == details["confirmation_conditions"]
                        and all(value is True for value in row["checks"][path].values())
                        for path in row["confirmed_paths"]), f"audited confirmation paths: {name}")
    for name, row in audited_other.items():
        require(row["recorded_code"] == row["recomputed_code"] == one[name]["code"]
                and row["exposure_recorded"] == row["exposure_recomputed"] == one[name]["exposure"]
                and row["reason_present_if_unresolved"] is True, f"seeded audit record: {name}")
    entries = read(main / "ledger.json")
    ledger = {row["full_name"]: row for row in entries}
    require(ledger.keys() == frame.keys() and len(entries) == len(ledger) == details["ledger_complete"]
            == details["ledger_total"], "ledger completeness")
    historical_reasons = []
    for name, entry in ledger.items():
        require(all(entry[key] == frame[name][key] for key in ("index", "owner", "stratum", "sha", "spdx")),
                f"ledger matches frame identity: {name}")
        for number, records in enumerate((one, two), 1):
            raw = records[name]
            require(entry[f"run{number}"] == raw["code"]
                    and entry[f"exposure_run{number}"] is raw["exposure"],
                    f"ledger matches run {number}: {name}")
            if raw["code"] not in "FEN":
                historical_reasons.append(bool(entry["reason"].get(f"run{number}")))
    require(sum(historical_reasons) == details["unresolved_with_reason"]
            and len(historical_reasons) == details["unresolved_reason_total"], "historical unresolved reasons")

    revalidation = read(ROOT / "data/revalidation_digest.json")
    affected, unverified = (revalidation[key] for key in ("affected", "unverified_repositories"))
    require(all(row["frame_selected"] == (row["name"] in frame)
                and (row["name"] not in frame or row["sha"] == frame[row["name"]]["sha"])
                for row in affected + unverified), "revalidation names and pins vs frame")
    require(sum(row["name"] in f_one and row["historical_selection"] != row["strict_selection"]
                for row in affected) == revalidation["frame_selected_confirmed_with_selection_changes"]
            and sum(row["name"] in f_one for row in unverified)
            == revalidation["frame_selected_confirmed_unverified"], "possible F effect of revalidation")
    require(strict_summary(m, runs, ledger, reclassified, summary) == summary["strict_clean_entry"],
            "strict clean-entry sensitivity")

    # Strict-eligibility sensitivity, recomputed from archived records:
    # selection-changed locked repos from the revalidation digest, confirmed
    # launcher paths from both runs (cross-checked against audit above).
    sens = summary["strict_eligibility_sensitivity"]
    changed = [row for row in affected if row["frame_selected"]
               and row["historical_selection"] != row["strict_selection"]]
    require(all(row["name"] in f_one and row["name"] in f_two for row in changed),
            "selection-changed locked repositories are confirmed in both runs")
    retained = [row["name"] for row in changed
                if set(f_one[row["name"]]) & set(row["strict_selection"])
                and set(f_two[row["name"]]) & set(row["strict_selection"])]
    evicted = [row["name"] for row in changed if row["name"] not in retained]
    require(len(changed) == sens["selection_changed_locked"]
            == sens["selection_changed_confirmed"]
            and len(retained) == sens["retain_confirmed_launcher_in_strict_top5"]
            and len(evicted) == sens["lose_all_confirmed_launchers"]
            and evicted == [sens["evicted_repository"]]
            and sens["spare_promoted"] is False
            and all(not row["strict_selection"] for row in changed
                    if row["name"] in evicted),
            "strict-eligibility 9/10 retained vs evicted split")
    # Combined strict clean-entry + strict eligibility: evicted repo counts
    # as unresolved in the retained 240 denominator (no spare promoted).
    size = m["size"]
    combined_codes = {name: ("X" if name in evicted else code)
                      for name, code in strict_one.items()}
    combined_codes2 = {name: ("X" if name in evicted else code)
                       for name, code in strict_two.items()}
    c_f = sum(code == "F" for code in combined_codes.values())
    c_conclusive = sum(code in "FEN" for code in combined_codes.values())
    c_stable = sum(code in "FEN" and code == combined_codes2[name]
                   for name, code in combined_codes.items())
    c_unresolved = size - c_conclusive
    b4_required = summary["gates"]["B4"]["required"][0]
    b8_required = summary["gates"]["B8"]["required"]
    rate_num, rate_den = b8_required["F_rate"]
    require(sens["combined_strict_clean_entry_and_eligibility"] == {
        "denominator": size, "F": c_f, "unresolved": c_unresolved,
        "conclusive": c_conclusive, "stable": c_stable,
        "bounds": [[c_f, size], [c_f + c_unresolved, size]],
        "complete_case": [c_f, c_conclusive],
        "B4": "pass" if c_conclusive >= b4_required else "fail",
        "B8": "pass" if c_stable >= b8_required["stable"]
              and rate_den * c_f >= rate_num * c_stable else "fail",
    }, "combined strict clean-entry + eligibility bounds and B4/B8")
    print(f"Strict eligibility: {len(retained)}/{len(changed)} retain a confirmed "
          f"launcher in strict top-5; evicted {evicted}. Combined F {c_f}/{size}, "
          f"conclusive/stable {c_conclusive}/{size}, bounds "
          f"[{c_f}/{size}, {c_f + c_unresolved}/{size}].")
    for number, run in enumerate(runs, 1):
        attempts = run[4]
        print(f"Run {number}: {len(run[1])}/{m['size']} positives; "
              f"{attempts['direct']} direct and {attempts['env']} env additional attempts.")
    doc, total = summary["historical_observations"]["doc_loader_only"]
    location, _ = summary["historical_observations"]["location_only"]
    strict_f, strict_total = summary["strict_clean_entry"]["complete_case"]
    print(f"Doc/loader-only evidence: {doc}/{total}. Location-only evidence: {location}/{total}. "
          f"Strict complete case: {strict_f}/{strict_total}.")
    print(f"Compared {len(frame)} frame pins and both run ledgers. "
          f"Same-path replay: {len(same_path)}/{len(f_one)}. Audit: {details['initial_agreed']}/{len(audited)}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", nargs="?", type=Path, default=ROOT.parent / "p120-checkout-shebang")
    options = parser.parse_args()
    print("Historical validation", flush=True)
    try:
        verify(options.upstream.resolve() / "main", read(ROOT / "summary.json"))
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        print(f"FAIL historical validation ({error})")
        return 1
    print("PASS historical validation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
