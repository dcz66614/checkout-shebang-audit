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
