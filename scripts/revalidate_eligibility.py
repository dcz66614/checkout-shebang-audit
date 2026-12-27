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
