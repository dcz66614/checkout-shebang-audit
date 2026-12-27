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
