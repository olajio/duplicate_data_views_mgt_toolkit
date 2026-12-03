#!/usr/bin/env python3
"""
End-to-end tests: each script's real main(), run as a fresh process with the
same flags the playbooks pass on the appserver, against the production
payload in tests/fixtures. Only Kibana and Secrets Manager are faked (see
cli_harness.py); every write is recorded and never reaches a server.

Run from the repository root:

    python3 -m unittest discover -s tests -v
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from dataview_rules import describe_rules  # noqa: E402

HARNESS = os.path.join(HERE, "cli_harness.py")
FIXTURE = os.path.join(HERE, "fixtures", "self_service_agency_dashboard.json")

HWAM_CURRENT = "1eaba05b-e5a1-552a-bb9b-8f37040abbc4"       # name "HWAM Current"
BOD_HWAM_CURRENT = "2f9a6fc1-5613-4c0c-8993-e80864627ba8"   # name "BOD23-01 HWAM Current"
INJECTED = "eeeeeeee-0000-0000-0000-000000000005"
SAME_NAME_DUPLICATE = [{"id": INJECTED, "title": "cdm_hwam_current_v2", "name": "HWAM Current"}]

# Exactly what the find playbook ran in production for cdm-occ.
FIND_ARGS = ["--deployments", "cdm-occ",
             "--output", "table", "--dry-run-delete", "--log-file"]
CLEANUP_ARGS = ["--deployments", "cdm-occ", "--log-file"]


def run(tool, args, extra=None):
    """Run a tool through the harness in a scratch directory, with no terminal (as under AAP)."""
    with tempfile.TemporaryDirectory() as work:
        extra_arg = "-"
        if extra is not None:
            extra_arg = os.path.join(work, "extra.json")
            with open(extra_arg, "w") as f:
                json.dump(extra, f)
        if tool == "cleanup":
            args = args + ["--backup-dir", os.path.join(work, "backups")]
        proc = subprocess.run(
            [sys.executable, HARNESS, tool, FIXTURE, extra_arg] + args,
            cwd=work, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
    return proc


def writes(proc):
    """(method, url) for every write the run would have made."""
    out = []
    for line in proc.stderr.splitlines():
        if line.startswith("WRITE: "):
            method, url = line[len("WRITE: "):].split(" ", 1)
            out.append((method, url))
    return out


class FindCommandLine(unittest.TestCase):

    def test_production_space_is_all_clear(self):
        p = run("find", FIND_ARGS)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("ALL CLEAR: No duplicate data views found.", p.stdout)
        self.assertNotIn(HWAM_CURRENT, p.stdout)
        self.assertNotIn(BOD_HWAM_CURRENT, p.stdout)
        self.assertNotIn("Data View Title:", p.stdout)

    def test_run_identifies_its_rules(self):
        p = run("find", FIND_ARGS)
        self.assertIn(describe_rules(), p.stdout)

    def test_same_name_is_reported_by_name(self):
        p = run("find", FIND_ARGS, extra=SAME_NAME_DUPLICATE)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Data View Name: HWAM Current", p.stdout)
        self.assertIn(HWAM_CURRENT, p.stdout)
        self.assertIn(INJECTED, p.stdout)
        self.assertNotIn(BOD_HWAM_CURRENT, p.stdout)


class CleanupCommandLine(unittest.TestCase):

    def test_dry_run_on_production_space_plans_nothing(self):
        p = run("cleanup", CLEANUP_ARGS)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("No duplicates in space 'SELF-SERVICE: Agency Dashboard'", p.stdout)
        self.assertIn(describe_rules(), p.stdout)
        self.assertEqual(writes(p), [])

    def test_execute_on_production_space_writes_nothing(self):
        # The real deleting mode. Nothing in this space is a duplicate, so
        # cleanup must not back up, repoint, reassign or delete anything.
        p = run("cleanup", CLEANUP_ARGS + ["--execute", "--yes"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(writes(p), [])
        self.assertIn("Data views deleted    : 0", p.stdout)

    def test_execute_deletes_only_the_same_name_duplicate(self):
        p = run("cleanup", CLEANUP_ARGS + ["--execute", "--yes"], extra=SAME_NAME_DUPLICATE)
        self.assertEqual(p.returncode, 0, p.stderr)
        w = writes(p)
        deletes = [url for method, url in w if method == "DELETE"]
        self.assertEqual(len(deletes), 1, w)
        self.assertTrue(deletes[0].endswith(f"/api/data_views/data_view/{INJECTED}"), deletes)
        # Backed up before it is deleted.
        export = next(i for i, (m, u) in enumerate(w) if m == "POST" and u.endswith("/_export"))
        self.assertLess(export, w.index(("DELETE", deletes[0])))
        # The same-title, different-name data view is never touched.
        self.assertFalse([u for _, u in w if BOD_HWAM_CURRENT in u], w)
        self.assertIn("Data views deleted    : 1", p.stdout)

if __name__ == "__main__":
    unittest.main(verbosity=2)
