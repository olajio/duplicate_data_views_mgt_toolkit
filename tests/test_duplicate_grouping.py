#!/usr/bin/env python3
"""
Regression tests for how both tools decide what is a duplicate.

Each test runs the real scan/cleanup code against a fake Kibana that serves a
real GET /api/data_views payload captured from production (the "SELF-SERVICE:
Agency Dashboard" space). Only the network is replaced; every function between
the HTTP call and the verdict is the shipped code.

The space holds two data views titled `cdm_hwam_current` with different names
("HWAM Current" and "BOD23-01 HWAM Current"). Grouping is by name, so they are
not duplicates. Grouping by title — the original behaviour — flags them.

Run from the repository root:

    python3 -m unittest discover -s tests -v
"""

import copy
import json
import logging
import os
import re
import sys
import unittest
from unittest import mock
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import requests  # noqa: E402

import cleanup_duplicate_dataviews as cleanup  # noqa: E402
import find_duplicate_dataviews as scanner  # noqa: E402

logging.disable(logging.CRITICAL)

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "self_service_agency_dashboard.json")
SPACE_ID = "ss-cdm"
SPACE_NAME = "SELF-SERVICE: Agency Dashboard"
KIBANA = "https://kibana.test"

HWAM_CURRENT = "1eaba05b-e5a1-552a-bb9b-8f37040abbc4"           # name "HWAM Current"
BOD_HWAM_CURRENT = "2f9a6fc1-5613-4c0c-8993-e80864627ba8"       # name "BOD23-01 HWAM Current"


def load_payload():
    with open(FIXTURE) as f:
        return json.load(f)


class FakeResponse:
    def __init__(self, data, status=200):
        self._data = data
        self.status_code = status

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(str(self.status_code))


def fake_kibana(payload, default_id="", time_fields=None):
    """A requests.get stand-in answering every read the tools issue."""
    by_id = {dv["id"]: dv for dv in payload["data_view"]}
    time_fields = time_fields or {}

    def get(url, headers=None, params=None, verify=None, timeout=None, **_):
        path = urlparse(url).path
        if path == "/api/spaces/space":
            return FakeResponse([{"id": SPACE_ID, "name": SPACE_NAME}])
        if path == f"/s/{SPACE_ID}/api/data_views":
            return FakeResponse(payload)
        if path == f"/s/{SPACE_ID}/api/data_views/default":
            return FakeResponse({"data_view_id": default_id})
        detail = re.match(rf"^/s/{re.escape(SPACE_ID)}/api/saved_objects/index-pattern/(.+)$", path)
        if detail:
            dv = dict(by_id[detail.group(1)])
            dv["timeFieldName"] = time_fields.get(dv["id"])
            return FakeResponse({"id": dv["id"], "attributes": dv})
        if path == f"/s/{SPACE_ID}/api/saved_objects/_find":
            return FakeResponse({"saved_objects": [], "total": 0, "page": 1})
        raise AssertionError(f"unexpected GET {url}")

    return get


def refuse_writes(*args, **kwargs):
    raise AssertionError("a dry run must not issue PUT/POST/DELETE")


def with_extra(payload, *data_views):
    out = copy.deepcopy(payload)
    out["data_view"].extend(data_views)
    return out


def scan(payload, **kibana_kwargs):
    with mock.patch.object(scanner.requests, "get", side_effect=fake_kibana(payload, **kibana_kwargs)):
        results = scanner.scan_cluster(
            "cdm-test", {"kibana_url": KIBANA, "api_key": "x", "verify_ssl": True},
            ["visualization", "dashboard", "search", "lens"],
        )
    scanner.label_results(results)
    return results


def plan_cleanup(payload, **kibana_kwargs):
    """Run cleanup's dry run for the space and return the plan it would present."""
    captured = []
    with mock.patch.object(cleanup.requests, "get", side_effect=fake_kibana(payload, **kibana_kwargs)), \
         mock.patch.object(cleanup.requests, "put", side_effect=refuse_writes), \
         mock.patch.object(cleanup.requests, "post", side_effect=refuse_writes), \
         mock.patch.object(cleanup.requests, "delete", side_effect=refuse_writes), \
         mock.patch.object(cleanup, "present_cleanup_plan",
                           side_effect=lambda plan, dry_run=True: captured.extend(plan)):
        cleanup.process_space(
            "cdm-test", KIBANA, SPACE_ID, SPACE_NAME, {"Authorization": "x"},
            ["visualization", "dashboard", "search", "lens"],
            True, True, False, "/nonexistent",
        )
    return captured


def ids_by_group(results):
    groups = {}
    for r in results:
        groups.setdefault(r["data_view_name"], set()).add(r["data_view_id"])
    return groups


class FixtureSanity(unittest.TestCase):
    """Guards the premise: if the fixture changes, the tests below mean nothing."""

    def test_fixture_shape(self):
        dvs = load_payload()["data_view"]
        self.assertEqual(len(dvs), 49)
        hwam = [dv for dv in dvs if dv["title"] == "cdm_hwam_current"]
        self.assertEqual({dv["id"] for dv in hwam}, {HWAM_CURRENT, BOD_HWAM_CURRENT})
        self.assertEqual({dv["name"] for dv in hwam}, {"HWAM Current", "BOD23-01 HWAM Current"})


class ScannerGrouping(unittest.TestCase):

    def test_real_space_has_no_duplicates(self):
        self.assertEqual(scan(load_payload()), [])

    def test_same_title_different_name_is_not_a_duplicate(self):
        flagged = {r["data_view_id"] for r in scan(load_payload())}
        self.assertNotIn(HWAM_CURRENT, flagged)
        self.assertNotIn(BOD_HWAM_CURRENT, flagged)

    def test_same_name_different_title_is_a_duplicate(self):
        # Positive control: proves the test above is not passing vacuously.
        payload = with_extra(load_payload(), {
            "id": "aaaaaaaa-0000-0000-0000-000000000001",
            "title": "cdm_hwam_current_v2",
            "name": "HWAM Current",
        })
        groups = ids_by_group(scan(payload))
        self.assertEqual(groups, {"HWAM Current": {HWAM_CURRENT, "aaaaaaaa-0000-0000-0000-000000000001"}})

    def test_unnamed_data_views_fall_back_to_title(self):
        # logs-* in the fixture has no name; a second unnamed logs-* is its duplicate.
        payload = with_extra(load_payload(), {"id": "bbbbbbbb-0000-0000-0000-000000000002", "title": "logs-*"})
        groups = ids_by_group(scan(payload))
        self.assertEqual(groups, {"logs-*": {"logs-*", "bbbbbbbb-0000-0000-0000-000000000002"}})

    def test_differing_time_fields_still_group(self):
        extra = "cccccccc-0000-0000-0000-000000000003"
        payload = with_extra(load_payload(), {"id": extra, "title": "x", "name": "HWAM Current"})
        results = scan(payload, time_fields={HWAM_CURRENT: "@timestamp", extra: "event.end"})
        self.assertEqual(ids_by_group(results), {"HWAM Current": {HWAM_CURRENT, extra}})
        self.assertEqual({r["time_field"] for r in results}, {"@timestamp", "event.end"})

    def test_protected_member_is_never_deletable(self):
        protected = "cdm-cdm_hwam_current"
        payload = with_extra(load_payload(), {"id": protected, "title": "cdm_hwam_current", "name": "HWAM Current"})
        actions = {r["data_view_id"]: r["action"] for r in scan(payload)}
        self.assertEqual(actions.get(protected), "PROTECTED")


class CleanupGrouping(unittest.TestCase):
    """The tool that deletes must reach the same verdicts as the report."""

    def test_real_space_plans_nothing(self):
        self.assertEqual(plan_cleanup(load_payload()), [])

    def test_same_name_plans_a_delete(self):
        extra = "dddddddd-0000-0000-0000-000000000004"
        payload = with_extra(load_payload(), {"id": extra, "title": "cdm_hwam_current", "name": "HWAM Current"})
        plan = plan_cleanup(payload)
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0]["group_name"], "HWAM Current")
        planned = {plan[0]["keep_id"]} | {d["id"] for d in plan[0]["duplicates"]}
        self.assertEqual(planned, {HWAM_CURRENT, extra})
        self.assertNotIn(BOD_HWAM_CURRENT, planned)

    def test_same_name_but_different_index_pattern_is_left_for_review(self):
        extra = "dddddddd-0000-0000-0000-000000000004"
        payload = with_extra(load_payload(), {"id": extra, "title": "cdm_hwam_current_v2", "name": "HWAM Current"})
        self.assertEqual(plan_cleanup(payload), [])

    def test_protected_is_left_out_of_the_plan(self):
        protected = "cdm-cdm_hwam_current"
        payload = with_extra(load_payload(), {"id": protected, "title": "x", "name": "HWAM Current"})
        plan = plan_cleanup(payload)
        to_delete = {d["id"] for item in plan for d in item["duplicates"]}
        self.assertNotIn(protected, to_delete)


if __name__ == "__main__":
    unittest.main(verbosity=2)
