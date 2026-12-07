"""Data views shared into other spaces are never labelled safe to delete."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import find_duplicate_dataviews as find  # noqa: E402
import shared_objects  # noqa: E402


def entry(dv_id, refs, shared=None):
    return {"deployment": "d", "space_id": "default", "data_view_name": "n",
            "data_view_id": dv_id, "reference_count": refs, "is_default": False,
            "is_protected": False, "shared_with": shared or []}


class SharedLabels(unittest.TestCase):
    def test_shared_zero_ref_duplicate_is_review_not_safe(self):
        rows = [entry("keep", 3), entry("shared", 0, ["csoc", "insider-risk-program"]),
                entry("plain", 0)]
        find.label_results(rows)
        actions = {r["data_view_id"]: r["action"] for r in rows}
        self.assertEqual(actions["keep"], "KEEP")
        self.assertEqual(actions["shared"], "REVIEW (SHARED)")
        self.assertEqual(actions["plain"], "SAFE TO DELETE")

    def test_shared_keep_stays_keep(self):
        rows = [entry("keep", 3, ["csoc"]), entry("plain", 0)]
        find.label_results(rows)
        self.assertEqual(rows[0]["action"], "KEEP")


class SharedLookup(unittest.TestCase):
    def _resp(self, objs, status=200):
        r = mock.Mock(status_code=status, text="")
        r.json.return_value = {"saved_objects": objs}
        return r

    def test_returns_other_spaces_only_for_shared(self):
        objs = [{"id": "a", "namespaces": ["default", "csoc"]},
                {"id": "b", "namespaces": ["default"]},
                {"id": "c", "namespaces": ["*"]}]
        with mock.patch.object(shared_objects.requests, "get", return_value=self._resp(objs)):
            result = shared_objects.get_shared_spaces("https://k", "default", {})
        self.assertEqual(result, {"a": ["csoc"], "c": ["*"]})

    def test_failure_returns_none_not_empty(self):
        with mock.patch.object(shared_objects.requests, "get",
                               return_value=self._resp([], status=500)), \
                mock.patch.object(shared_objects.time, "sleep"):
            self.assertIsNone(shared_objects.get_shared_spaces("https://k", "default", {}))


if __name__ == "__main__":
    unittest.main()
