"""Data views shared into other spaces are never labelled safe to delete."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import find_duplicate_dataviews as find  # noqa: E402
import shared_objects  # noqa: E402


def entry(dv_id, refs, shared=None, title="t"):
    return {"deployment": "d", "space_id": "default", "data_view_name": "n",
            "data_view_id": dv_id, "reference_count": refs, "is_default": False,
            "is_protected": False, "shared_with": shared or [],
            "data_view_title": title}


class SharedLabels(unittest.TestCase):
    def label(self, rows):
        find.label_results(rows)
        return {r["data_view_id"]: r["action"] for r in rows}

    def test_shared_copy_is_kept_even_with_fewer_references(self):
        rows = [entry("plain", 5), entry("shared", 0, ["csoc"])]
        actions = self.label(rows)
        self.assertEqual(actions["shared"], "KEEP")
        self.assertEqual(actions["plain"], "REVIEW")  # has refs: repointed, then deleted

    def test_unshared_zero_ref_copy_is_safe_when_a_shared_copy_is_kept(self):
        rows = [entry("shared", 0, ["csoc"]), entry("plain", 0)]
        self.assertEqual(self.label(rows)["plain"], "SAFE TO DELETE")

    def test_two_shared_copies_block_the_whole_group(self):
        rows = [entry("s1", 0, ["csoc"]), entry("s2", 0, ["csoc"]), entry("plain", 0)]
        actions = self.label(rows)
        self.assertEqual(actions["plain"], "REVIEW (SHARED GROUP)")
        self.assertNotIn("SAFE", " ".join(actions.values()))

    def test_differing_pattern_is_review_not_safe(self):
        rows = [entry("shared", 0, ["csoc"], title="logs-a-prod"),
                entry("plain", 0, title="logs-a-*")]
        self.assertEqual(self.label(rows)["plain"], "REVIEW (PATTERN DIFFERS)")

    def test_same_pattern_copy_stays_safe(self):
        rows = [entry("keep", 3, title="x-*"), entry("dup", 0, title="x-*")]
        self.assertEqual(self.label(rows)["dup"], "SAFE TO DELETE")


class ChooseKeep(unittest.TestCase):
    def test_rules(self):
        ck = shared_objects.choose_keep
        self.assertEqual(ck(["a", "b"], {"a": 5, "b": 0}, set()), ("a", False))
        self.assertEqual(ck(["a", "b"], {"a": 5, "b": 0}, {"b"}), ("b", False))
        self.assertEqual(ck(["a", "b", "c"], {"b": 1, "c": 2}, {"b", "c"}), ("c", True))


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
