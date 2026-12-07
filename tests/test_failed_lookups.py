"""A lookup that fails after retries must be reported, never silently skipped."""
import os
import sys
import unittest
from unittest import mock

import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import find_duplicate_dataviews as find  # noqa: E402


class FailedLookups(unittest.TestCase):
    def setUp(self):
        find.SCAN_PROBLEMS.clear()

    def test_list_failure_is_retried_then_recorded(self):
        boom = requests.exceptions.ConnectionError("RemoteDisconnected")
        with mock.patch.object(find.requests, "get", side_effect=boom) as get, \
                mock.patch.object(find.time, "sleep"):
            result = find.get_all_dataviews("opex", {}, "https://k.test")
        self.assertIsNone(result)
        self.assertEqual(get.call_count, 3)
        self.assertEqual(len(find.SCAN_PROBLEMS), 1)
        self.assertIn("NOT SCANNED", find.SCAN_PROBLEMS[0])

    def test_transient_failure_then_success_is_not_a_problem(self):
        ok = mock.Mock(status_code=200)
        ok.json.return_value = {"data_view": [{"id": "a"}]}
        ok.raise_for_status.return_value = None
        side = [requests.exceptions.ConnectionError("x"), ok]
        with mock.patch.object(find.requests, "get", side_effect=side), \
                mock.patch.object(find.time, "sleep"):
            result = find.get_all_dataviews("opex", {}, "https://k.test")
        self.assertEqual(result, [{"id": "a"}])
        self.assertEqual(find.SCAN_PROBLEMS, [])


if __name__ == "__main__":
    unittest.main()
