#!/usr/bin/env python3
"""
Run one of the toolkit scripts' real main() against a fake Kibana and a fake
Secrets Manager, exactly as the playbook invokes it on the appserver.

    python3 cli_harness.py <find|cleanup> <fixture.json> <extra.json|-> <script args...>

The fake Kibana serves the fixture as the "SELF-SERVICE: Agency Dashboard"
space, plus six empty spaces (production OCC has seven). `extra.json` is a
JSON list of data views appended to the fixture, or "-" for none.

Every PUT/POST/DELETE is recorded on stderr as "WRITE: <METHOD> <url>" and
answered with a success, so execute mode runs its whole path (backup, repoint,
default reassignment, delete) while nothing reaches a server. A test can then
assert both that a dry run wrote nothing and exactly what execute would do.
"""

import json
import os
import re
import sys
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

which, fixture, extra = sys.argv[1], sys.argv[2], sys.argv[3]
script_args = sys.argv[4:]

payload = json.load(open(fixture))
if extra != "-":
    payload["data_view"].extend(json.load(open(extra)))

KIBANA = "https://cdm-occ.kb.us-gov-east-1.aws.elastic-cloud.com"
SPACE = "ss-cdm"
SPACES = [{"id": SPACE, "name": "SELF-SERVICE: Agency Dashboard"}] + [
    {"id": f"empty{i}", "name": f"Empty space {i}"} for i in range(1, 7)
]
BY_ID = {dv["id"]: dv for dv in payload["data_view"]}

import requests  # noqa: E402


class FakeResponse:
    def __init__(self, data, status=200):
        self._data = data
        self.status_code = status
        self.text = json.dumps(data) + "\n"

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(str(self.status_code))


def fake_get(url, headers=None, params=None, verify=None, timeout=None, **_):
    path = urlparse(url).path
    if path == "/api/spaces/space":
        return FakeResponse(SPACES)
    m = re.match(r"^/s/([^/]+)/api/(.*)$", path)
    if not m:
        raise AssertionError(f"unexpected GET {url}")
    space, rest = m.group(1), m.group(2)
    if rest == "data_views":
        return FakeResponse(payload if space == SPACE else {"data_view": []})
    if rest == "data_views/default":
        return FakeResponse({"data_view_id": ""})
    if rest.startswith("saved_objects/index-pattern/"):
        dv = dict(BY_ID[rest.split("/", 2)[2]])
        dv["timeFieldName"] = "@timestamp"
        return FakeResponse({"id": dv["id"], "attributes": dv})
    if rest == "saved_objects/_find":
        return FakeResponse({"saved_objects": [], "total": 0, "page": 1})
    raise AssertionError(f"unexpected GET {url}")


def record_write(method):
    def write(url, *args, **kwargs):
        sys.stderr.write(f"WRITE: {method} {url}\n")
        sys.stderr.flush()
        return FakeResponse({"acknowledged": True})
    return write


requests.get = fake_get
requests.put = record_write("PUT")
requests.post = record_write("POST")
requests.delete = record_write("DELETE")


import tempfile  # noqa: E402

_cfg = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
json.dump({"deployments": [{"name": "cdm-occ", "elasticsearch_url": "https://es.example",
                            "kibana_url": KIBANA, "api_key": "x"}]}, _cfg)
_cfg.close()
script_args = script_args + ["--config", _cfg.name]

if which == "find":
    import find_duplicate_dataviews as tool
    sys.argv = ["find_duplicate_dataviews.py"] + script_args
elif which == "cleanup":
    import cleanup_duplicate_dataviews as tool
    sys.argv = ["cleanup_duplicate_dataviews.py"] + script_args
else:
    raise SystemExit(f"unknown tool {which!r}")

tool.main()
