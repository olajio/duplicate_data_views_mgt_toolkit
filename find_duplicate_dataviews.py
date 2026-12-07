#!/usr/bin/env python3
"""
Find Duplicate Kibana Data Views (One Main Financial, Kibana 8.18)

Run directly with Python. Deployment details (name, Elasticsearch URL, Kibana
URL, API key) are read from cluster_configs.json next to this script; there is
no AWS Secrets Manager or Ansible dependency.

Duplicate rule (see dataview_rules.py): same data view NAME within a space.

ACTION LABELS
-------------
  * KEEP                        - most-referenced ID in the group; survives.
  * KEEP (DEFAULT)              - most-referenced AND currently the space default.
  * KEEP (WILL BECOME DEFAULT)  - most-referenced; will inherit the space default
                                  from a duplicate that is about to be deleted.
  * SAFE TO DELETE              - 0 refs; will be deleted.
  * SAFE TO DELETE (WAS DEFAULT)- 0 refs and currently the space default.
  * REVIEW                      - has references; will be repointed then deleted.
  * REVIEW (WAS DEFAULT)        - has references and is the current space default.

USAGE
-----
    python find_duplicate_dataviews.py                          # all deployments
    python find_duplicate_dataviews.py --deployments omf-prod   # one or more by name
    python find_duplicate_dataviews.py --spaces default
    python find_duplicate_dataviews.py --connectivity-check
    python find_duplicate_dataviews.py --output csv
    python find_duplicate_dataviews.py --config /path/to/other.json
    python find_duplicate_dataviews.py --no-verify-ssl
"""

import sys
import os
import requests
import logging
import json
import csv
import time
import shutil
from collections import defaultdict
from argparse import ArgumentParser
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Deployment details come from a local JSON file (no AWS).
from shared_objects import get_shared_spaces, choose_keep, pattern_differs
from cluster_config import resolve_deployments, get_headers, DEFAULT_CONFIG_FILE
# Shared duplicate-identity and protection rules. Kept in one module so this
# report cannot disagree with what the cleanup tool would actually do.
from dataview_rules import (
    describe_rules,
    find_duplicated_data_views,
    ids_needing_time_field,
    get_data_view_name,
    get_time_field,
    has_mixed_time_fields,
    is_protected,
    PROTECTED_ID_PREFIX,
)


# ==============================================================================
# PROGRESS BAR
# ==============================================================================

class ProgressBar:
    """
    A simple terminal progress bar. Auto-detects terminal width.

    Auto-disables when stdout is not a TTY (e.g. running under Ansible,
    AAP, cron, a CI pipe, or redirected to a file). Without this guard
    the \r overwrite trick emits one distinct line per update in captured
    stdout, producing hundreds of progress-bar frames that overwhelm the
    real scan report — and, in AAP's UI, get collapsed behind an
    ellipsis so the actual output isn't visible. When disabled, both
    update() and finish() are silent no-ops; the caller's own logging
    still fires normally.
    """

    def __init__(self, total, prefix="Progress"):
        self.total = total
        self.prefix = prefix
        self.start_time = time.time()
        self.current = 0
        self.enabled = sys.stdout.isatty()
        self.terminal_width = shutil.get_terminal_size((80, 20)).columns

    def update(self, current, status=""):
        self.current = current
        if not self.enabled:
            return
        elapsed = time.time() - self.start_time
        pct = current / self.total if self.total > 0 else 1.0
        filled = int(30 * pct)
        bar = "█" * filled + "░" * (30 - filled)

        if pct > 0 and current > 0:
            eta = elapsed / pct - elapsed
            time_str = f"ETA {self._fmt_time(eta)}"
        else:
            time_str = "ETA --:--"

        elapsed_str = self._fmt_time(elapsed)
        status_display = f" | {status}" if status else ""

        line = f"\r  {self.prefix} |{bar}| {current}/{self.total} ({pct:.0%}) [{elapsed_str} < {time_str}]{status_display}"
        line = line[:self.terminal_width - 1]
        line = line.ljust(self.terminal_width - 1)
        sys.stdout.write(line)
        sys.stdout.flush()

    def finish(self, summary=""):
        if not self.enabled:
            return
        elapsed = time.time() - self.start_time
        elapsed_str = self._fmt_time(elapsed)
        line = f"\r  {self.prefix} |{'█' * 30}| {self.total}/{self.total} (100%) [{elapsed_str}] ✅ Done"
        if summary:
            line += f" — {summary}"
        line = line[:self.terminal_width - 1].ljust(self.terminal_width - 1)
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    @staticmethod
    def _fmt_time(seconds):
        if seconds < 60:
            return f"{seconds:.0f}s"
        elif seconds < 3600:
            m, s = divmod(int(seconds), 60)
            return f"{m}m{s:02d}s"
        else:
            h, remainder = divmod(int(seconds), 3600)
            m, s = divmod(remainder, 60)
            return f"{h}h{m:02d}m"


# ==============================================================================
# KIBANA API HELPERS
# ==============================================================================

def get_object_types():
    return [
        "config", "config-global", "url", "index-pattern", "action", "query",
        "tag", "graph-workspace", "alert", "search", "visualization",
        "event-annotation-group", "dashboard", "lens", "cases",
        "metrics-data-source", "links", "canvas-element", "canvas-workpad",
        "osquery-saved-query", "osquery-pack", "csp-rule-template", "map",
        "infrastructure-monitoring-log-view", "threshold-explorer-view",
        "uptime-dynamic-settings", "synthetics-privates-locations",
        "apm-indices", "infrastructure-ui-source", "inventory-view",
        "infra-custom-dashboards", "metrics-explorer-view", "apm-service-group",
        "apm-custom-dashboards"
    ]


# Lookups that still failed after retries. The scan carries on, but the report
# must say so: a skipped space or an unread time field means a partial result.
SCAN_PROBLEMS = []


def _note_problem(message):
    logging.warning(f"    {message}")
    SCAN_PROBLEMS.append(message)


def get_all_spaces(headers, kibana_url, verify_ssl=True):
    spaces_endpoint = f"{kibana_url}/api/spaces/space"
    response = _request_with_retry(spaces_endpoint, headers, verify=verify_ssl)
    if response is not None and response.status_code == 200:
        spaces = response.json()
        logging.info(f"  Found {len(spaces)} spaces")
        return spaces
    logging.error("  Failed to retrieve spaces")
    return []


def get_all_dataviews(space_id, headers, kibana_url, verify_ssl=True):
    """Returns the space's data views, or None if the lookup failed."""
    # Returns id/title/name per data view (verified against production — see
    # tests/fixtures), but not timeFieldName; resolve_time_fields fills that in.
    dataview_url = f'{kibana_url}/s/{space_id}/api/data_views'
    response = _request_with_retry(dataview_url, headers, verify=verify_ssl)
    if response is not None and response.status_code == 200:
        return response.json().get('data_view', [])
    status = response.status_code if response is not None else "no response"
    _note_problem(f"Space '{space_id}' NOT SCANNED: could not list data views ({status})")
    return None


def get_default_dataview_id(space_id, headers, kibana_url, verify_ssl=True):
    default_url = f'{kibana_url}/s/{space_id}/api/data_views/default'
    response = _request_with_retry(default_url, headers, verify=verify_ssl, timeout=15)
    if response is not None and response.status_code == 200:
        return response.json().get("data_view_id") or None
    _note_problem(f"Space '{space_id}': could not read the default data view; "
                  f"'is default' flags for this space may be wrong")
    return None


def get_data_view_detail(space_id, data_view_id, headers, kibana_url, verify_ssl=True):
    """
    Fetch one data view's full object.

    The list endpoint omits timeFieldName, so it is read per data view. This
    uses the saved objects API, not /api/data_views/data_view/{id}: the latter
    runs a field_caps query against Elasticsearch, which an API key with only
    Kibana privileges is refused (HTTP 400 security_exception). Saved objects
    are read from Kibana's own store and need no index privileges.
    """
    url = f'{kibana_url}/s/{space_id}/api/saved_objects/index-pattern/{data_view_id}'
    response = _request_with_retry(url, headers, verify=verify_ssl)
    if response is not None and response.status_code == 200:
        return response.json().get('attributes', {})
    status = response.status_code if response is not None else "no response"
    body = response.text[:200] if response is not None else ""
    _note_problem(f"Space '{space_id}': time field of data view '{data_view_id}' "
                  f"is UNKNOWN (HTTP {status} {body}); its time-field flag is unreliable")
    return None


def resolve_time_fields(data_views, space_id, headers, kibana_url, verify_ssl=True):
    """
    Fill in timeFieldName on the data views that need it, in place.

    Only data views sharing a name with another are fetched — a data view with
    a unique name cannot be a duplicate, so its time field never matters. On a
    Kibana whose list endpoint already returns timeFieldName this does nothing.

    A data view whose detail cannot be read is left without the key, so the
    grouping below treats its time field as None rather than guessing.
    """
    needed = set(ids_needing_time_field(data_views))
    if not needed:
        return

    logging.debug(f"    Resolving time field for {len(needed)} candidate data view(s)")
    for dv in data_views:
        if dv["id"] not in needed:
            continue
        detail = get_data_view_detail(space_id, dv["id"], headers, kibana_url, verify_ssl)
        if detail is not None:
            dv["timeFieldName"] = detail.get("timeFieldName")


def _request_with_retry(url, headers, params=None, verify=True, timeout=30, max_retries=3):
    response = None
    for attempt in range(max_retries):
        try:
            response = requests.get(
                url, headers=headers, params=params,
                verify=verify, timeout=timeout
            )
            response.raise_for_status()
            return response
        except requests.exceptions.Timeout:
            wait = 2 ** attempt
            logging.warning(f"    Timeout on {url} (attempt {attempt+1}/{max_retries}), retrying in {wait}s...")
            time.sleep(wait)
        except requests.exceptions.ConnectionError:
            wait = 2 ** attempt
            logging.warning(f"    Connection error on {url} (attempt {attempt+1}/{max_retries}), retrying in {wait}s...")
            time.sleep(wait)
        except requests.exceptions.HTTPError as e:
            if response is not None and 400 <= response.status_code < 500 and response.status_code != 429:
                logging.debug(f"    HTTP {response.status_code} on {url} — not retrying")
                return response
            wait = 2 ** attempt
            logging.warning(f"    HTTP error on {url} (attempt {attempt+1}/{max_retries}): {e}, retrying in {wait}s...")
            time.sleep(wait)
        except requests.exceptions.RequestException as e:
            logging.warning(f"    Request failed on {url}: {e}")
            return None
    logging.error(f"    All {max_retries} retries exhausted for {url}")
    return None


def get_object_references(data_view_ids, kibana_url, space_id, object_types, headers, verify_ssl=True):
    objects_endpoint = f"{kibana_url}/s/{space_id}/api/saved_objects/_find"
    reference_counts = defaultdict(int)
    data_view_id_set = set(data_view_ids)

    base_params = [('fields', 'references'), ('per_page', '10000')]
    for ot in object_types:
        base_params.append(('type', ot))

    page = 1
    total_fetched = 0

    while True:
        params = base_params + [('page', str(page))]
        response = _request_with_retry(
            objects_endpoint, headers=headers, params=params,
            verify=verify_ssl, timeout=30, max_retries=3
        )

        if response is None or response.status_code != 200:
            logging.debug(f"    Batched _find failed for space '{space_id}', falling back to per-type queries")
            return _get_object_references_fallback(
                data_view_ids, kibana_url, space_id, object_types, headers, verify_ssl
            )

        data = response.json()
        saved_objects = data.get("saved_objects", [])
        total = data.get("total", 0)

        for obj in saved_objects:
            for ref in obj.get("references", []):
                if ref.get("type") == "index-pattern" and ref.get("id") in data_view_id_set:
                    reference_counts[ref["id"]] += 1

        total_fetched += len(saved_objects)
        if total_fetched >= total or len(saved_objects) == 0:
            break
        page += 1

    return reference_counts


def _get_object_references_fallback(data_view_ids, kibana_url, space_id, object_types, headers, verify_ssl=True):
    objects_endpoint = f"{kibana_url}/s/{space_id}/api/saved_objects/_find"
    reference_counts = defaultdict(int)
    data_view_id_set = set(data_view_ids)

    for object_type in object_types:
        params = {'fields': 'references', 'type': object_type, 'per_page': 10000}
        response = _request_with_retry(
            objects_endpoint, headers=headers, params=params,
            verify=verify_ssl, timeout=30, max_retries=2
        )
        if response is None or response.status_code != 200:
            continue
        data = response.json()
        for obj in data.get("saved_objects", []):
            for ref in obj.get("references", []):
                if ref.get("type") == "index-pattern" and ref.get("id") in data_view_id_set:
                    reference_counts[ref["id"]] += 1

    return reference_counts


# ==============================================================================
# CONNECTIVITY CHECK
# ==============================================================================

def check_connectivity(clusters):
    """Test connectivity to the given (already credential-resolved) clusters."""
    results = {}
    for name, cluster in clusters.items():
        if not cluster.get("api_key") or not cluster.get("kibana_url"):
            print(f"  ❌ {name:30s} — missing api_key/kibana_url")
            results[name] = False
            continue

        headers = get_headers(cluster["api_key"])
        verify_ssl = cluster.get("verify_ssl", True)
        kibana_url = cluster["kibana_url"]
        try:
            response = requests.get(
                f"{kibana_url}/api/spaces/space",
                headers=headers, verify=verify_ssl, timeout=15
            )
            if response.status_code == 200:
                space_count = len(response.json())
                print(f"  ✅ {name:30s} — Connected ({space_count} spaces)")
                results[name] = True
            else:
                print(f"  ❌ {name:30s} — HTTP {response.status_code}")
                results[name] = False
        except requests.exceptions.RequestException as e:
            print(f"  ❌ {name:30s} — {e}")
            results[name] = False
    return results


# ==============================================================================
# CORE: SCAN A SINGLE CLUSTER
# ==============================================================================

def scan_cluster(name, cluster, object_types, progress_info=None, space_filter=None):
    kibana_url = cluster["kibana_url"]
    api_key = cluster["api_key"]
    verify_ssl = cluster.get("verify_ssl", True)
    headers = get_headers(api_key)
    results = []

    logging.info(f"[{name}] Scanning {kibana_url} ...")
    spaces = get_all_spaces(headers, kibana_url, verify_ssl)

    if not spaces:
        logging.warning(f"[{name}] No spaces found or unable to connect.")
        if progress_info:
            with progress_info["lock"]:
                progress_info["counter"][0] += 1
                progress_info["bar"].update(progress_info["counter"][0], status=f"{name} — no spaces")
        return results

    if space_filter:
        spaces = [s for s in spaces
                  if s.get("id") in space_filter or s.get("name") in space_filter]
        if not spaces:
            logging.warning(f"[{name}] No matching spaces after filter. Skipping.")
            if progress_info:
                with progress_info["lock"]:
                    progress_info["counter"][0] += 1
                    progress_info["bar"].update(progress_info["counter"][0], status=f"{name} — no matching spaces")
            return results
        logging.info(f"  Filtered to {len(spaces)} space(s)")

    for i, space in enumerate(spaces):
        space_id = space["id"]
        space_name = space.get("name", space_id)

        if progress_info:
            with progress_info["lock"]:
                progress_info["bar"].update(
                    progress_info["counter"][0],
                    status=f"{name} > {space_name} ({i+1}/{len(spaces)})"
                )

        data_views = get_all_dataviews(space_id, headers, kibana_url, verify_ssl)
        if not data_views:  # None = lookup failed (already recorded); [] = empty space
            continue

        # timeFieldName is half the duplicate key but absent from the list
        # response, so fetch it for the data views that could be duplicates.
        resolve_time_fields(data_views, space_id, headers, kibana_url, verify_ssl)

        duplicates = find_duplicated_data_views(data_views, on_skip=logging.warning)
        if not duplicates:
            continue

        default_dv_id = get_default_dataview_id(space_id, headers, kibana_url, verify_ssl)
        id_to_title = {dv["id"]: dv.get("title") for dv in data_views}
        id_to_time_field = {dv["id"]: get_time_field(dv) for dv in data_views}

        shared_map = get_shared_spaces(kibana_url, space_id, headers, verify_ssl)
        if shared_map is None:
            _note_problem(f"Space '{space_id}': could not check which data views are "
                          f"shared with other spaces; do not trust SAFE TO DELETE here")
            shared_map = {}

        for dv_name, ids in duplicates.items():
            reference_counts = get_object_references(
                ids, kibana_url, space_id, object_types, headers, verify_ssl
            )
            for dv_id in ids:
                results.append({
                    "deployment": name,
                    "kibana_url": kibana_url,
                    "space_id": space_id,
                    "space_name": space_name,
                    "data_view_name": dv_name,
                    # Reported, not grouped on: duplicates are decided by name
                    # alone, so a group can hold differing time fields.
                    "time_field": id_to_time_field.get(dv_id),
                    # The index pattern, kept per-ID for context. Duplicates
                    # are grouped on name + time field, not on this.
                    "data_view_title": id_to_title.get(dv_id),
                    "data_view_id": dv_id,
                    "reference_count": reference_counts.get(dv_id, 0),
                    "duplicate_count": len(ids),
                    "is_default": dv_id == default_dv_id if default_dv_id else False,
                    "is_protected": is_protected(dv_id),
                    "shared_with": shared_map.get(dv_id, []),
                })

    if progress_info:
        with progress_info["lock"]:
            progress_info["counter"][0] += 1
            progress_info["bar"].update(
                progress_info["counter"][0],
                status=f"{name} — done ({len(results)} duplicates)"
            )

    return results


# ==============================================================================
# LABELING / OUTPUT / EXPORT / DRY-RUN / TOP OFFENDERS
# (unchanged from original)
# ==============================================================================

def label_results(all_results):
    """
    Label each duplicate entry with the action the cleanup tool would take.

    The labels mirror the cleanup tool's behavior:
      * KEEP is always the most-referenced ID in the group.
      * A duplicate that is the current space default and is not the KEEP
        will have the space default reassigned to the KEEP before delete;
        that reassignment is reflected in the label so the report previews
        it honestly.
    """
    groups = defaultdict(list)
    for r in all_results:
        key = (r["deployment"], r["space_id"], r["data_view_name"])
        groups[key].append(r)

    for key, entries in groups.items():
        # KEEP: a shared data view first, otherwise the most-referenced ID
        # (matches the cleanup tool).
        keep_id, group_blocked = choose_keep(
            [e["data_view_id"] for e in entries],
            {e["data_view_id"]: e["reference_count"] for e in entries},
            {e["data_view_id"] for e in entries if e.get("shared_with")},
        )
        keep_title = next(e.get("data_view_title") for e in entries
                          if e["data_view_id"] == keep_id)
        # Will cleanup need to reassign the space default? Yes when the
        # current default is a duplicate in this group and it is not the KEEP.
        # A protected default stays put: cleanup never deletes it, so there is
        # nothing to reassign away from.
        default_id = next(
            (e["data_view_id"] for e in entries
             if e["is_default"] and not e.get("is_protected")), None
        )
        reassign_default = default_id is not None and default_id != keep_id

        for entry in entries:
            is_keep = entry["data_view_id"] == keep_id
            is_default = entry["is_default"]

            # Protection wins over every other verdict: a protected ID is
            # never deleted, so it is never labelled as if it might be.
            if entry.get("is_protected") and not is_keep:
                entry["action"] = "PROTECTED"
            elif entry.get("shared_with") and not is_keep:
                # A second shared copy: never deleted, and the group needs a
                # human decision about which shared copy survives.
                entry["action"] = "REVIEW (SHARED)"
            elif group_blocked and not is_keep:
                entry["action"] = "REVIEW (SHARED GROUP)"
            elif not is_keep and pattern_differs(keep_title, entry.get("data_view_title")):
                # Same name, different index pattern: may not be redundant.
                entry["action"] = "REVIEW (PATTERN DIFFERS)"
            elif is_keep and is_default:
                entry["action"] = "KEEP (DEFAULT)"
            elif is_keep and reassign_default:
                # This KEEP will inherit the space default from a
                # duplicate that is about to be deleted.
                entry["action"] = "KEEP (WILL BECOME DEFAULT)"
            elif is_keep:
                entry["action"] = "KEEP"
            elif is_default:
                # Currently the space default but not the KEEP — cleanup
                # will reassign the default to the KEEP before deleting.
                if entry["reference_count"] == 0:
                    entry["action"] = "SAFE TO DELETE (WAS DEFAULT)"
                else:
                    entry["action"] = "REVIEW (WAS DEFAULT)"
            elif entry["reference_count"] == 0:
                entry["action"] = "SAFE TO DELETE"
            else:
                entry["action"] = "REVIEW"


def print_results(all_results, scan_stats=None):
    if not all_results:
        print("\n" + "=" * 90)
        print("✅ ALL CLEAR: No duplicate data views found.")
        print("=" * 90)
        if scan_stats:
            _print_scan_stats(scan_stats)
        return

    grouped = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
    for r in all_results:
        grouped[r["deployment"]][r["space_name"]][r["data_view_name"]].append(r)

    total_duplicates = 0
    total_deployments_affected = len(grouped)

    print("\n" + "=" * 90)
    print("DUPLICATE DATA VIEWS REPORT")
    print("=" * 90)

    for deployment in sorted(grouped.keys()):
        spaces = grouped[deployment]
        print(f"\n{'─' * 90}")
        print(f"📦 DEPLOYMENT: {deployment.upper()}")
        print(f"{'─' * 90}")

        for space_name in sorted(spaces.keys()):
            titles = spaces[space_name]
            print(f"\n  🔹 Space: {space_name}")

            for dv_name in sorted(titles.keys(), key=lambda k: k or ""):
                entries = titles[dv_name]
                total_duplicates += 1
                time_fields = [e.get("time_field") for e in entries]
                mixed = has_mixed_time_fields(time_fields)
                print(f"\n    Data View Name: {dv_name}")
                if mixed:
                    # Grouping ignores the time field, so these are duplicates
                    # even though repointing between them would change what
                    # drives the repointed object's time range.
                    shown = ", ".join(sorted(tf or "(none)" for tf in set(time_fields)))
                    print(f"    Time Field: ⚠ MIXED — {shown}")
                else:
                    print(f"    Time Field: {time_fields[0] or '(none)'}")
                print(f"    Copies: {entries[0]['duplicate_count']}")

                action_order = {
                    "KEEP (DEFAULT)": 0,
                    "KEEP (WILL BECOME DEFAULT)": 0,
                    "KEEP": 1,
                    "PROTECTED": 2,
                    "REVIEW (WAS DEFAULT)": 3,
                    "REVIEW (SHARED)": 3,
                    "REVIEW (SHARED GROUP)": 3,
                    "REVIEW (PATTERN DIFFERS)": 3,
                    "REVIEW": 3,
                    "SAFE TO DELETE (WAS DEFAULT)": 4,
                    "SAFE TO DELETE": 4,
                }
                entries_sorted = sorted(entries, key=lambda e: (
                    action_order.get(e.get("action", ""), 99),
                    -e["reference_count"]
                ))

                for entry in entries_sorted:
                    ref_count = entry['reference_count']
                    ref_label = f"{ref_count} refs"
                    action = entry.get("action", "")
                    if action == "KEEP (DEFAULT)":
                        tag = "  ← KEEP (DEFAULT)"
                    elif action == "KEEP (WILL BECOME DEFAULT)":
                        tag = "  ← KEEP (WILL BECOME DEFAULT after cleanup reassigns it)"
                    elif action == "KEEP":
                        tag = "  ← KEEP"
                    elif action == "SAFE TO DELETE (WAS DEFAULT)":
                        tag = "  ← SAFE TO DELETE (currently DEFAULT — cleanup reassigns first)"
                    elif action == "SAFE TO DELETE":
                        tag = "  ← SAFE TO DELETE"
                    elif action == "REVIEW (WAS DEFAULT)":
                        tag = "  ← REVIEW (has refs; currently DEFAULT — cleanup reassigns first)"
                    elif action == "REVIEW (SHARED GROUP)":
                        tag = ("  ← REVIEW (group has several shared copies; "
                               "nothing in it will be deleted)")
                    elif action == "REVIEW (PATTERN DIFFERS)":
                        tag = ("  ← REVIEW (index pattern differs from the KEEP; "
                               "cleanup will NOT delete it)")
                    elif action == "REVIEW (SHARED)":
                        spaces_txt = ", ".join(entry.get("shared_with", []))
                        tag = (f"  ← REVIEW (SHARED with: {spaces_txt} — refs counted in "
                               f"this space only; cleanup will NOT delete it)")
                    elif action == "REVIEW":
                        tag = "  ← REVIEW (has refs)"
                    elif action == "PROTECTED":
                        tag = f"  ← PROTECTED (id starts '{PROTECTED_ID_PREFIX}' — never deleted)"
                    else:
                        tag = ""
                    title = entry.get("data_view_title")
                    title_note = f"  [{title}]" if title and title != dv_name else ""
                    # Only worth repeating per ID when the group disagrees.
                    tf_note = f"  (time field: {entry.get('time_field') or 'none'})" if mixed else ""
                    print(f"      ID: {entry['data_view_id']:45s}  ({ref_label}){tag}{title_note}{tf_note}")

    total_entries = len(all_results)
    safe_to_delete = sum(
        1 for r in all_results
        if r.get("action", "").startswith("SAFE TO DELETE")
    )
    review_count = sum(
        1 for r in all_results
        if r.get("action", "").startswith("REVIEW")
    )
    default_reassigns = sum(
        1 for r in all_results
        if r.get("action") == "KEEP (WILL BECOME DEFAULT)"
    )
    protected_count = sum(1 for r in all_results if r.get("action") == "PROTECTED")

    print(f"\n{'=' * 90}")
    print("SUMMARY")
    print(f"{'=' * 90}")
    print(f"  Deployments with duplicates : {total_deployments_affected}")
    print(f"  Duplicate name groups        : {total_duplicates}")
    print(f"  Total duplicate data view IDs: {total_entries}")
    print(f"  Safe to delete (0 refs)      : {safe_to_delete}")
    print(f"  Needs review (has refs)      : {review_count}")
    print(f"  Protected (never deleted)    : {protected_count}")
    print(f"  Space defaults to reassign   : {default_reassigns}")

    if scan_stats:
        _print_scan_stats(scan_stats)
    else:
        print(f"{'=' * 90}")


def _print_scan_stats(scan_stats):
    if SCAN_PROBLEMS:
        print(f"{'─' * 90}")
        print(f"  ⚠️  INCOMPLETE SCAN — {len(SCAN_PROBLEMS)} lookup(s) failed after retries:")
        for problem in SCAN_PROBLEMS:
            print(f"      - {problem}")
        print("      Re-run before acting on this report.")
    print(f"{'─' * 90}")
    total = scan_stats.get("total", 0)
    clean = scan_stats.get("clean", 0)
    with_dups = scan_stats.get("with_duplicates", 0)
    failed = scan_stats.get("failed", 0)
    elapsed = scan_stats.get("elapsed", 0)
    incomplete = scan_stats.get("incomplete", 0)
    interrupted = scan_stats.get("interrupted", False)

    status_parts = [
        f"Clusters scanned: {total}",
        f"Clean: {clean}",
        f"With duplicates: {with_dups}",
        f"Failed: {failed}",
    ]
    if interrupted:
        status_parts.append(f"Incomplete: {incomplete}")
    print(f"  {'  |  '.join(status_parts)}")

    if interrupted:
        print(f"  ⚠️  Scan was interrupted — results above are PARTIAL")

    if elapsed >= 3600:
        h, remainder = divmod(int(elapsed), 3600)
        m, s = divmod(remainder, 60)
        print(f"  Total scan time: {h}h {m}m {s}s")
    elif elapsed >= 60:
        m, s = divmod(int(elapsed), 60)
        print(f"  Total scan time: {m}m {s}s")
    else:
        print(f"  Total scan time: {elapsed:.1f}s")
    print(f"{'=' * 90}")


def print_dry_run_delete(all_results):
    candidates = [
        r for r in all_results
        if r.get("action", "").startswith("SAFE TO DELETE")
    ]

    print(f"\n{'=' * 90}")
    print("DRY-RUN DELETE PREVIEW")
    print("The following data views have 0 references and would be deleted in an auto-delete run.")
    print(f"Data views whose ID starts with '{PROTECTED_ID_PREFIX}' are excluded — they are never deleted.")
    print("Any marked (WAS DEFAULT) are the current space default; the cleanup tool")
    print("will reassign the space default to the KEEP candidate before deleting them.")
    print(f"{'=' * 90}")

    if not candidates:
        print("\n  ✅ No orphaned duplicates found — nothing to delete.")
        print(f"{'=' * 90}")
        return

    grouped = defaultdict(lambda: defaultdict(list))
    for c in candidates:
        grouped[c["deployment"]][c["space_name"]].append(c)

    total = 0
    default_reassigns = 0
    for deployment in sorted(grouped.keys()):
        spaces = grouped[deployment]
        print(f"\n  📦 {deployment.upper()}")
        for space_name in sorted(spaces.keys()):
            entries = spaces[space_name]
            print(f"    🔹 {space_name}")
            for entry in sorted(entries, key=lambda e: e.get("data_view_name") or ""):
                total += 1
                default_note = ""
                if entry.get("action") == "SAFE TO DELETE (WAS DEFAULT)":
                    default_note = "  ⚠ was DEFAULT — reassign to KEEP first"
                    default_reassigns += 1
                print(f"      DELETE  {entry['data_view_id']:45s}  (name: {entry['data_view_name']}){default_note}")
                dv_url = f"{entry['kibana_url']}/s/{entry['space_id']}/api/data_views/data_view/{entry['data_view_id']}"
                print(f"              → DELETE {dv_url}")

    print(f"\n{'─' * 90}")
    print(f"  Total data views that would be deleted: {total}")
    print(f"  Of those, current space defaults to reassign first: {default_reassigns}")
    print(f"  ⚠️  This is a PREVIEW only — no changes were made.")
    print(f"{'=' * 90}")


def print_top_offenders(all_results, top_n=15):
    if not all_results:
        return

    space_stats = defaultdict(lambda: {"groups": set(), "ids": 0, "safe_to_delete": 0})
    for r in all_results:
        key = (r["deployment"], r["space_name"])
        space_stats[key]["groups"].add(r["data_view_name"])
        space_stats[key]["ids"] += 1
        if r.get("action", "").startswith("SAFE TO DELETE"):
            space_stats[key]["safe_to_delete"] += 1

    ranked = sorted(space_stats.items(), key=lambda x: x[1]["ids"], reverse=True)

    print(f"\n{'=' * 90}")
    print(f"TOP OFFENDERS — Spaces with the most duplicate data views")
    print(f"{'=' * 90}")
    print(f"  {'#':<4} {'Deployment':<30} {'Space':<28} {'Groups':>7} {'IDs':>6} {'Deletable':>10}")
    print(f"  {'─' * 86}")

    for i, (key, stats) in enumerate(ranked[:top_n]):
        deployment, space_name = key
        groups = len(stats["groups"])
        ids = stats["ids"]
        deletable = stats["safe_to_delete"]
        print(f"  {i+1:<4} {deployment:<30} {space_name:<28} {groups:>7} {ids:>6} {deletable:>10}")

    if len(ranked) > top_n:
        print(f"  ... and {len(ranked) - top_n} more spaces with duplicates")
    print(f"{'=' * 90}")


def export_csv(all_results, output_file):
    if not all_results:
        print("No results to export.")
        return
    fieldnames = [
        "deployment", "space_id", "space_name",
        "data_view_name", "time_field", "data_view_title",
        "data_view_id", "reference_count", "duplicate_count",
        "is_default", "is_protected", "shared_with", "action"
    ]
    with open(output_file, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(all_results)
    print(f"\n📄 CSV report exported to: {output_file}")


def export_json(all_results, output_file):
    if not all_results:
        print("No results to export.")
        return
    with open(output_file, 'w') as f:
        json.dump(all_results, f, indent=2)
    print(f"\n📄 JSON report exported to: {output_file}")


# ==============================================================================
# LOGGING SETUP
# ==============================================================================

def setup_logging(verbose=False, log_file=None):
    log_level = logging.DEBUG if verbose else logging.INFO
    log_format = "%(asctime)s - %(levelname)s - %(message)s"
    handlers = [logging.StreamHandler(sys.stdout)]

    if log_file:
        if log_file == "auto":
            log_file = f"duplicate_dataviews_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        file_handler = logging.FileHandler(log_file, mode='w', encoding='utf-8')
        file_handler.setFormatter(logging.Formatter(log_format))
        handlers.append(file_handler)

    logging.basicConfig(level=log_level, format=log_format, handlers=handlers)
    if log_file:
        logging.info(f"Logging to file: {log_file}")


# ==============================================================================
# MAIN
# ==============================================================================

def main():
    parser = ArgumentParser(
        description='Find duplicate Kibana data views across one or more agency deployments.'
    )
    parser.add_argument(
        '--deployments', nargs='+', default=None,
        help='Deployment name(s) as listed in the config file. Omit, or pass "all", '
             'to use every deployment in the file. May also be set via the '
             'DEPLOYMENT_NAMES env var (comma- or space-separated).'
    )
    parser.add_argument(
        '--config', default=None,
        help=f'Path to the cluster config JSON (default: {DEFAULT_CONFIG_FILE} next to this script)'
    )
    parser.add_argument(
        '--verify-ssl', dest='verify_ssl', action='store_true', default=True,
        help='Verify Kibana SSL certificates (default: enabled)'
    )
    parser.add_argument(
        '--no-verify-ssl', dest='verify_ssl', action='store_false',
        help='Disable Kibana SSL certificate verification'
    )
    parser.add_argument(
        '--spaces', nargs='+', default=None,
        help='Specific space IDs or names to scan (default: scan all spaces)'
    )
    parser.add_argument(
        '--output', choices=['table', 'csv', 'json'], default='table',
        help='Output format (default: table)'
    )
    parser.add_argument(
        '--output-file', default=None,
        help='Output file path for csv/json (auto-generated if not specified)'
    )
    parser.add_argument(
        '--connectivity-check', action='store_true',
        help='Only test connectivity to the selected deployment(s), then exit'
    )
    parser.add_argument(
        '--workers', type=int, default=1,
        help='Concurrent workers for scanning multiple deployments (default: 1)'
    )
    parser.add_argument('--verbose', action='store_true', help='Enable debug logging')
    parser.add_argument('--dry-run-delete', action='store_true',
                        help='Preview which orphaned data views would be deleted')
    parser.add_argument('--top-offenders', action='store_true',
                        help='Show a ranking of spaces with the most duplicates')
    parser.add_argument('--log-file', nargs='?', const='auto', default=None,
                        help='Write logs to a file (default: auto-timestamped)')

    args = parser.parse_args()

    setup_logging(verbose=args.verbose, log_file=args.log_file)
    logging.info(describe_rules())

    # Resolve the list of deployment names: CLI flag first, then env var.
    deployment_names = args.deployments
    if not deployment_names:
        env_val = os.environ.get("DEPLOYMENT_NAMES", "").strip()
        if env_val:
            # Accept comma- or space-separated names from the env var.
            deployment_names = [n for n in env_val.replace(",", " ").split() if n]

    # No names given -> every deployment in the config file.
    logging.info(f"Deployments requested: {deployment_names or 'all'}")

    # Load each deployment from the config file. Unknown/unfilled entries are skipped.
    valid_clusters = resolve_deployments(
        deployment_names, config_path=args.config, verify_ssl=args.verify_ssl
    )
    if not valid_clusters:
        logging.error("No deployments could be resolved from the config file. Aborting.")
        sys.exit(3)

    # Connectivity check mode
    if args.connectivity_check:
        print("\n🔌 CONNECTIVITY CHECK")
        print("=" * 60)
        results = check_connectivity(valid_clusters)
        success = sum(1 for v in results.values() if v)
        total = len(results)
        print(f"\n  Result: {success}/{total} deployment(s) reachable")
        sys.exit(0 if success == total else 1)

    object_types = get_object_types()
    all_results = []
    cluster_results = {}

    print(f"\n🔍 Scanning {len(valid_clusters)} deployment(s) for duplicate data views...\n")
    start_time = time.time()

    import threading
    progress_bar = ProgressBar(total=len(valid_clusters), prefix="Deployments")
    progress_counter = [0]
    progress_lock = threading.Lock()
    progress_info = {"bar": progress_bar, "counter": progress_counter, "lock": progress_lock}

    failed_clusters = []
    interrupted = False

    try:
        if args.workers > 1 and len(valid_clusters) > 1:
            logging.info(f"Using {args.workers} concurrent workers")
            with ThreadPoolExecutor(max_workers=args.workers) as executor:
                futures = {
                    executor.submit(scan_cluster, name, cluster, object_types, progress_info, args.spaces): name
                    for name, cluster in valid_clusters.items()
                }
                for future in as_completed(futures):
                    cluster_name = futures[future]
                    try:
                        results = future.result()
                        all_results.extend(results)
                        cluster_results[cluster_name] = len(results)
                    except Exception as e:
                        logging.error(f"[{cluster_name}] Scan failed: {e}")
                        failed_clusters.append(cluster_name)
                        with progress_lock:
                            progress_counter[0] += 1
                            progress_bar.update(progress_counter[0], status=f"{cluster_name} — FAILED")
        else:
            for name, cluster in valid_clusters.items():
                try:
                    results = scan_cluster(name, cluster, object_types, progress_info, args.spaces)
                    all_results.extend(results)
                    cluster_results[name] = len(results)
                except Exception as e:
                    logging.error(f"[{name}] Scan failed: {e}")
                    failed_clusters.append(name)
                    with progress_lock:
                        progress_counter[0] += 1
                        progress_bar.update(progress_counter[0], status=f"{name} — FAILED")

    except KeyboardInterrupt:
        interrupted = True
        elapsed = time.time() - start_time
        sys.stdout.write("\n")
        sys.stdout.flush()
        print(f"\n{'!' * 90}")
        print(f"⚠️  INTERRUPTED — Scan stopped after {elapsed:.1f}s")
        print(f"   Completed {progress_counter[0]}/{len(valid_clusters)} deployments before interruption.")
        print(f"   Partial results ({len(all_results)} duplicate entries) will be printed below.")
        print(f"{'!' * 90}")

    elapsed = time.time() - start_time

    if not interrupted:
        progress_bar.finish(summary=f"{len(all_results)} duplicate entries found")

    completed_clusters = len(cluster_results)
    with_dups = sum(1 for c, count in cluster_results.items() if count > 0)
    clean = sum(1 for c, count in cluster_results.items() if count == 0)
    incomplete = len(valid_clusters) - completed_clusters - len(failed_clusters)
    scan_stats = {
        "total": len(valid_clusters),
        "clean": clean,
        "with_duplicates": with_dups,
        "failed": len(failed_clusters),
        "elapsed": elapsed,
    }
    if interrupted:
        scan_stats["interrupted"] = True
        scan_stats["incomplete"] = incomplete

    logging.info(f"Scan completed in {elapsed:.1f} seconds")

    label_results(all_results)

    if args.output in ('table', 'csv'):
        print_results(all_results, scan_stats=scan_stats)

    if args.output == 'csv':
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = args.output_file or f"duplicate_dataviews_{timestamp}.csv"
        export_csv(all_results, output_file)

    if args.output == 'json':
        print_results(all_results, scan_stats=scan_stats)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = args.output_file or f"duplicate_dataviews_{timestamp}.json"
        export_json(all_results, output_file)

    if args.dry_run_delete:
        print_dry_run_delete(all_results)

    if args.top_offenders:
        print_top_offenders(all_results)


if __name__ == "__main__":
    main()
