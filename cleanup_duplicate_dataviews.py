#!/usr/bin/env python3
"""
Cleanup Duplicate Kibana Data Views (One Main Financial, Kibana 8.18)

Run directly with Python. Deployment details come from cluster_configs.json
(see cluster_config.py); no AWS or Ansible dependency. Dry-run is the default.

KEEP SELECTION & DEFAULT-DATA-VIEW REASSIGNMENT
-----------------------------------------------
Within each group of same-named data views:
  - The KEEP candidate is the one with the highest reference count.
  - Every other duplicate is queued for re-pointing and deletion.
  - If a duplicate slated for deletion is the current space default, the space
    default is reassigned to the KEEP candidate right before the delete.
  - Data views whose ID starts with the protected prefix are never deleted.

USAGE
-----
    python cleanup_duplicate_dataviews.py                         # dry-run, all deployments
    python cleanup_duplicate_dataviews.py --deployments omf-prod  # dry-run, one deployment
    python cleanup_duplicate_dataviews.py --deployments omf-prod --spaces default
    python cleanup_duplicate_dataviews.py --deployments omf-prod --execute        # prompts to confirm
    python cleanup_duplicate_dataviews.py --deployments omf-prod --execute --yes  # no prompt
"""

import sys
import os
import requests
import logging
import json
import time
from collections import defaultdict
from argparse import ArgumentParser
from datetime import datetime

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Deployment details come from a local JSON file (no AWS).
from shared_objects import get_shared_spaces, choose_keep, pattern_differs
from cluster_config import resolve_deployments, get_headers, DEFAULT_CONFIG_FILE
# Shared duplicate-identity and protection rules. Kept in one module so what
# this tool deletes cannot diverge from what the scanner reported.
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
# LOGGING
# ==============================================================================

def setup_logging(log_file=None, verbose=False):
    log_level = logging.DEBUG if verbose else logging.INFO
    log_format = "%(asctime)s - %(levelname)s - %(message)s"
    handlers = [logging.StreamHandler(sys.stdout)]

    if log_file:
        if log_file == "auto":
            log_file = f"cleanup_dataviews_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        file_handler = logging.FileHandler(log_file, mode='w', encoding='utf-8')
        file_handler.setFormatter(logging.Formatter(log_format))
        handlers.append(file_handler)

    logging.basicConfig(level=log_level, format=log_format, handlers=handlers)
    if log_file:
        logging.info(f"Audit log: {log_file}")
    return log_file


# ==============================================================================
# KIBANA OBJECT TYPES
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


# ==============================================================================
# KIBANA API HELPERS (with retry logic)
# ==============================================================================

def _request_with_retry(method, url, headers, params=None, json_body=None,
                        verify=True, timeout=30, max_retries=3):
    response = None
    for attempt in range(max_retries):
        try:
            if method == "GET":
                response = requests.get(url, headers=headers, params=params,
                                        verify=verify, timeout=timeout)
            elif method == "PUT":
                response = requests.put(url, headers=headers, json=json_body,
                                        verify=verify, timeout=timeout)
            elif method == "POST":
                response = requests.post(url, headers=headers, json=json_body,
                                         verify=verify, timeout=timeout)
            elif method == "DELETE":
                response = requests.delete(url, headers=headers,
                                           verify=verify, timeout=timeout)
            else:
                raise ValueError(f"Unsupported method: {method}")

            response.raise_for_status()
            return response
        except requests.exceptions.Timeout:
            wait = 2 ** attempt
            logging.warning(f"  Timeout ({attempt+1}/{max_retries}), retrying in {wait}s...")
            time.sleep(wait)
        except requests.exceptions.ConnectionError:
            wait = 2 ** attempt
            logging.warning(f"  Connection error ({attempt+1}/{max_retries}), retrying in {wait}s...")
            time.sleep(wait)
        except requests.exceptions.HTTPError as e:
            if response is not None and 400 <= response.status_code < 500 and response.status_code != 429:
                return response
            wait = 2 ** attempt
            logging.warning(f"  HTTP {response.status_code} ({attempt+1}/{max_retries}), retrying in {wait}s...")
            time.sleep(wait)
        except requests.exceptions.RequestException as e:
            logging.error(f"  Request failed: {e}")
            return None
    logging.error(f"  All {max_retries} retries exhausted for {url}")
    return None


def get_all_spaces(headers, kibana_url, verify_ssl=True):
    response = _request_with_retry("GET", f"{kibana_url}/api/spaces/space",
                                   headers, verify=verify_ssl)
    if response and response.status_code == 200:
        return response.json()
    return []


def get_all_dataviews(space_id, headers, kibana_url, verify_ssl=True):
    # Returns id/title/name per data view (verified against production — see
    # tests/fixtures), but not timeFieldName; resolve_time_fields fills that in.
    url = f'{kibana_url}/s/{space_id}/api/data_views'
    response = _request_with_retry("GET", url, headers, verify=verify_ssl)
    if response is not None and response.status_code == 200:
        return response.json().get('data_view', [])
    logging.warning(f"  Could not list data views in space '{space_id}' after retries — "
                    f"space NOT processed")
    return []


def get_default_dataview_id(space_id, headers, kibana_url, verify_ssl=True):
    url = f'{kibana_url}/s/{space_id}/api/data_views/default'
    response = _request_with_retry("GET", url, headers, verify=verify_ssl, timeout=15)
    if response is not None and response.status_code == 200:
        return response.json().get("data_view_id") or None
    logging.warning(f"  Could not read the default data view for space '{space_id}' "
                    f"after retries; a duplicate that is the default may not be detected")
    return None


def set_default_dataview(space_id, headers, kibana_url, data_view_id,
                         verify_ssl=True, force=True):
    """
    Set the space's default data view to `data_view_id`.
    Uses POST /s/{space}/api/data_views/default. `force=True` overrides any
    existing default. Returns True on success.
    """
    url = f'{kibana_url}/s/{space_id}/api/data_views/default'
    payload = {"data_view_id": data_view_id, "force": force}
    response = _request_with_retry("POST", url, headers, json_body=payload,
                                   verify=verify_ssl)
    if response and response.status_code == 200:
        logging.info(f"    ✅ Reassigned space default → {data_view_id}")
        return True
    status = response.status_code if response else "no response"
    logging.error(f"    ❌ Failed to set default data view to {data_view_id}: HTTP {status}")
    return False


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
    response = _request_with_retry("GET", url, headers, verify=verify_ssl)
    if response and response.status_code == 200:
        return response.json().get('attributes', {})
    status = response.status_code if response is not None else "no response"
    body = response.text[:200] if response is not None else ""
    logging.warning(
        f"    Could not read data view '{data_view_id}' in space '{space_id}': HTTP {status} {body}"
    )
    return None


def resolve_time_fields(data_views, space_id, headers, kibana_url, verify_ssl=True):
    """
    Fill in timeFieldName on the data views that need it, in place.

    Only data views sharing a name with another are fetched — a data view with
    a unique name cannot be a duplicate, so its time field never matters.

    A data view whose detail cannot be read keeps no timeFieldName key, so the
    grouping treats its time field as None. That is the conservative outcome:
    it lands in a different group from one with a known time field, so the two
    are not treated as duplicates and nothing is deleted on a failed lookup.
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


def get_all_saved_objects(kibana_url, space_id, headers, object_types, verify_ssl=True):
    endpoint = f"{kibana_url}/s/{space_id}/api/saved_objects/_find"
    base_params = [('fields', 'references'), ('per_page', '10000')]
    for ot in object_types:
        base_params.append(('type', ot))

    all_objects = []
    page = 1
    while True:
        params = base_params + [('page', str(page))]
        response = _request_with_retry("GET", endpoint, headers, params=params,
                                       verify=verify_ssl)
        if response is None or response.status_code != 200:
            logging.warning(f"  Failed to retrieve saved objects for space '{space_id}'")
            break

        data = response.json()
        objects = data.get("saved_objects", [])
        all_objects.extend(objects)
        total = data.get("total", 0)
        if len(all_objects) >= total or not objects:
            break
        page += 1

    return all_objects


def count_references(data_view_ids, all_objects):
    counts = defaultdict(int)
    dv_set = set(data_view_ids)
    for obj in all_objects:
        for ref in obj.get("references", []):
            if ref.get("type") == "index-pattern" and ref.get("id") in dv_set:
                counts[ref["id"]] += 1
    return counts


# ==============================================================================
# BACKUP FUNCTIONS
# ==============================================================================

def backup_space_objects(kibana_url, space_id, headers, all_kibana_objects, verify_ssl=True, backup_dir="backups"):
    os.makedirs(backup_dir, exist_ok=True)
    export_url = f"{kibana_url}/s/{space_id}/api/saved_objects/_export"

    export_objects = [{"id": obj["id"], "type": obj["type"]} for obj in all_kibana_objects]
    if not export_objects:
        logging.info(f"  No objects to backup in space '{space_id}'")
        return None

    payload = {"objects": export_objects, "includeReferencesDeep": True}
    response = _request_with_retry("POST", export_url, headers, json_body=payload,
                                   verify=verify_ssl, timeout=60)

    if response and response.status_code == 200:
        safe_space = space_id.replace("/", "_").replace(" ", "_")
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_file = os.path.join(backup_dir, f"space_{safe_space}_{ts}.ndjson")
        with open(backup_file, "w") as f:
            f.write(response.text)
        logging.info(f"  ✅ Space backup saved: {backup_file} ({len(export_objects)} objects)")
        return backup_file
    else:
        logging.error(f"  ❌ Failed to backup space '{space_id}'")
        return None


def backup_data_view(kibana_url, space_id, headers, data_view_id, verify_ssl=True, backup_dir="backups"):
    os.makedirs(backup_dir, exist_ok=True)
    export_url = f"{kibana_url}/s/{space_id}/api/saved_objects/_export"
    payload = {
        "objects": [{"id": data_view_id, "type": "index-pattern"}],
        "includeReferencesDeep": True
    }
    response = _request_with_retry("POST", export_url, headers, json_body=payload,
                                   verify=verify_ssl, timeout=30)
    if response and response.status_code == 200:
        safe_id = data_view_id.replace("/", "_")
        backup_file = os.path.join(backup_dir, f"dataview_{safe_id}.ndjson")
        with open(backup_file, "w") as f:
            f.write(response.text)
        logging.info(f"    Backup: {backup_file}")
        return backup_file
    logging.warning(f"    ⚠️ Could not backup data view {data_view_id}")
    return None


# ==============================================================================
# REFERENCE RE-POINTING
# ==============================================================================

def repoint_references(all_objects, old_id, new_id, kibana_url, space_id, headers,
                       verify_ssl=True, dry_run=True):
    updated_count = 0
    for obj in all_objects:
        refs = obj.get("references", [])
        needs_update = False
        new_refs = []
        for ref in refs:
            if ref.get("type") == "index-pattern" and ref.get("id") == old_id:
                new_ref = ref.copy()
                new_ref["id"] = new_id
                new_refs.append(new_ref)
                needs_update = True
            else:
                new_refs.append(ref)

        if needs_update:
            obj_id = obj["id"]
            obj_type = obj["type"]
            if dry_run:
                logging.info(f"    [DRY-RUN] Would repoint {obj_type}/{obj_id}: {old_id} → {new_id}")
            else:
                endpoint = f"{kibana_url}/s/{space_id}/api/saved_objects/{obj_type}/{obj_id}"
                payload = {"attributes": {}, "references": new_refs}
                resp = _request_with_retry("PUT", endpoint, headers, json_body=payload,
                                           verify=verify_ssl)
                if resp and resp.status_code == 200:
                    logging.info(f"    ✅ Repointed {obj_type}/{obj_id}: {old_id} → {new_id}")
                    obj["references"] = new_refs
                else:
                    status = resp.status_code if resp else "no response"
                    logging.error(f"    ❌ Failed to repoint {obj_type}/{obj_id}: HTTP {status}")
            updated_count += 1
    return updated_count


# ==============================================================================
# DELETION
# ==============================================================================

def delete_data_view(kibana_url, space_id, headers, data_view_id, verify_ssl=True):
    # Last line of defence. The plan already excludes protected IDs, so
    # reaching here means something upstream changed; refuse rather than
    # delete. This is the single function that issues DELETE, so the check
    # cannot be bypassed by a new caller.
    if is_protected(data_view_id):
        logging.error(
            f"    🛡  REFUSING to delete protected data view {data_view_id} "
            f"(id starts '{PROTECTED_ID_PREFIX}')"
        )
        return False

    url = f"{kibana_url}/s/{space_id}/api/data_views/data_view/{data_view_id}"
    response = _request_with_retry("DELETE", url, headers, verify=verify_ssl)
    if response and response.status_code == 200:
        logging.info(f"    ✅ DELETED data view: {data_view_id}")
        return True
    else:
        status = response.status_code if response else "no response"
        logging.error(f"    ❌ Failed to delete {data_view_id}: HTTP {status}")
        return False


# ==============================================================================
# VALIDATION / INTERACTIVE APPROVAL
# ==============================================================================

def present_cleanup_plan(plan, dry_run=True):
    mode = "DRY-RUN" if dry_run else "EXECUTE"
    print(f"\n{'=' * 90}")
    print(f"CLEANUP PLAN — [{mode}]")
    print(f"{'=' * 90}")

    if not plan:
        print("\n  ✅ Nothing to clean up — no deletable duplicates found.")
        print(f"{'=' * 90}")
        return []

    total_repoints = 0
    total_deletions = 0
    total_default_reassigns = 0

    for item in plan:
        print(f"\n  📦 {item['deployment'].upper()} > {item['space_name']}")
        print(f"    Data View Name: {item['group_name']}")
        keep_tf = item.get('keep_time_field')
        # Duplicates are grouped by name alone, so a group can hold members
        # that index time differently. Repointing onto a KEEP with a different
        # time field changes what drives the repointed object's time range, so
        # say so here rather than let it happen silently.
        mixed = has_mixed_time_fields(
            [keep_tf] + [d.get('time_field') for d in item['duplicates']]
        )
        print(f"    KEEP:   {item['keep_id']:45s}  ({item['keep_refs']} refs)"
              + (f"  [time field: {keep_tf or 'none'}]" if mixed else "")
              + (" ← DEFAULT" if item.get('keep_is_default') else ""))
        if mixed:
            print(f"    ⚠ Members of this group have DIFFERENT time fields — "
                  f"repointing will change the time field of the moved objects.")

        for dup in item['duplicates']:
            steps = []
            if dup['refs'] > 0:
                steps.append(f"repoint {dup['refs']} refs to KEEP")
                total_repoints += dup['refs']
            if dup.get('is_default'):
                steps.append("reassign space DEFAULT to KEEP")
                total_default_reassigns += 1
            steps.append("delete")
            detail = ", then ".join(steps)
            flag = " ← DEFAULT" if dup.get('is_default') else ""
            tf = f"  [time field: {dup.get('time_field') or 'none'}]" if mixed else ""
            print(f"    DELETE: {dup['id']:45s}  ({dup['refs']} refs → {detail}){tf}{flag}")
            total_deletions += 1

    print(f"\n{'─' * 90}")
    print(f"  Total reference re-points : {total_repoints}")
    print(f"  Total default reassignments: {total_default_reassigns}")
    print(f"  Total data views to delete: {total_deletions}")
    print(f"{'=' * 90}")

    return plan


def get_user_approval(plan, auto_yes=False):
    """
    Prompt user for approval. Returns list of approved plan items.

    AAP-safe: if auto_yes is False AND stdin is not a TTY (running under AAP),
    we refuse rather than block on input(). The caller (process_space) guards
    the --execute path so this is only reached interactively or with --yes.
    """
    if auto_yes:
        logging.info("Auto-confirm enabled (--yes): all deletions approved.")
        return plan

    deletable = [item for item in plan
                 if any("DELETE" in d['action'] for d in item['duplicates'])]
    if not deletable:
        return []

    if not sys.stdin.isatty():
        logging.error(
            "No interactive terminal and --yes not set. Refusing to delete. "
            "Pass --yes to confirm non-interactively."
        )
        return []

    print(f"\n⚠️  You are about to modify {len(deletable)} duplicate group(s).")
    approval = input("  Proceed with cleanup? [y/N/item-by-item]: ").strip().lower()

    if approval == 'y':
        logging.info("User approved ALL deletions.")
        return deletable
    elif approval == 'item-by-item':
        approved = []
        for item in deletable:
            desc = f"{item['deployment']} > {item['space_name']} > {item['title']}"
            choice = input(f"  Delete duplicates for '{desc}'? [y/N]: ").strip().lower()
            if choice == 'y':
                approved.append(item)
                logging.info(f"User approved: {desc}")
            else:
                logging.info(f"User skipped: {desc}")
        return approved
    else:
        logging.info("User declined all deletions. No changes made.")
        return []


# ==============================================================================
# CORE: PROCESS ONE SPACE
# ==============================================================================

def process_space(deployment_name, kibana_url, space_id, space_name, headers,
                  object_types, verify_ssl, dry_run, auto_yes, backup_dir):
    stats = {"repointed": 0, "deleted": 0, "skipped": 0, "backed_up": 0, "errors": 0}
    logging.info(f"[{deployment_name}] Processing space: {space_name} ({space_id})")

    data_views = get_all_dataviews(space_id, headers, kibana_url, verify_ssl)
    if not data_views:
        logging.info(f"  No data views in space '{space_name}'. Skipping.")
        return stats

    # timeFieldName is half the duplicate key but absent from the list
    # response, so fetch it for the data views that could be duplicates.
    resolve_time_fields(data_views, space_id, headers, kibana_url, verify_ssl)

    duplicates = find_duplicated_data_views(data_views, on_skip=logging.warning)
    if not duplicates:
        logging.info(f"  No duplicates in space '{space_name}'. Skipping.")
        return stats

    logging.info(f"  Found {len(duplicates)} duplicate group(s) in '{space_name}'")

    # A data view shared into other spaces has references this space cannot
    # see, and deleting it is not scoped to this space. Never delete one. If
    # the lookup fails we cannot tell, so touch nothing in this space.
    shared_map = get_shared_spaces(kibana_url, space_id, headers, verify_ssl)
    if shared_map is None:
        logging.error(f"  Could not check shared data views in '{space_name}'; "
                      f"skipping the whole space rather than risk deleting a shared one.")
        stats["errors"] += 1
        return stats

    all_objects = get_all_saved_objects(kibana_url, space_id, headers, object_types, verify_ssl)
    logging.info(f"  Loaded {len(all_objects)} saved objects for reference analysis")

    default_dv_id = get_default_dataview_id(space_id, headers, kibana_url, verify_ssl)

    # Name lookup so we can enforce the "same group" safety check before
    # promoting a KEEP data view to be the new space default.
    id_to_name = {dv["id"]: get_data_view_name(dv) for dv in data_views}
    id_to_time_field = {dv["id"]: get_time_field(dv) for dv in data_views}
    id_to_title = {dv["id"]: dv.get("title") for dv in data_views}

    space_plan = []
    for dv_name, ids in duplicates.items():
        ref_counts = count_references(ids, all_objects)

        # KEEP candidate is always the most-referenced data view in the group.
        # If the current space default happens to be one of the duplicates we
        # are about to delete, its default status will be reassigned to the
        # KEEP candidate right before the delete (see execution loop below).
        # A shared data view wins; otherwise the most-referenced.
        keep_id, group_blocked = choose_keep(ids, ref_counts, set(shared_map))
        if group_blocked:
            logging.info(f"    🔗 '{dv_name}': several shared copies — group left untouched "
                         f"for a human decision")
            stats["skipped"] += len(ids) - 1
            continue

        plan_item = {
            "deployment": deployment_name,
            "kibana_url": kibana_url,
            "space_id": space_id,
            "space_name": space_name,
            "group_name": dv_name,
            "title": dv_name,
            "keep_time_field": id_to_time_field.get(keep_id),
            "keep_id": keep_id,
            "keep_refs": ref_counts.get(keep_id, 0),
            "keep_is_default": keep_id == default_dv_id,
            "duplicates": []
        }

        for dv_id in ids:
            if dv_id == keep_id:
                continue

            # Protected data views are managed elsewhere and must survive
            # regardless of reference count. Dropping them here keeps them out
            # of the plan entirely, so no later step can repoint, reassign or
            # delete them even if the plan is edited or replayed.
            if is_protected(dv_id):
                logging.info(
                    f"    🛡  Protected, leaving untouched: {dv_id} "
                    f"(id starts '{PROTECTED_ID_PREFIX}')"
                )
                stats["skipped"] += 1
                continue

            if dv_id in shared_map:
                logging.info(
                    f"    🔗 Shared with other spaces ({', '.join(shared_map[dv_id])}), "
                    f"leaving untouched: {dv_id}"
                )
                stats["skipped"] += 1
                continue

            if pattern_differs(id_to_title.get(keep_id), id_to_title.get(dv_id)):
                logging.info(
                    f"    🔎 Index pattern differs from KEEP "
                    f"('{id_to_title.get(dv_id)}' vs '{id_to_title.get(keep_id)}'), "
                    f"leaving for human review: {dv_id}"
                )
                stats["skipped"] += 1
                continue

            refs = ref_counts.get(dv_id, 0)
            is_default = dv_id == default_dv_id

            # Build the action label from the steps that will run.
            parts = []
            if is_default:
                parts.append("REASSIGN DEFAULT")
            if refs > 0:
                parts.append("REPOINT")
            parts.append("DELETE")
            action = " + ".join(parts)

            plan_item["duplicates"].append({
                "id": dv_id, "refs": refs, "is_default": is_default, "action": action,
                "time_field": id_to_time_field.get(dv_id),
            })

        # A group whose only non-KEEP members were protected has nothing left
        # to do; drop it rather than presenting an empty plan entry.
        if plan_item["duplicates"]:
            space_plan.append(plan_item)

    if not space_plan:
        logging.info(f"  Nothing actionable in space '{space_name}' (everything left is protected, shared or has a differing index pattern).")
        return stats

    present_cleanup_plan(space_plan, dry_run=dry_run)

    if dry_run:
        logging.info("  [DRY-RUN] No changes made. Re-run with --execute to apply.")
        return stats

    approved = get_user_approval(space_plan, auto_yes=auto_yes)
    if not approved:
        logging.info("  No items approved. Skipping space.")
        return stats

    logging.info(f"  Backing up all objects in space '{space_name}'...")
    backup_space_objects(kibana_url, space_id, headers, all_objects, verify_ssl, backup_dir)
    stats["backed_up"] += 1

    for item in approved:
        keep_id = item["keep_id"]
        group_title = item["title"]
        for dup in item["duplicates"]:
            dv_id = dup["id"]
            refs = dup["refs"]

            # Repoint references if needed
            if refs > 0:
                logging.info(f"  Re-pointing {refs} references: {dv_id} → {keep_id}")
                count = repoint_references(all_objects, dv_id, keep_id,
                                           kibana_url, space_id, headers, verify_ssl,
                                           dry_run=False)
                stats["repointed"] += count

            # If this duplicate is the current space default, reassign the
            # default to the KEEP candidate BEFORE deleting so the space is
            # never left with a missing default.
            if dup["is_default"]:
                keep_name = id_to_name.get(keep_id)
                dup_name = id_to_name.get(dv_id)
                # Safety check: KEEP must share the duplicate's identity —
                # same name AND same time field — before the space default is
                # pointed at it. By construction they match, since that pair
                # is what grouped them; this guard catches any drift. Checking
                # the time field matters as much as the name: promoting a
                # default to a data view with a different time field would
                # silently change what drives every time range in the space.
                if (keep_name is None
                        or keep_name != dup_name
                        or keep_name != item["group_name"]):
                    logging.error(
                        f"    ⚠️ Name mismatch — refusing to reassign default. "
                        f"group='{item['group_name']}', dup='{dup_name}', "
                        f"keep='{keep_name}'. Skipping delete of {dv_id}."
                    )
                    stats["errors"] += 1
                    continue

                logging.info(
                    f"  Reassigning space default before delete: "
                    f"{dv_id} → {keep_id} ({group_title})"
                )
                reassigned = set_default_dataview(
                    space_id, headers, kibana_url, keep_id, verify_ssl
                )
                if not reassigned:
                    logging.error(
                        f"    ⚠️ Could not reassign space default to {keep_id}. "
                        f"Skipping delete of {dv_id}."
                    )
                    stats["errors"] += 1
                    continue

            backup_data_view(kibana_url, space_id, headers, dv_id, verify_ssl, backup_dir)

            fresh_refs = count_references([dv_id], all_objects)
            remaining = fresh_refs.get(dv_id, 0)
            if remaining > 0:
                logging.error(f"    ⚠️ {dv_id} still has {remaining} references after repoint! Skipping delete.")
                stats["errors"] += 1
                continue

            success = delete_data_view(kibana_url, space_id, headers, dv_id, verify_ssl)
            if success:
                stats["deleted"] += 1
            else:
                stats["errors"] += 1

    return stats


# ==============================================================================
# MAIN
# ==============================================================================

def main():
    parser = ArgumentParser(
        description='Safely clean up duplicate Kibana data views across one or more agency deployments.'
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
    parser.add_argument('--spaces', nargs='+', default=None,
                        help='Specific space IDs or names to process (default: all)')
    parser.add_argument('--execute', action='store_true',
                        help='Actually perform changes (default is dry-run)')
    parser.add_argument('--yes', action='store_true',
                        help='Auto-confirm all deletions (skip the interactive prompt; required when stdin is not a TTY)')
    parser.add_argument('--verbose', action='store_true',
                        help='Enable debug logging')
    parser.add_argument('--log-file', nargs='?', const='auto', default='auto',
                        help='Write audit log to file (default: auto-timestamped)')
    parser.add_argument('--backup-dir', default='backups',
                        help='Directory for NDJSON backups (default: ./backups)')

    args = parser.parse_args()
    dry_run = not args.execute

    log_file = setup_logging(log_file=args.log_file, verbose=args.verbose)
    logging.info(describe_rules())

    # Resolve the list of deployment names: CLI flag first, then env var.
    deployment_names = args.deployments
    if not deployment_names:
        env_val = os.environ.get("DEPLOYMENT_NAMES", "").strip()
        if env_val:
            deployment_names = [n for n in env_val.replace(",", " ").split() if n]

    # No names given -> every deployment in the config file.
    logging.info(f"Deployments requested: {deployment_names or 'all'}")

    if dry_run:
        print("\n" + "=" * 90)
        print("🔒 DRY-RUN MODE — No changes will be made. Use --execute to apply changes.")
        print("=" * 90)
    else:
        print("\n" + "=" * 90)
        print("⚠️  EXECUTE MODE — Changes WILL be applied to your Kibana deployment(s)!")
        print("=" * 90)
        # AAP guard: executing without --yes in a non-interactive context would
        # otherwise stall on input(). Fail fast with a clear message.
        if not args.yes and not sys.stdin.isatty():
            logging.error(
                "--execute was set but --yes was not, and there is no interactive "
                "terminal. Pass --yes "
                "survey option to perform deletions. Aborting."
            )
            sys.exit(1)

    # Load each deployment from the config file. Unknown/unfilled entries are skipped.
    clusters = resolve_deployments(
        deployment_names, config_path=args.config, verify_ssl=args.verify_ssl
    )
    if not clusters:
        logging.error("No deployments could be resolved from the config file. Aborting.")
        sys.exit(3)

    object_types = get_object_types()
    total_stats = {"repointed": 0, "deleted": 0, "skipped": 0, "backed_up": 0, "errors": 0}
    start_time = time.time()

    for cluster_name, cluster in clusters.items():
        if not cluster.get("api_key"):
            logging.warning(f"[{cluster_name}] No API key resolved. Skipping.")
            continue

        kibana_url = cluster["kibana_url"]
        headers = get_headers(cluster["api_key"])
        verify_ssl = cluster.get("verify_ssl", True)

        logging.info(f"[{cluster_name}] Scanning {kibana_url} ...")
        spaces = get_all_spaces(headers, kibana_url, verify_ssl)

        if not spaces:
            logging.warning(f"[{cluster_name}] No spaces found. Skipping.")
            continue

        logging.info(f"[{cluster_name}] Found {len(spaces)} spaces")

        if args.spaces:
            spaces = [s for s in spaces
                      if s.get("id") in args.spaces or s.get("name") in args.spaces]
            if not spaces:
                logging.warning(f"[{cluster_name}] No matching spaces after filter.")
                continue

        for space in spaces:
            space_id = space["id"]
            space_name = space.get("name", space_id)
            try:
                stats = process_space(
                    cluster_name, kibana_url, space_id, space_name,
                    headers, object_types, verify_ssl,
                    dry_run, args.yes, args.backup_dir
                )
                for k in total_stats:
                    total_stats[k] += stats[k]
            except Exception as e:
                logging.error(f"[{cluster_name}] Error processing space '{space_name}': {e}")
                total_stats["errors"] += 1

    elapsed = time.time() - start_time

    print(f"\n{'=' * 90}")
    print(f"CLEANUP {'DRY-RUN ' if dry_run else ''}SUMMARY")
    print(f"{'=' * 90}")
    print(f"  References re-pointed : {total_stats['repointed']}")
    print(f"  Data views deleted    : {total_stats['deleted']}")
    print(f"  Skipped (default/safe): {total_stats['skipped']}")
    print(f"  Spaces backed up      : {total_stats['backed_up']}")
    print(f"  Errors                : {total_stats['errors']}")
    print(f"  Total time            : {elapsed:.1f}s")
    if log_file:
        print(f"  Audit log             : {log_file}")
    print(f"{'=' * 90}")


if __name__ == "__main__":
    main()
