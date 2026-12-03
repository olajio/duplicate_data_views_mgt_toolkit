#!/usr/bin/env python3
"""
dataview_rules.py — Rules deciding which data views count as duplicates and
which may never be deleted.

Imported by BOTH:
  - find_duplicate_dataviews.py   (reports what cleanup would do)
  - cleanup_duplicate_dataviews.py (actually does it)

These rules live in one module on purpose. The scanner's report is the basis
on which an operator approves a cleanup run, so if the two scripts disagreed
about what a duplicate is — or about what is protected — the scanner could
greenlight a data view that cleanup then deletes under different rules.

WHAT COUNTS AS A DUPLICATE
--------------------------
Two data views are duplicates when their NAME matches. That is the whole rule.

Name rather than title, because the title is the index pattern and several
genuinely distinct data views can legitimately share one. The name is what
an operator sees in Kibana and what they mean by "there are two of these".

The TIME FIELD does not take part. Data views sharing a name are duplicates
whether their time fields agree, differ, or are missing on one side:

  name="Logs"  timeFieldName="@timestamp"  ┐
  name="Logs"  timeFieldName="@timestamp"  │ all four are duplicates
  name="Logs"  timeFieldName="event.end"   │ of each other
  name="Logs"  timeFieldName=None          ┘

The time field is still read and reported, because it is worth seeing before
approving a cleanup: repointing a saved object onto a KEEP with a different
time field changes which field drives that object's time range. The scanner
flags a group whose members disagree so that difference is visible rather
than silent — but it no longer splits the group.

WHAT IS PROTECTED
-----------------
A data view whose ID starts with PROTECTED_ID_PREFIX is never deleted, never
repointed away from, and never has its space default moved off it. It may
still appear in a report so the operator can see it, but it is labelled
PROTECTED and cleanup skips it.
"""

from collections import defaultdict


# ==============================================================================
# VERSION
# ==============================================================================
# Printed at the start of every run by both scripts. A run that grouped by
# title and a run that grouped by name both print "ALL CLEAR" on a clean
# deployment, so without this line the job output cannot show which code ran.
# Bump it whenever the rules in this module change.
RULES_VERSION = "2026-10-06"


def describe_rules():
    return (
        f"Duplicate rule: same data view NAME (title ignored) | "
        f"never deleted: ids starting '{PROTECTED_ID_PREFIX}' | "
        f"rules version {RULES_VERSION}"
    )


# ==============================================================================
# PROTECTION
# ==============================================================================
# Data view IDs beginning with this prefix are managed elsewhere and must
# survive cleanup regardless of how few references they carry.
#   e.g. "cdm-cdm_vdp_trending"
PROTECTED_ID_PREFIX = "cdm-cdm"


def is_protected(data_view_id):
    """True when this data view ID must never be deleted."""
    return str(data_view_id or "").startswith(PROTECTED_ID_PREFIX)


# ==============================================================================
# IDENTITY
# ==============================================================================

def get_data_view_name(dv):
    """
    The name duplicates are grouped by.

    Kibana only gained a separate `name` field in later versions; data views
    created before that (or through older APIs) carry just a title. Falling
    back to the title keeps those groupable instead of dropping them, and
    matches what Kibana itself displays when a data view has no name.
    """
    return dv.get("name") or dv.get("title")


def get_time_field(dv):
    """
    The data view's time field, or None when it has none.

    None is a meaningful value here, not missing data: a data view with no
    time field is genuinely not interchangeable with one that has it.
    """
    return dv.get("timeFieldName") or None


def ids_needing_time_field(data_views):
    """
    IDs whose time field must be fetched individually.

    Kibana's data view LIST endpoint does not return timeFieldName, so it has
    to come from the per-data-view detail endpoint. The time field no longer
    decides grouping, but it is still reported: a KEEP with a different time
    field from the duplicate being repointed onto it changes what drives that
    object's time range, and an operator should see that before approving.

    Only data views sharing a name with another are fetched — one with a
    unique name is not a duplicate of anything, so nothing is ever repointed
    onto or off it and its time field does not matter.

    Returns an empty list when the list response already carried the field
    (newer Kibana), so a version that does include it costs nothing extra.
    """
    by_name = defaultdict(list)
    for dv in data_views:
        name = get_data_view_name(dv)
        if name:
            by_name[name].append(dv)

    needed = []
    for name, dvs in by_name.items():
        if len(dvs) < 2:
            continue
        for dv in dvs:
            if "timeFieldName" not in dv:
                needed.append(dv["id"])
    return needed


# ==============================================================================
# GROUPING
# ==============================================================================

def find_duplicated_data_views(data_views, on_skip=None):
    """
    Group data views into duplicate sets by name.

    Args:
        data_views: list of data view dicts, each carrying `id` and a name or
                    title.
        on_skip:    optional callable(message) used to report a data view that
                    could not be grouped. Each script passes its own logger.

    Returns:
        dict keyed by name -> [data view ids], containing only the names with
        more than one ID. A data view whose name is unique is not a duplicate
        of anything and never appears.
    """
    buckets = defaultdict(list)
    for dv in data_views:
        name = get_data_view_name(dv)
        if not name:
            if on_skip:
                on_skip(
                    f"    Skipping data view '{dv.get('id', 'unknown')}' — "
                    f"has neither a name nor a title"
                )
            continue
        buckets[name].append(dv["id"])

    return {name: ids for name, ids in buckets.items() if len(ids) > 1}


def has_mixed_time_fields(time_fields):
    """
    True when a duplicate group's members do not all share one time field.

    Grouping ignores the time field, so a group can hold members that index
    time differently. Repointing across that boundary changes which field
    drives the repointed object's time range, so the report calls it out.
    """
    return len({tf for tf in time_fields}) > 1
