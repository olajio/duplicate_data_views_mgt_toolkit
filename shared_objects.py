"""
Data views shared into more than one Kibana space.

A shared data view is one saved object visible in several spaces. Two things
make it unsafe to treat like an ordinary duplicate:

  * Reference counts are taken from a single space, so dashboards and
    visualizations in the OTHER spaces that use it are not counted. "0 refs"
    can be wrong.
  * Deleting it is not scoped to the space being cleaned.

So both tools treat a shared data view that is not the KEEP as review-only and
never delete it.
"""

import logging
import time

import requests


def get_shared_spaces(kibana_url, space_id, headers, verify_ssl=True, max_retries=3):
    """
    Map data view id -> the OTHER spaces it is shared with, for data views that
    are shared. Unshared data views are absent from the result.

    Returns None if the lookup failed after retries, so callers can refuse to
    delete rather than assume nothing is shared. A namespace of "*" means
    shared with every space.
    """
    url = f"{kibana_url}/s/{space_id}/api/saved_objects/_find"
    params = [("type", "index-pattern"), ("fields", "title"), ("per_page", "10000")]

    for attempt in range(max_retries):
        try:
            response = requests.get(url, headers=headers, params=params,
                                    verify=verify_ssl, timeout=30)
            if response.status_code == 200:
                shared = {}
                for obj in response.json().get("saved_objects", []):
                    namespaces = obj.get("namespaces") or []
                    others = [ns for ns in namespaces if ns != space_id]
                    if others:
                        shared[obj["id"]] = others
                return shared
            if 400 <= response.status_code < 500 and response.status_code != 429:
                logging.warning(f"    Shared-space lookup failed in '{space_id}': "
                                f"HTTP {response.status_code} {response.text[:200]}")
                return None
        except requests.exceptions.RequestException as e:
            logging.warning(f"    Shared-space lookup error in '{space_id}' "
                            f"(attempt {attempt + 1}/{max_retries}): {e}")
        time.sleep(2 ** attempt)
    return None
