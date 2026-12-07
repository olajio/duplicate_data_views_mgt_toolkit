#!/usr/bin/env python3
"""
cluster_config.py — Loads Elasticsearch/Kibana deployment details from a local
JSON file (cluster_configs.json by default). Replaces the AWS Secrets Manager
lookup used in the original toolkit.

File format:
  {
    "deployments": [
      {
        "name": "omf-prod",
        "elasticsearch_url": "https://...:9243",
        "kibana_url": "https://...:9243",
        "api_key": "<base64 API key, as used in 'Authorization: ApiKey ...'>"
      }
    ]
  }

Entries whose values still start with REPLACE_ are treated as unfilled
placeholders and skipped with a clear message. The special deployment name
"all" selects every configured deployment.
"""

import json
import logging
import os

DEFAULT_CONFIG_FILE = "cluster_configs.json"
ALL_KEYWORD = "all"
PLACEHOLDER_PREFIX = "REPLACE"
REQUIRED_FIELDS = ("name", "kibana_url", "api_key")


def default_config_path():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), DEFAULT_CONFIG_FILE)


def _is_placeholder(value):
    return str(value or "").strip().upper().startswith(PLACEHOLDER_PREFIX)


def load_config_file(path=None):
    """Return {name: entry} for every deployment in the file (placeholders included)."""
    path = path or default_config_path()
    try:
        with open(path, "r") as f:
            data = json.load(f)
    except FileNotFoundError:
        raise RuntimeError(f"Config file not found: {path}")
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Config file {path} is not valid JSON: {e}")

    entries = data.get("deployments") if isinstance(data, dict) else data
    if not isinstance(entries, list):
        raise RuntimeError(f"{path}: expected a 'deployments' list.")

    result = {}
    for i, entry in enumerate(entries):
        missing = [k for k in REQUIRED_FIELDS if not entry.get(k)]
        if missing:
            raise RuntimeError(f"{path}: deployment #{i + 1} is missing {missing}.")
        name = entry["name"].strip()
        if name in result:
            raise RuntimeError(f"{path}: duplicate deployment name '{name}'.")
        result[name] = entry
    return result


def resolve_deployments(deployment_names=None, config_path=None, verify_ssl=True):
    """
    Return {name: {"deployment_name", "elasticsearch_url", "kibana_url",
    "api_key", "verify_ssl"}} for the requested names.

    deployment_names: list of names, or None/["all"] for every configured one.
    Unknown names and unfilled placeholders are logged and skipped.
    """
    configured = load_config_file(config_path)
    names = [n.strip() for n in (deployment_names or []) if n.strip()]
    if not names or any(n.lower() == ALL_KEYWORD for n in names):
        names = list(configured)

    resolved = {}
    for name in names:
        entry = configured.get(name)
        if entry is None:
            logging.error(f"[{name}] Skipping — not found in config file. "
                          f"Available: {list(configured)}")
            continue
        if any(_is_placeholder(entry.get(k)) for k in ("name", "kibana_url", "api_key")):
            logging.error(f"[{name}] Skipping — config still contains REPLACE_* placeholders.")
            continue
        resolved[name] = {
            "deployment_name": name,
            "elasticsearch_url": (entry.get("elasticsearch_url") or "").rstrip("/"),
            "kibana_url": entry["kibana_url"].rstrip("/"),
            "api_key": entry["api_key"],
            "verify_ssl": verify_ssl,
        }
    return resolved


def get_headers(api_key):
    """
    Standard Kibana auth headers.

    No Content-Type here on purpose: requests adds application/json itself
    when a call passes json=. Sending it on body-less GETs makes Kibana try
    to parse an empty JSON body and answer HTTP 400.
    """
    return {
        "kbn-xsrf": "true",
        "Authorization": f"ApiKey {api_key}",
    }
