# Duplicate Data Views Toolkit — One Main Financial (Kibana 8.18)

Finds and cleans up duplicate Kibana data views. Run directly with Python; no AWS or Ansible.

**Duplicate rule:** two data views in the same space are duplicates when their **name** matches
(time field is reported but ignored; IDs starting with `cdm-cdm` are protected and never deleted).
Rules live in `dataview_rules.py`, shared by both scripts.

## Setup
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```
Fill in `cluster_configs.json` (name, Elasticsearch URL, Kibana URL, API key per deployment).
Entries still containing `REPLACE_*` are skipped. After filling it in, avoid committing secrets:
```bash
git update-index --skip-worktree cluster_configs.json
```
The API key needs Kibana access to data views, saved objects, and spaces (and write access for cleanup).

## Usage
```bash
python find_duplicate_dataviews.py --connectivity-check
python find_duplicate_dataviews.py --deployments <name> --dry-run-delete --output csv
python cleanup_duplicate_dataviews.py --deployments <name>                  # dry-run (default)
python cleanup_duplicate_dataviews.py --deployments <name> --execute        # prompts to confirm
```
Omit `--deployments` (or pass `all`) to use every deployment in the config. Other flags: `--spaces`,
`--config`, `--no-verify-ssl`, `--verbose`, `--backup-dir`. Cleanup writes NDJSON backups before deleting.

## What gets kept, deleted, or left for review

A duplicate is the same data view **name** within a space.

- **KEEP**: a data view shared into other spaces if there is one, otherwise the most-referenced.
- **SAFE TO DELETE / repointed then deleted**: unshared copies with the same name *and* the same index pattern as the KEEP.
- **REVIEW (SHARED)**, **REVIEW (SHARED GROUP)**: a shared copy is never deleted. A group with several shared copies is left untouched.
- **REVIEW (PATTERN DIFFERS)**: same name, different index pattern. Not deleted automatically; a human decides.
- IDs starting `cdm-cdm` are protected and never deleted.

Reference counts are per space, which is why shared data views are never treated as safe to delete.

## Tests
```bash
python -m pytest tests
```
