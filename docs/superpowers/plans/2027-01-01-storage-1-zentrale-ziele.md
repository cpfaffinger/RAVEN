# Storage step 1: central storage targets – implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One page "Speicherziele" holds every place RAVEN stores backups at; mirrors use a target from it instead of credentials of their own.

**Architecture:** `storage_targets` becomes the only table with connection, host key, quota and usage. `mirror_targets` keeps the job (strategy, options, schedule, outcome) and points to a target; the worker merges both into the record it already works with. Application backups move below `app-backups/` on every target, so they and a mirror can share one.

**Tech Stack:** Python 3.13, FastAPI, Jinja2, SQLite, rclone, rsync, unittest.

**Spec:** `docs/superpowers/specs/2027-01-01-storage-konzept-design.md`, step 1, plus its layout rule for application backups (moved up from step 2, see Review Focus 1).

## Global Constraints

- Replication behaves as before: same commands, same schedule, same alarms `MIRROR_<name>`.
- No host names, sizes or other details of our infrastructure in the repository; it is public.
- Migrations only add. The old columns of `mirror_targets` stay, unused, until step 2 is settled.
- Going back means code and database together: `portal.db.pre-<sha>`.
- UI text is German, code and commit messages are English.

## Review Focus

1. An application whose name starts with `backup_` on a target a mirror uses: the mirror must not delete it → layout `app-backups/` (Task 2).
2. A target a mirror fills with very many files: the re-index must not list them (Task 2).
3. A target whose login was changed to a password or whose folder is relative: the mirror fails with a sentence, not a traceback (Task 1).
4. A mirror and a storage target with the same name or the same address: one target, no failed start (Task 1).
5. A portal that does not come up after the migration: the old code must not run on the new database (Task 4).

---

### Task 1: Mirrors use a storage target

**Files:** modify `portal/core.py`, `portal/workers.py`, `portal/routes_mirrors.py`, `portal/templates/{forms,mirrors,mirror_detail}.html`, `tests/portal_harness.py`; test `tests/test_storage_targets.py` (new), `tests/test_mirror_run.py`, `tests/test_portal_routes.py`, `tests/test_subpages.py`.

**Produces:**
- column `mirror_targets.storage_target_id INTEGER REFERENCES storage_targets(id)`
- `core.adopt_mirror_targets(connection) -> None`, called by `init_db`; idempotent
- `workers.mirror_obstacle(storage) -> str`: why a target cannot hold a mirror, "" if it can (needs SFTP, key login, absolute folder, host key)
- `workers.load_mirror(connection, mirror_id) -> dict | None`, `workers.load_mirrors(connection) -> list[dict]`: the job plus `host, ssh_port, username, remote_path, private_key, host_key, bandwidth_mbytes, quota_bytes, used_bytes, used_checked_at, total_bytes, free_bytes, space_checked_at, storage_name, obstacle`

- [ ] Tests: a mirror of the former release is taken over with values, pin, quota, usage and `--bwlimit=8M` → `bandwidth_mbytes=8`; a second start changes nothing; same address → same target; same name → `<name> (Spiegel)`; an unreadable key does not stop the start; the bandwidth of the target applies unless the options name one; password login or relative folder ends the run with the obstacle as summary.
- [ ] Implement, adjust the harness (`add_mirror_target` creates both records), run the suite, commit.

### Task 2: Application backups below `app-backups/` on every target

**Files:** modify `portal/core.py`, `portal/storage.py`, `portal/storage_rclone.py`, `portal/application_inventory.py`; test `tests/test_applications.py`.

**Produces:**
- column `storage_targets.app_layout INTEGER NOT NULL DEFAULT 1`; rows that exist when it is added get 0
- `StorageAdapter.move_folder(source, destination)`, `StorageAdapter.usage() -> int`
- `application_inventory.place(slug, run_id="") -> str` = `app-backups/<slug>[/<run_id>]`
- `application_inventory.opened(target)`: context manager that settles the layout before anything else happens

- [ ] Tests: runs of the former layout are moved and stay `stored`; an interrupted move is completed; nothing is read or deleted while the move fails; the re-index lists only `app-backups`; foreign files still count as usage; a target no application uses is neither read on schedule nor reported to the checker; SFTP measures with `du` and falls back to rclone.
- [ ] Implement, run the suite, commit.

### Task 3: The page "Speicherziele"

**Files:** modify `portal/routes_storage.py`, `portal/routes_applications.py`, `portal/rendering.py`, templates, `README.md`, `portal/README.md`; create `portal/templates/storage.html`; test `tests/test_storage_targets.py`.

**Produces:** pages `/storage`, `/storage/new`, `/storage/{id}` with the former actions; `GET /applications/targets…` redirects there.

- [ ] Tests: the page lists the RAVEN server first and every target with who uses it; old addresses redirect; a target a mirror uses cannot be removed (409); a viewer gets 403; the navigation marks the page.
- [ ] Implement, look at the pages in a browser at desktop and phone width, run the suite, commit.

### Task 4: Going back takes the database along, then ship

**Files:** modify `deploy/remote-install.sh`; test `tests/test_deploy.py`.

- [ ] Test: if the new release does not become ready, the database of before is put back together with the code.
- [ ] Implement, run the suite, commit, push, deploy.
- [ ] Check on production: `/readyz`, every mirror taken over with pin, quota and usage, runs of the applications moved and `stored`, "Verbindung prüfen" on every target, one mirror run by hand, checker without a new problem.
