# Storage step 2: storage in the policy

**Goal:** Every server policy names its copies, one inventory knows all backups, the mirrors are gone.

**Spec:** `docs/superpowers/specs/2027-01-01-storage-konzept-design.md`, step 2. Step 1 is live.

**Execution:** native, in order, one deployment at the end: the tasks are not usable alone.

## Decisions

- Main target of a server stays the RAVEN server until step 4; the page says so.
- Table `backup_policy_copies(id, policy_id, target_id, every_hours, keep, keep_days, keep_minimum, next_run_at,
  last_status, last_run_at, last_success_at, last_message)`, unique per policy and target. `application_policy_copies`
  gets the same four settings. Two tables instead of one `policy_storage`, so both keep real foreign keys.
- `every_hours` 0 = after every backup. `keep` = `latest`, `same` or `days`.
- rsync options, strategy and retention of the mirrors are gone. `--bwlimit` is at the target since step 1, everything
  else follows from rhythm and keep.
- `storage_jobs` takes over `mirror_runs` with their ids, and points to the target, so the history outlives a copy.
- One job per target covers every copy that is due there, in one rsync. A job per policy would connect, measure and
  list several times for nothing, and the load would differ from today.
- `application_backups` becomes `backups` with `kind` `application` or `server`; `slug` of a server is its account.
- Pausing belongs to the target (`storage_targets.paused`) and holds all copies there, of servers and applications.
  One button holds all targets, for a restore.
- A copy only ever touches the accounts of the servers with its policy. What a removed server left at a target stays,
  is shown there and can be deleted by hand. Before, a mirror deleted it by itself.
- A server without a policy or outside the portal is not copied any more; the rehearsal names them.

## Tasks

1. **Model and worker.** `core.py`: schema, `mirrors_to_copies()` (adopt, convert, drop `mirror_*`), rename of
   `application_backups`. `mirror.py`: `complete_runs`, `copy_filters(selection, extra)`, `seed_command` for several runs,
   `runs_command`/`parse_runs`, `remove_runs_command`. New `copies.py` with the worker from `workers.py`:
   `index_local()`, `index_target(target, after_copy)`, `wanted_runs`, `enqueue_due`, `claim`, `execute`, `copy_loop`,
   `checker_copy_states`.
   Tests: migration (every mirror becomes one copy per policy with its schedule and history, no transfer is due
   earlier, second start changes nothing), selection per `keep`, real rsync (foreign accounts and other policies stay,
   old runs go only after the new ones arrived), all protection rules of the mirrors, rhythm 0 copies only what lacks.
2. **Pages.** `routes_copies.py` for both kinds of policies, tab "Ablage", jobs at `/storage/jobs/<id>`, servers and
   copies at the target, pause, redirects from `/mirrors`. `routes_mirrors.py` and its templates go.
3. **Applications.** Rhythm and keep in `copy_onward` and `expired_backups`; warning if only one place exists.
4. **Ship.** README, manual. Rehearsal on production before the deployment: convert a copy of the database, read the
   three targets, compare with the RAVEN server, `rsync --dry-run` of every copy. It may neither transfer runs that are
   there nor delete anything but older runs. Then deploy, first run by hand, check again.

## Review focus

- A policy changes while its copy runs. The run uses what it read at the start; the next one corrects it.
- A server moves to another policy: the old copy of its runs stays where it is, no other copy deletes it.
- Two policies copy to the same target: neither touches the accounts of the other.
- The home of a server is empty or not mounted: nothing is deleted at any copy.
- A target answers with an empty list: nothing local follows from that.
