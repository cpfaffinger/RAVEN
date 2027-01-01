#!/usr/bin/env bash
# Runs on the portal server; started by deploy/deploy.sh from a staged copy.
set -euo pipefail
umask 077

stage="$1"
sha="$2"
fqdn="$3"
portal_port="$4"
version="$5"
build="$6"
app=/opt/raven
database=/var/lib/backup-portal/portal.db
backups="$app/.deploy-backups"
unit=/etc/systemd/system/raven.service
keep=5

die() { echo "deploy: $*" >&2; exit 1; }

active_runs() {
    "$app/venv/bin/python" - "$database" <<'PY'
import sqlite3
import sys

connection = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
queries = [
    "SELECT COUNT(*) FROM checker_runs WHERE status='running'",
    "SELECT COUNT(*) FROM policy_cleanup_runs WHERE status='running'",
    # A backup started on the host itself has no command, only the start its agent reported.
    "SELECT COUNT(*) FROM clients c WHERE c.last_event='started' OR EXISTS "
    "(SELECT 1 FROM backup_commands b WHERE b.client_id=c.id AND b.status IN ('claimed','running'))",
]
# The table only arrives with the release that brings the snapshots.
if "snapshot_runs" in tables:
    queries.append("SELECT COUNT(*) FROM snapshot_runs WHERE status='running'")
if "application_runs" in tables:
    queries.append("SELECT COUNT(*) FROM application_runs WHERE status IN ('claimed','running')")
# The release before this one keeps the same in tables of other names.
for table, condition in (
    ("mirror_runs", "status='running'"), ("storage_jobs", "status='running'"),
    ("application_backups", "transfer_status='running'"), ("backups", "transfer_status='running'"),
):
    if table in tables:
        queries.append(f"SELECT COUNT(*) FROM {table} WHERE {condition}")
print(sum(connection.execute(query).fetchone()[0] for query in queries))
PY
}

# Overwrites the second database with the first, whatever either has in its write-ahead log.
copy_database() {
    "$app/venv/bin/python" - "$1" "$2" <<'PY'
import sqlite3
import sys

source, target = sqlite3.connect(sys.argv[1]), sqlite3.connect(sys.argv[2])
source.backup(target)
target.close()
PY
}

ready() {
    curl -fsSk -o /dev/null --max-time 5 \
        --resolve "$fqdn:$portal_port:127.0.0.1" "https://$fqdn:$portal_port/readyz"
}

wait_ready() {
    for _ in $(seq 1 30); do
        ready 2>/dev/null && return 0
        sleep 1
    done
    return 1
}

install_tree() {
    local source="$1"
    install -o root -g root -m 0644 "$source"/portal/*.py "$app/"
    install -o root -g root -m 0755 "$source/portal/acme_dns_hook.py" "$source/portal/acme_manager.py" "$app/"
    install -o root -g root -m 0644 "$source/portal/requirements.txt" "$app/requirements.txt"
    install -o root -g root -m 0644 "$source/portal/assets/bootstrap_agent.py" "$app/assets/bootstrap_agent.py"
    install -o root -g root -m 0644 "$source/backupscript/backup_job.py" "$app/assets/backup_job.py"
    install -o root -g root -m 0644 "$source/backup_check.py" "$app/checker/backup_check.py"
    if [ -f "$source/portal/build.json" ]; then
        install -o root -g root -m 0644 "$source/portal/build.json" "$app/build.json"
    fi
    rm -rf "$app/templates" "$app/static"
    cp -a "$source/portal/templates" "$source/portal/static" "$app/"
    if [ -f "$source/portal/raven.service" ] && ! cmp -s "$source/portal/raven.service" "$unit"; then
        install -o root -g root -m 0644 "$source/portal/raven.service" "$unit"
        systemctl daemon-reload
    fi
    chown -R root:root "$app/templates" "$app/static"
    chmod -R go= "$app/templates" "$app/static"
}

snapshot() {
    local target="$1"
    mkdir -p "$target/portal/assets" "$target/backupscript"
    cp -a "$app"/*.py "$app/requirements.txt" "$target/portal/"
    cp -a "$app/assets/bootstrap_agent.py" "$target/portal/assets/"
    cp -a "$app/assets/backup_job.py" "$target/backupscript/"
    cp -a "$app/checker/backup_check.py" "$target/"
    cp -a "$app/templates" "$app/static" "$target/portal/"
    cp -a "$unit" "$target/portal/"
    if [ -f "$app/build.json" ]; then
        cp -a "$app/build.json" "$target/portal/"
    fi
}

active="$(active_runs)"
[ "$active" = 0 ] || die "$active Läufe sind aktiv, Deploy abgebrochen"
"$app/venv/bin/python" -m compileall -q "$stage/portal" "$stage/backup_check.py" "$stage/backupscript" \
    || die "Syntaxfehler im Stand $sha"

# Moves application backups to their storage targets; the portal runs without it.
if ! command -v rclone >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 -qq -y --no-install-recommends install rclone \
        >/dev/null || echo "deploy: rclone fehlt weiterhin, Speicherziele sind nicht nutzbar" >&2
fi

mkdir -p "$backups"
previous="$backups/$(date -u +%Y%m%dT%H%M%SZ)-before-$sha"
snapshot "$previous"
copy_database "$database" "$database.pre-$sha"
chmod 0600 "$database.pre-$sha"

printf '{"version": "%s", "build": "%s", "commit": "%s", "deployed_at": "%s"}\n' \
    "$version" "$build" "$sha" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$stage/portal/build.json"

cmp -s "$stage/portal/requirements.txt" "$app/requirements.txt" \
    || "$app/venv/bin/pip" install -q -r "$stage/portal/requirements.txt"
install_tree "$stage"
systemctl restart raven

if ! wait_ready; then
    echo "deploy: /readyz antwortet nicht, setze den vorherigen Stand zurück" >&2
    # A release may have changed the database in a way the former one does not know.
    systemctl stop raven
    install_tree "$previous"
    copy_database "$database.pre-$sha" "$database"
    systemctl start raven
    wait_ready || die "Auch der vorherige Stand startet nicht"
    die "Stand $sha zurückgerollt"
fi

# shellcheck disable=SC2012 # the names are generated above and contain no blanks
ls -1dt "$backups"/* | tail -n +$((keep + 1)) | xargs -r rm -rf --
# shellcheck disable=SC2012
ls -1t "$database".pre-* | tail -n +$((keep + 1)) | xargs -r rm -f --
echo "deploy: v$version Build $build ($sha) läuft, Rücksprung in $previous"
