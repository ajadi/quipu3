#!/usr/bin/env bash
# Runs a command inside a delegated cgroup v2 scope that has a workers/ child
# with the memory controller, and names that child for the integrity worker:
#
#   scripts/solo-cgroup-scope.sh quipu3 solo-serve --project DIR
#
# solo-serve confines each integrity worker under QUIPU_SOLO_CGROUP_PARENT and
# refuses integrity.step without it. The Store tests read
# QUIPU_INTEGRITY_CGROUP_PARENT the same way. Needs a systemd user session.
set -euo pipefail
if [[ $# -lt 1 ]]; then echo "usage: solo-cgroup-scope.sh COMMAND [ARG...]" >&2; exit 2; fi
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"
if [[ "${QUIPU_SOLO_IN_SCOPE:-}" != 1 ]]; then
    exec systemd-run --user --scope --quiet -p Delegate=yes -E QUIPU_SOLO_IN_SCOPE=1 "$(realpath "$0")" "$@"
fi
q3_scope=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
mkdir -p "$q3_scope/server" "$q3_scope/workers"
# A cgroup with child controllers holds no processes of its own.
echo $$ > "$q3_scope/server/cgroup.procs"
echo +memory > "$q3_scope/cgroup.subtree_control"
echo +memory > "$q3_scope/workers/cgroup.subtree_control"
export QUIPU_SOLO_CGROUP_PARENT="$q3_scope/workers" QUIPU_INTEGRITY_CGROUP_PARENT="$q3_scope/workers"
exec "$@"
