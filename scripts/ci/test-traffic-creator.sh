#!/usr/bin/env bash
set -euo pipefail
# Only setup owns SYS_ADMIN. The test executable loads and attaches the
# production probes after the irreversible production capability drop.
groups=$(mktemp -d /sys/fs/cgroup/komari-creator.XXXXXX)
trap 'rmdir "$groups/session-creator.scope" "$groups"' EXIT
mkdir "$groups/session-creator.scope"
unshare --net -- bash -ceu '
echo "$$" > "$2/cgroup.procs"
ip link set lo up
ip link add detail0 type veth peer name detail1
ip addr add 192.0.2.1/24 dev detail0
ip link set detail0 up
ip link set detail1 up
ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:02 dev detail0
exec env KOMARI_TEST_CREATOR=1 setpriv --no-new-privs --bounding-set=-all,+net_admin,+bpf,+perfmon -- "$1" -test.run "^TestSocketCreatorReducedPrivileges$" -test.v
' fixture "$1" "$groups/session-creator.scope"
