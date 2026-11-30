#!/usr/bin/env bash
set -euo pipefail
groups=$(mktemp -d /sys/fs/cgroup/komari-exchanges.XXXXXX)
trap 'rmdir "$groups"/{entry,nginx,backend}.service "$groups"' EXIT
mkdir "$groups"/{entry,nginx,backend}.service
unshare --net -- bash -ceu '
ip link set lo up
exec env KOMARI_TEST_EXCHANGES=1 KOMARI_TEST_GROUPS="$2" setpriv --no-new-privs --bounding-set=-all,+net_admin,+bpf,+perfmon -- "$1" -test.run "^TestDirectedLocalExchanges$" -test.v
' fixture "$1" "$groups"
