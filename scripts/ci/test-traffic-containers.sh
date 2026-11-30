#!/usr/bin/env bash
set -euo pipefail
# Fixture setup is privileged. Only the production capability set reaches the
# process that loads the probes; fixture traffic runs in separate processes.
if [[ ${1:-} != --inner ]]; then exec unshare --mount --net --propagation private -- bash "$0" --inner "$1"; fi
binary=$2
groups=$(mktemp -d /sys/fs/cgroup/komari-paths.XXXXXX)
tmp=$(mktemp -d)
a=$(printf 'a%.0s' {1..64}); b=$(printf 'b%.0s' {1..64})
mkdir "$groups/docker-$a.scope" "$groups/docker-$b.scope" "$groups/nginx.service" "$groups/docker.service"
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns
cleanup(){
 if mountpoint -q "$tmp/runtime"; then
   if [[ -s $tmp/runtime/daemon.pid ]];then kill "$(cat "$tmp/runtime/daemon.pid")" 2>/dev/null || true;fi
 fi
 for pid in $(jobs -pr); do kill "$pid" 2>/dev/null || true; done
 wait || true
 if mountpoint -q "$tmp/runtime"; then umount "$tmp/runtime";rmdir "$tmp/runtime";fi
 for ns in ca cb upstream;do ip netns del "$ns" 2>/dev/null || true;done
 rmdir "$groups/docker-$a.scope" "$groups/docker-$b.scope" "$groups/nginx.service" "$groups/docker.service" "$groups"
 rm -f -- "$tmp/ready" "$tmp/done" "$tmp/helper.log" "$tmp/ca" "$tmp/cb" "$tmp/upstream"
 rmdir "$tmp"
}
trap cleanup EXIT
ip link set lo up
ip link add br0 type bridge
ip addr add 10.63.0.1/24 dev br0; ip link set br0 up
i=2
for ns in ca cb upstream; do
 ip netns add "$ns"
 if [[ $ns == upstream ]]; then host=upl0; subnet=198.51.100; iphost=1; ipns=2; else host="veth$ns"; subnet=10.63.0; ipns=$i; fi
 ip link add "$host" type veth peer name peer
 ip link set peer netns "$ns"
 if [[ $ns != upstream ]]; then ip link set "$host" master br0; else ip addr add "$subnet.$iphost/24" dev "$host"; fi
 ip link set "$host" up;ip -n "$ns" link set lo up;ip -n "$ns" addr add "$subnet.$ipns/24" dev peer;ip -n "$ns" link set peer up
 ip -n "$ns" route add default via "$subnet.1"
 i=$((i+1))
done
sysctl -qw net.ipv4.ip_forward=1
if [[ ${KOMARI_PATH_VARIANTS:-0} == 1 ]]; then
 ip tuntap add dev testvpn mode tun; ip link set testvpn up;ip route add 203.0.113.1/32 dev testvpn
 ip link add not-selected type dummy;ip link set not-selected up;ip route add 203.0.113.2/32 dev not-selected
fi
nft -f - <<'NFT'
table ip testnat {
 chain postrouting { type nat hook postrouting priority srcnat; oifname "upl0" masquerade; }
}
NFT
run_group(){ local group=$1;shift; (echo "$BASHPID" > "$groups/$group/cgroup.procs"; exec "$@"); }
if [[ ${KOMARI_REAL_PULL:-0} == 1 ]]; then
 mkdir "$tmp/runtime";mount -t tmpfs -o size=192m tmpfs "$tmp/runtime"
 echo '{}' >"$tmp/runtime/daemon.json"
 ip netns exec upstream python3 "$(dirname "$0")/traffic-registry-fixture.py" >"$tmp/runtime/registry.log" 2>&1 &
 run_group docker.service dockerd --config-file="$tmp/runtime/daemon.json" --storage-driver=vfs --bridge=none --iptables=false --ip6tables=false --ip-masq=false \
   --pidfile="$tmp/runtime/daemon.pid" --data-root="$tmp/runtime/data" --exec-root="$tmp/runtime/exec" --host="unix://$tmp/runtime/docker.sock" \
   --insecure-registry=198.51.100.2:5000 >"$tmp/runtime/daemon.log" 2>&1 &
 export DOCKER_HOST="unix://$tmp/runtime/docker.sock"
 for _ in {1..200}; do if docker info >/dev/null 2>&1;then break;fi;sleep .1;done
 if ! docker info >/dev/null 2>&1;then tail -20 "$tmp/runtime/daemon.log";exit 1;fi
fi
receiver='import socket,sys,pathlib
s=socket.socket(type=socket.SOCK_DGRAM);s.bind(("",31235));s.settimeout(12);pathlib.Path(sys.argv[1]).touch()
for _ in range(int(sys.argv[2])): assert len(s.recv(2048))==800'
send='import socket,sys
s=socket.socket(type=socket.SOCK_DGRAM);s.sendto(bytes(800),(sys.argv[1],31235))'
run_group "docker-$a.scope" ip netns exec ca python3 -c "$receiver" "$tmp/ca" 1 & p1=$!
run_group "docker-$b.scope" ip netns exec cb python3 -c "$receiver" "$tmp/cb" 1 & p2=$!
ip netns exec upstream python3 -c "$receiver" "$tmp/upstream" 2 & p3=$!
env KOMARI_TEST_CONTAINER_PATHS="$tmp" setpriv --no-new-privs --bounding-set=-all,+net_admin,+bpf,+perfmon -- "$binary" -test.run '^TestContainerPathsWithoutNamespacePrivileges$' -test.v >"$tmp/helper.log" 2>&1 & helper=$!
for _ in {1..100}; do
 [[ -f $tmp/ca && -f $tmp/cb && -f $tmp/upstream && -f $tmp/ready ]] && break
 if ! kill -0 "$helper" 2>/dev/null; then cat "$tmp/helper.log"; exit 1; fi
 sleep .1
done
[[ -f $tmp/ready ]]
run_group "docker-$a.scope" ip netns exec ca python3 -c "$send" 198.51.100.2
if [[ ${KOMARI_PATH_VARIANTS:-0} == 1 ]];then
 run_group "docker-$a.scope" ip netns exec ca python3 -c "$send" 203.0.113.1
 run_group "docker-$a.scope" ip netns exec ca python3 -c "$send" 203.0.113.2
fi
run_group "docker-$a.scope" ip netns exec ca python3 -c "$send" 10.63.0.3
run_group nginx.service python3 -c "$send" 10.63.0.2
run_group docker.service python3 -c "$send" 198.51.100.2
if [[ ${KOMARI_REAL_PULL:-0} == 1 ]];then docker pull 198.51.100.2:5000/fixture:test;fi
wait "$p1";wait "$p2";wait "$p3"
touch "$tmp/done"; rc=0; wait "$helper" || rc=$?;cat "$tmp/helper.log";exit "$rc"
