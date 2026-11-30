#!/usr/bin/env bash
set -euo pipefail
if [[ ${1:-} != --inner ]];then exec unshare --net --mount --propagation private -- bash "$0" --inner "$1" "$2";fi
bin=$2;xray=$3
groups=$(mktemp -d /sys/fs/cgroup/komari-proxy.XXXXXX)
dir=$(mktemp -d)
mkdir "$groups"/{xray,nginx,backend}.service
mount -t tmpfs -o size=16m tmpfs "$dir"
mkdir -p /run/netns;mount -t tmpfs tmpfs /run/netns
cleanup(){
 for pid in $(jobs -pr);do kill "$pid" 2>/dev/null||true;done
 wait||true;ip netns del external 2>/dev/null||true
 umount "$dir";rmdir "$dir" "$groups"/{xray,nginx,backend}.service "$groups"
}
trap cleanup EXIT
run(){ local g=$1;shift; echo "$BASHPID" >"$groups/$g.service/cgroup.procs";exec "$@"; }
ip netns add external;ip link set lo up;ip link add public0 type veth peer name client0
ip link set client0 netns external;ip addr add 192.0.2.1/24 dev public0;ip link set public0 up
ip -n external addr add 192.0.2.2/24 dev client0;ip -n external link set client0 up
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=fixture -days 1 -keyout "$dir/key" -out "$dir/cert" 2>/dev/null
cat >"$dir/xray.json" <<JSON
{"inbounds":[{"listen":"192.0.2.1","port":8443,"protocol":"vless","settings":{"clients":[{"id":"cccddeee-bbbb-4abc-aabb-cccdddeeefff"}],"decryption":"none","fallbacks":[{"dest":32189}]},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"alpn":["http/1.1"],"certificates":[{"certificateFile":"$dir/cert","keyFile":"$dir/key"}]}}}],"outbounds":[{"protocol":"freedom"}]}
JSON
cat >"$dir/nginx.conf" <<CONF
daemon off; master_process off;
pid $dir/nginx.pid;
error_log $dir/nginx.log;
events { worker_connections 64; }
http { access_log off; server { listen 127.0.0.1:32189; location / { proxy_buffering off; proxy_pass http://unix:$dir/backend.sock:; } } }
CONF
run backend python3 -c 'import socket,sys
s=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);s.listen()
c,_=s.accept();assert c.recv(16384).startswith(b"GET ")
c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"+bytes(65536));c.close()' "$dir/backend.sock" &
run nginx nginx -p "$dir" -c "$dir/nginx.conf" &
run xray "$xray" run -c "$dir/xray.json" >"$dir/xray.log" 2>&1 &
for _ in {1..100};do if [[ -S $dir/backend.sock ]] && ss -lnHt | grep -q '192.0.2.1:8443' && ss -lnHt | grep -q '127.0.0.1:32189';then break;fi;sleep .05;done
env KOMARI_TEST_PROXY_PATH="$dir" setpriv --no-new-privs --bounding-set=-all,+net_admin,+bpf,+perfmon -- "$bin" -test.run '^TestRealProxyLocalExchanges$' -test.v >"$dir/test.log" 2>&1 & helper=$!
for _ in {1..100};do [[ -f $dir/ready ]]&&break;sleep .05;done
if ! ip netns exec external curl --noproxy '*' --fail --silent --show-error --insecure --http1.1 --max-time 5 https://192.0.2.1:8443/site -o "$dir/body";then cat "$dir/xray.log" "$dir/nginx.log" "$dir/test.log";exit 1;fi
[[ $(wc -c <"$dir/body") == 65536 ]];touch "$dir/done";rc=0;wait "$helper"||rc=$?;cat "$dir/test.log";exit "$rc"
