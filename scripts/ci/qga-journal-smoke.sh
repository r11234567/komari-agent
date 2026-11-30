#!/bin/sh
set -eu
# Disposable Debian systemd guest only; do not run against a deployed QGA.
: "${QGA_BIN:?provide absolute path to distribution qemu-ga}" "${HOST_BIN:?provide absolute path to built komari-host}"
qga=$(realpath "$QGA_BIN")
d=$(mktemp -d /run/komari-qga-native.XXXXXX)
test "$(systemctl show -p LoadState --value qemu-guest-agent.service)" = not-found
unit="komari-qga-lab-$$"
bin="$d/komari-host"
chmod 0755 "$d"
install -m 0755 "$(realpath "$HOST_BIN")" "$bin"
# Exercise the shipped sandbox rather than a copy of its flags.
src=$(CDPATH= cd -- "$(dirname "$0")/../../packaging/qga" && pwd)
test ! -e "/run/systemd/system/$unit.service"
trap 'journalctl -u "$unit.service" -n 8 -o cat --no-pager; systemctl stop "$unit.socket" "$unit.service" qemu-guest-agent.service 2>/dev/null || true; rm -f -- "/run/systemd/system/$unit.socket" "/run/systemd/system/$unit.service"; systemctl daemon-reload; rm -rf -- "$d"' EXIT
sed -e "s/komari-system-helper.socket/$unit.socket/g" -e "s|^ExecStart=.*|ExecStart=$bin qga-audit-serve|" "$src/komari-system-helper.service" > "/run/systemd/system/$unit.service"
sed "s|^ListenStream=.*|ListenStream=$d/helper|" "$src/komari-system-helper.socket" > "/run/systemd/system/$unit.socket"
systemctl daemon-reload
systemctl start "$unit.socket"
systemd-run --quiet --collect --unit=qemu-guest-agent.service "$qga" -m unix-listen -p "$d/channel" -t "$d" -f "$d/pid"
python3 - "$d" <<'PY'
import sys,socket,json,time,datetime
def stream(p):
 s=socket.socket(socket.AF_UNIX);s.settimeout(8)
 for i in range(40):
  try:s.connect(sys.argv[1]+"/"+p);break
  except OSError:time.sleep(.1)
 return s.makefile("rwb",buffering=0)
a=stream("helper"); q=stream("channel"); start=time.time()
for c in [{"execute":"guest-ping"},{"execute":"guest-exec","arguments":{"path":"/usr/bin/true"}},{"execute":"guest-file-open","arguments":{"path":"/etc/os-release","mode":"r"}}]:
 q.write(json.dumps(c).encode()+b'\n');assert "return" in json.loads(q.readline()),c
result=[]
while len(result)<2:
 line=a.readline();assert line,"helper closed";ev=json.loads(line)
 if datetime.datetime.fromisoformat(ev['At'].replace('Z','+00:00')).timestamp()<start:continue
 assert set(ev)=={'ID','Operation','At'} and b'/etc/' not in line
 result.append(ev['Operation'])
assert result==['exec_requested','file_open_requested'],result
print("Default QGA logging, real systemd sandbox and socket: ",result)
PY
