#!/bin/sh
set -eu
# Disposable Debian systemd guest only; do not run against a deployed QGA.
: "${QGA_BIN:?provide absolute path to distribution qemu-ga}" "${HOST_BIN:?provide absolute path to built komari-host}"
qga=$(realpath "$QGA_BIN")
d=$(mktemp -d /run/komari-qga-native.XXXXXX)
test "$(systemctl show -p LoadState --value qemu-guest-agent.service)" = not-found
unit="komari-qga-lab-$$"
bin=$(realpath "$HOST_BIN")
systemd-run --quiet --collect --unit="$unit" --socket-property="ListenStream=$d/helper" --socket-property=SocketMode=0600 -p DynamicUser=yes -p SupplementaryGroups=systemd-journal -p NoNewPrivileges=yes -p CapabilityBoundingSet= -p ProtectSystem=strict -p ProtectHome=yes -p ProtectProc=invisible -p PrivateDevices=yes -p PrivateTmp=yes -p PrivateNetwork=yes -p RestrictAddressFamilies=AF_UNIX -p MemoryMax=64M -p TasksMax=12 "$bin" qga-audit-serve
trap 'journalctl -u "$unit.service" -n 8 -o cat --no-pager; systemctl stop "$unit.socket" "$unit.service" qemu-guest-agent.service 2>/dev/null || true; rm -rf -- "$d"' EXIT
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
