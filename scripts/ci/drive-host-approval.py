"""Answer synthetic PAM prompts on the same OpenSSH terminal as the Host tool."""

from pathlib import Path
import sys
import time

import pexpect


def drive(child, password, step_timeout=125, session_timeout=630):
    # The Go test has its own 10 minute deadline. Only a protocol prompt or a
    # verified upgrade checkpoint starts a fresh step, never ordinary log noise.
    deadline = time.monotonic() + session_timeout
    mode, consent = "", ""
    last = "session start"
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"host acceptance exceeded session limit after {last}")
        result = child.expect([
            r"HOST_PAM_FIXTURE (accept|deliberately-wrong) ([^\r\n]*)\r?\n",
            r"Legacy remote-control consent:",
            r"(?i)password:",
            r"(?m)^HOST_UPGRADE_VERIFIED (signed-install|rollback|pending-approval|interrupted-(?:prepared|replacing|restore_failed)|approval-restored)\r?\n",
            pexpect.EOF,
            pexpect.TIMEOUT,
        ], timeout=min(step_timeout, remaining))
        print(child.before.replace(password, "[redacted]"), end="", flush=True)
        if result == 0:
            mode, consent = child.match.groups()
            last = "PAM fixture"
        elif result == 1:
            assert consent, "unexpected consent prompt"
            child.sendline(consent)
            last = "legacy consent"
        elif result == 2:
            assert mode, "unexpected PAM prompt"
            child.sendline(password if mode == "accept" else "wrong-fixture-password")
            mode = ""
            last = "PAM response"
        elif result == 3:
            last = child.match.group(1)
            print(f"Verified host upgrade: {last}", flush=True)
        elif result == 4:
            return
        else:
            limit = "session limit" if remaining <= step_timeout else "step timeout"
            raise TimeoutError(f"host acceptance reached {limit} after {last}")


def main():
    fixture = Path(sys.argv[1])
    password = (fixture / "password").read_text().strip()
    args = [
        "-tt", "-p", "22327", "-i", str(fixture / "client"),
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={fixture / 'known_hosts'}",
        "komari-stage6-admin@192.0.2.1",
    ]
    with pexpect.spawn("/usr/bin/ssh", args, encoding="utf-8", echo=False) as child:
        drive(child, password)
    return child.exitstatus if child.exitstatus is not None else 1


if __name__ == "__main__":
    sys.exit(main())
