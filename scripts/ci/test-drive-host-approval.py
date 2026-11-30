"""Exercise the OpenSSH approval driver's timing with a disposable local PTY."""

import contextlib
import io
from pathlib import Path
import runpy
import sys
import unittest

import pexpect


drive = runpy.run_path(str(Path(__file__).with_name("drive-host-approval.py")))["drive"]


class HostApprovalTiming(unittest.TestCase):
    def session(self, script, step=1.5, total=10):
        output = io.StringIO()
        with pexpect.spawn(sys.executable, ["-u", "-c", script], encoding="utf-8", echo=False) as child:
            with contextlib.redirect_stdout(output):
                drive(child, "fixture-secret", step, total)
        self.assertEqual(child.exitstatus, 0)
        self.assertNotIn("fixture-secret", output.getvalue())
        return output.getvalue()

    def test_checkpoints_bridge_long_upgrade_without_answering_prompts(self):
        output = self.session("""
import time
print("HOST_PAM_FIXTURE deliberately-wrong ")
assert input("Password:") == "wrong-fixture-password"
print()
for stage in ("signed-install", "rollback", "approval-restored"):
    time.sleep(0.7)
    print("HOST_UPGRADE_VERIFIED", stage)
print("HOST_PAM_FIXTURE accept authorize-fixture")
assert input("Legacy remote-control consent:") == "authorize-fixture"
assert input("Password:") == "fixture-secret"
print("fixture-secret")
""")
        self.assertIn("Verified host upgrade: approval-restored", output)
        self.assertIn("[redacted]", output)

    def test_chatter_does_not_prevent_step_timeout(self):
        with self.assertRaisesRegex(TimeoutError, "step timeout after rollback"):
            self.session("""
import time
print("HOST_UPGRADE_VERIFIED rollback")
while True:
    print("still waiting")
    time.sleep(0.1)
""", step=0.6)

    def test_session_deadline_survives_progress(self):
        with self.assertRaisesRegex(TimeoutError, "session limit"):
            self.session("""
import time
while True:
    print("HOST_UPGRADE_VERIFIED pending-approval")
    time.sleep(0.1)
""", step=1.5, total=0.8)

    def test_checkpoint_does_not_authorize_a_password(self):
        with self.assertRaisesRegex(AssertionError, "unexpected PAM prompt"):
            self.session('print("HOST_UPGRADE_VERIFIED rollback"); input("Password:")')


if __name__ == "__main__":
    unittest.main()
