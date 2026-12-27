"""Exercise the actual SAM deletion shell step with local command doubles."""
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/reusable-destroy.yml"


class DestroyWorkflowTests(TestCase):
    def run_delete(self, component="email", sam_status=1, recovery_status=0, retained=None,
                   delete_status=0, wait_status=0):
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        step = next(item for item in workflow["jobs"]["destroy"]["steps"] if item.get("name") == "Delete component with SAM")
        git_bash = Path("C:/Program Files/Git/bin/bash.exe")
        bash = str(git_bash) if git_bash.exists() else shutil.which("bash")
        if not bash or not shutil.which("jq"):
            self.fail("Bash and jq are required to run workflow tests.")
        with TemporaryDirectory() as directory:
            temporary = Path(directory)
            (temporary / "sam-recovery.json").write_text(json.dumps({
                "stackId": "arn:aws:cloudformation:us-east-1:121754142617:stack/mecanica-hom-email/stack-id",
                "retainResources": ["EmailFunctionOperationalEmail"] if retained is None else retained
            }), encoding="utf-8")
            script = temporary / "step.sh"
            windows_jq = "jq() { command jq \"$@\" | tr -d '\\r'; }\n" if os.name == "nt" else ""
            script.write_text(
                windows_jq +
                'sam() { printf "sam\\n" >> "$CALLS"; return "$SAM_STATUS"; }\n'
                'python3() { printf "recovery\\n" >> "$CALLS"; return "$RECOVERY_STATUS"; }\n'
                'aws() { printf "aws %s\\n" "$*" >> "$CALLS"; '
                'if [ "$2" = wait ]; then return "$WAIT_STATUS"; fi; return "$DELETE_STATUS"; }\n'
                + step["run"], encoding="utf-8")
            env = dict(os.environ, COMPONENT=component, TARGET_ENVIRONMENT="hom", STACK_NAME=f"mecanica-hom-{component}",
                       AWS_REGION="us-east-1", GITHUB_WORKSPACE=directory, RUNNER_TEMP=directory,
                       GITHUB_STEP_SUMMARY=str(temporary / "summary"), CALLS=str(temporary / "calls"),
                       SAM_STATUS=str(sam_status), RECOVERY_STATUS=str(recovery_status),
                       DELETE_STATUS=str(delete_status), WAIT_STATUS=str(wait_status))
            result = subprocess.run([bash, "--noprofile", "--norc", str(script)], env=env,
                                    capture_output=True, text=True, timeout=20)
            calls = (temporary / "calls").read_text().splitlines()
            return result.returncode, calls

    def test_normal_sam_success_uses_the_existing_path(self):
        for component in ["auth", "email"]:
            status, calls = self.run_delete(component=component, sam_status=0)
            self.assertEqual(0, status)
            self.assertEqual(["sam"], calls)

    def test_failed_auth_is_not_recovered_as_email(self):
        status, calls = self.run_delete(component="auth")
        self.assertNotEqual(0, status)
        self.assertEqual(["sam"], calls)

    def test_missing_email_mapping_is_reconciled_and_waited(self):
        status, calls = self.run_delete()
        self.assertEqual(0, status)
        self.assertEqual(["sam", "recovery"], calls[:2])
        self.assertIn("--deletion-mode STANDARD --retain-resources EmailFunctionOperationalEmail", calls[2])
        self.assertIn("aws cloudformation wait stack-delete-complete", calls[3])
        self.assertEqual(4, len(calls))

    def test_inventory_failure_blocks_the_delete_request(self):
        status, calls = self.run_delete(recovery_status=1)
        self.assertNotEqual(0, status)
        self.assertEqual(["sam", "recovery"], calls)

    def test_only_one_expected_logical_resource_can_be_reconciled(self):
        for retained in [[], ["OtherResource"], ["EmailFunctionOperationalEmail", "OtherResource"]]:
            status, calls = self.run_delete(retained=retained)
            self.assertNotEqual(0, status)
            self.assertEqual(["sam", "recovery"], calls)

    def test_delete_or_wait_failure_remains_failed(self):
        for delete_status, wait_status, count in [(1, 0, 3), (0, 1, 4)]:
            status, calls = self.run_delete(delete_status=delete_status, wait_status=wait_status)
            self.assertNotEqual(0, status)
            self.assertEqual(count, len(calls))
