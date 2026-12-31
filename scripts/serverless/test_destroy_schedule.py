"""Local scheduling model over actual workflow conditions, not a GitHub runner."""
import json
from pathlib import Path
import re
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/serverless-destroy.yml"


class DestroySchedule:
    """Evaluate the workflow's small boolean grammar and skipped-ancestor rule.

    A condition without a status function receives the implicit success guard.
    This model covers the actual destruction DAG; actionlint validates its
    expression syntax separately. It does not execute jobs, AWS or lease APIs.
    """

    def __init__(self):
        self.jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]

    def parents(self, job):
        needs = self.jobs[job].get("needs", [])
        return [needs] if isinstance(needs, str) else needs

    def ancestors(self, job):
        result = set(self.parents(job))
        for parent in self.parents(job):
            result.update(self.ancestors(parent))
        return result

    def allowed(self, job, results, component, owned="owned-receipt", cancelled=False):
        expression = self.jobs[job].get("if", "success()")
        expression = expression.removeprefix("${{").removesuffix("}}").strip()
        successful = not cancelled and all(results[name] == "success" for name in self.ancestors(job))
        if not re.search(r"\b(always|cancelled|success|failure)\s*\(", expression) and not successful:
            return False
        expression = expression.replace("needs.lease.outputs.owned_receipt", repr(owned))
        expression = re.sub(r"needs\[['\"]([^'\"]+)['\"]\]\.result", lambda m: repr(results[m[1]]), expression)
        expression = re.sub(r"needs\.([\w-]+)\.result", lambda m: repr(results[m[1]]), expression)
        expression = expression.replace("inputs.component", repr(component))
        expression = expression.replace("&&", " and ").replace("||", " or ")
        expression = re.sub(r"!(?!=)", "not ", expression)
        return bool(eval(expression.strip(), {"__builtins__": {}}, {
            "contains": lambda values, value: value in values,
            "fromJSON": json.loads,
            "cancelled": lambda: cancelled,
            "always": lambda: True,
            "success": lambda: successful,
            "failure": lambda: any(results[name] == "failure" for name in self.ancestors(job)),
        }))

    def run(self, component, outcomes=None, owned="owned-receipt"):
        outcomes, results, executed = outcomes or {}, {}, []
        while len(results) < len(self.jobs):
            progress = False
            for name in self.jobs:
                if name in results or any(parent not in results for parent in self.parents(name)):
                    continue
                progress = True
                if self.allowed(name, results, component, owned=owned):
                    results[name] = outcomes.get(name, "success")
                    if results[name] != "skipped":
                        executed.append(name)
                else:
                    results[name] = "skipped"
            if not progress:
                raise AssertionError("The workflow dependency graph cannot progress")
        return results, executed


class DestroyScheduleTests(unittest.TestCase):
    def setUp(self):
        self.schedule = DestroySchedule()

    def test_email_only_confirms_and_releases_despite_skipped_auth_ancestors(self):
        results, executed = self.schedule.run("email")
        self.assertEqual(executed, ["select", "lease", "check-email", "destroy-email", "confirm-email", "release"])
        self.assertEqual(results["confirm-auth"], "skipped")
        self.assertEqual(results["release"], "success")

    def test_auth_only_confirms_and_releases_without_executing_email(self):
        results, executed = self.schedule.run("auth")
        self.assertEqual(executed, ["select", "lease", "check-auth", "destroy-auth", "confirm-auth", "release"])
        self.assertEqual(results["confirm-email"], "skipped")

    def test_all_confirms_auth_before_email_and_releases_after_both(self):
        results, executed = self.schedule.run("all")
        self.assertTrue(all(value == "success" for value in results.values()))
        self.assertLess(executed.index("confirm-auth"), executed.index("check-email"))
        self.assertLess(executed.index("confirm-email"), executed.index("release"))

    def test_each_selected_stage_failure_or_cancellation_preserves_the_lease(self):
        for component in ("auth", "email", "all"):
            _, selected = self.schedule.run(component)
            for stage in selected:
                if stage == "release":
                    continue
                for outcome in ("failure", "cancelled"):
                    with self.subTest(component=component, stage=stage, outcome=outcome):
                        results, executed = self.schedule.run(component, {stage: outcome})
                        self.assertEqual(results["release"], "skipped")
                        self.assertNotIn("release", executed)
                        if component == "all" and stage in ("check-auth", "destroy-auth", "confirm-auth"):
                            self.assertNotIn("destroy-email", executed)

    def test_skipped_selected_destroy_or_confirmation_never_counts_as_success(self):
        for component in ("auth", "email", "all"):
            for part in (("auth", "email") if component == "all" else (component,)):
                for prefix in ("destroy", "confirm"):
                    with self.subTest(component=component, stage=f"{prefix}-{part}"):
                        results, executed = self.schedule.run(component, {f"{prefix}-{part}": "skipped"})
                        self.assertEqual(results["release"], "skipped")
                        self.assertNotIn("release", executed)

    def test_coordinator_child_confirms_but_does_not_release_inherited_receipt(self):
        for component in ("auth", "email", "all"):
            with self.subTest(component=component):
                results, executed = self.schedule.run(component, owned="")
                self.assertNotIn("release", executed)
                for part in (("auth", "email") if component == "all" else (component,)):
                    self.assertEqual(results[f"confirm-{part}"], "success")
        self.assertEqual(self.schedule.jobs["release"]["with"]["environment_lock"], "${{ needs.lease.outputs.owned_receipt }}")

    def test_global_cancellation_prevents_confirmation_and_release_after_success(self):
        for component in ("auth", "email", "all"):
            results, _ = self.schedule.run(component)
            for job in ("confirm-auth", "confirm-email", "release"):
                with self.subTest(component=component, job=job):
                    self.assertFalse(self.schedule.allowed(job, results, component, cancelled=True))

    def test_release_rejects_unknown_component_and_failed_lease_with_stale_receipt(self):
        results, _ = self.schedule.run("all")
        self.assertFalse(self.schedule.allowed("release", results, "unexpected"))
        results["lease"] = "failure"
        self.assertFalse(self.schedule.allowed("release", results, "all", owned="stale"))


if __name__ == "__main__":
    unittest.main()
