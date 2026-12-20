"""Offline configuration checks: email telemetry is enabled only in Hom."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[2]
LAYER = "arn:aws:lambda:us-east-1:184161586896:layer:opentelemetry-collector-amd64-0_22_0:1"


class CloudFormationLoader(yaml.SafeLoader):
    pass


def intrinsic(loader, tag, node):
    value = (loader.construct_scalar(node) if isinstance(node, yaml.ScalarNode) else
             loader.construct_sequence(node) if isinstance(node, yaml.SequenceNode) else loader.construct_mapping(node))
    return {tag if tag in ("Ref", "Condition") else "Fn::" + tag: value}


CloudFormationLoader.add_multi_constructor("!", intrinsic)
NO_VALUE = object()


def resolved(value, environment):
    if isinstance(value, list):
        return [v for item in value if (v := resolved(item, environment)) is not NO_VALUE]
    if not isinstance(value, dict):
        return value
    if "Ref" in value:
        return NO_VALUE if value["Ref"] == "AWS::NoValue" else environment if value["Ref"] == "Environment" else value
    if "Fn::If" in value:
        condition, yes, no = value["Fn::If"]
        if condition != "EmailTelemetryHom":
            raise AssertionError("Unreviewed condition: " + condition)
        return resolved(yes if environment == "hom" else no, environment)
    return {k: v for k, item in value.items() if (v := resolved(item, environment)) is not NO_VALUE}


class EmailTelemetryConfigurationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.template = yaml.load((ROOT / "templates/email.yaml").read_text(encoding="utf-8"), Loader=CloudFormationLoader)

    def function(self, environment):
        return resolved(self.template["Resources"]["EmailFunction"]["Properties"], environment)

    def test_activation_condition_is_exactly_hom(self):
        self.assertEqual(self.template["Conditions"], {"EmailTelemetryHom": {"Fn::Equals": [{"Ref": "Environment"}, "hom"]}})

    def test_hom_uses_pinned_layer_loopback_and_only_hom_secret_name(self):
        function = self.function("hom")
        self.assertEqual(function["Layers"], [LAYER])
        variables = function["Environment"]["Variables"]
        self.assertEqual(variables["Telemetry__Enabled"], "true")
        self.assertEqual(variables["OTEL_EXPORTER_OTLP_ENDPOINT"], "http://127.0.0.1:4318")
        self.assertEqual(variables["NEW_RELIC_LICENSE_KEY_SECRET"], "/mecanica/hom/observability/newrelic-license-key")
        self.assertEqual(variables["OPENTELEMETRY_COLLECTOR_CONFIG_URI"], "/var/task/Observability/collector.yaml")
        self.assertFalse(any("HEADERS" in name for name in variables))

    def test_prd_has_no_layer_export_destination_or_secret_and_still_has_smtp(self):
        function = self.function("prd")
        self.assertNotIn("Layers", function)
        variables = function["Environment"]["Variables"]
        self.assertEqual(variables["Telemetry__Enabled"], "false")
        self.assertFalse(any(name.startswith(("OTEL_", "NEW_RELIC_", "OPENTELEMETRY_", "GOMEM")) for name in variables))
        self.assertEqual(variables["Runtime__Environment"], "prd")
        self.assertEqual(variables["Email__SmtpHost"], {"Ref": "SmtpHost"})
        self.assertEqual(variables["Email__SmtpPort"], {"Ref": "SmtpPort"})

    def test_only_hom_gains_https_and_the_function_does_not_depend_on_a_skipped_resource(self):
        resource = self.template["Resources"]["HttpsEgress"]
        self.assertEqual(resource["Condition"], "EmailTelemetryHom")
        properties = resource["Properties"]
        self.assertEqual((properties["IpProtocol"], properties["FromPort"], properties["ToPort"], properties["CidrIp"]), ("tcp", 443, 443, "0.0.0.0/0"))
        self.assertEqual(properties["GroupId"], {"Ref": "EmailSecurityGroupId"})
        self.assertEqual(self.template["Resources"]["EmailFunction"]["DependsOn"], ["SmtpEgress"])
        self.assertFalse(any(r["Type"] == "AWS::EC2::SecurityGroupIngress" for r in self.template["Resources"].values()))

    def test_sqs_retry_and_ack_contract_is_preserved_for_both_environments(self):
        for environment in ("hom", "prd"):
            with self.subTest(environment=environment):
                mapping = self.function(environment)["Events"]["OperationalEmail"]["Properties"]
                self.assertEqual(mapping["BatchSize"], 1)
                self.assertEqual(mapping["FunctionResponseTypes"], ["ReportBatchItemFailures"])
        queue = self.template["Resources"]["OperationalEmailQueue"]["Properties"]
        self.assertEqual(queue["RedrivePolicy"]["maxReceiveCount"], 5)
        self.assertEqual(queue["VisibilityTimeout"], 60)

    def test_workflow_checks_auth_and_hom_email_and_reads_conditional_layer(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/reusable-provision.yml").read_text(encoding="utf-8"))
        step = next(step for step in workflow["jobs"]["deploy"]["steps"] if step.get("name") == "Check Collector layer access")
        self.assertEqual(step["if"], "${{ inputs.component == 'auth' || inputs.environment == 'hom' }}")
        self.assertIn('.["Fn::If"][1][0]', step["run"])
        self.assertIn('aws lambda get-layer-version-by-arn', step["run"])

    def test_actual_workflow_jq_extracts_layer_from_auth_and_conditional_email_artifacts(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/reusable-provision.yml").read_text(encoding="utf-8"))
        step = next(step for step in workflow["jobs"]["deploy"]["steps"] if step.get("name") == "Check Collector layer access")
        expression = re.search(r"jq -er '([^']+)'", step["run"]).group(1)
        binary = os.environ.get("JQ_BIN") or shutil.which("jq")
        self.assertTrue(binary, "Install jq to execute the complete configuration suite.")
        for component, environment in (("auth", "hom"), ("auth", "prd"), ("email", "hom")):
            with self.subTest(component=component, environment=environment):
                template = yaml.load((ROOT / ("templates/" + component + ".yaml")).read_text(encoding="utf-8"), Loader=CloudFormationLoader)
                result = subprocess.run([binary, "-er", expression], input=json.dumps(template), text=True,
                    capture_output=True, check=True, env={"FUNCTION_RESOURCE": "AuthFunction" if component == "auth" else "EmailFunction"})
                self.assertEqual(result.stdout.strip(), LAYER)

    def test_packaged_collector_uses_no_literal_key_and_receives_only_loopback(self):
        collector = yaml.safe_load((ROOT / "EmailFunction/Observability/collector.yaml").read_text(encoding="utf-8"))
        self.assertEqual(collector["receivers"]["otlp"]["protocols"]["http"]["endpoint"], "127.0.0.1:4318")
        exporter = collector["exporters"]["otlphttp/newrelic"]
        self.assertEqual(exporter["headers"]["api-key"], "${secretsmanager:${env:NEW_RELIC_LICENSE_KEY_SECRET}}")
        self.assertEqual(exporter["endpoint"], "https://otlp.nr-data.net")


if __name__ == "__main__":
    unittest.main()
