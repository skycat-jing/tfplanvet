import json
import os
import tempfile
import unittest

from tfplanvet.plan import PlanError, ResourceChange, first_block, is_unknown, load_plan, parse_plan
from tfplanvet.rules import analyse, analyse_change, sort_findings


def change(rtype, actions, after=None, before=None, address=None, after_unknown=None):
    return ResourceChange(
        address=address or f"{rtype}.x",
        type=rtype,
        name="x",
        provider="registry.terraform.io/hashicorp/aws",
        actions=actions,
        before=before if before is not None else {},
        after=after if after is not None else {},
        after_unknown=after_unknown or {},
    )


def rules_for(c):
    return [f.rule for f in analyse_change(c)]


class PlanParsingTests(unittest.TestCase):
    def test_parse_basic(self):
        doc = {
            "resource_changes": [
                {
                    "address": "aws_s3_bucket.a",
                    "type": "aws_s3_bucket",
                    "name": "a",
                    "provider_name": "registry.terraform.io/hashicorp/aws",
                    "change": {"actions": ["create"], "after": {"acl": "private"}},
                }
            ]
        }
        records = parse_plan(doc)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].address, "aws_s3_bucket.a")
        self.assertTrue(records[0].is_create)
        self.assertFalse(records[0].is_replace)

    def test_missing_resource_changes_raises(self):
        with self.assertRaises(PlanError):
            parse_plan({"format_version": "1.2"})

    def test_none_resource_changes_is_empty(self):
        self.assertEqual(parse_plan({"resource_changes": None}), [])

    def test_not_a_dict_raises(self):
        with self.assertRaises(PlanError):
            parse_plan([1, 2])

    def test_bad_json_raises(self):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, "plan.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        with self.assertRaises(PlanError):
            load_plan(path)

    def test_actions_flags(self):
        delete = change("aws_s3_bucket", ["delete"])
        self.assertTrue(delete.is_delete)
        self.assertFalse(delete.is_replace)
        replace = change("aws_s3_bucket", ["delete", "create"])
        self.assertTrue(replace.is_replace)
        self.assertFalse(replace.is_delete)

    def test_effective_uses_before_on_delete(self):
        c = change("aws_s3_bucket", ["delete"], before={"acl": "public-read"}, after=None)
        self.assertEqual(c.effective, {"acl": "public-read"})

    def test_first_block(self):
        self.assertEqual(first_block([{"a": 1}, {"a": 2}]), {"a": 1})
        self.assertEqual(first_block([None, {"a": 1}]), {"a": 1})
        self.assertEqual(first_block({"a": 1}), {"a": 1})
        self.assertEqual(first_block(None), {})

    def test_is_unknown(self):
        node = {"environment": [{"variables": {"X": True}}]}
        self.assertTrue(is_unknown(node, "environment", "variables", "X"))
        self.assertFalse(is_unknown(node, "environment", "variables", "Y"))


class LifecycleRuleTests(unittest.TestCase):
    def test_noop_ignored(self):
        self.assertEqual(rules_for(change("aws_s3_bucket", ["no-op"])), [])

    def test_read_ignored(self):
        self.assertEqual(rules_for(change("aws_s3_bucket", ["read"])), [])

    def test_delete_stateless(self):
        self.assertEqual(rules_for(change("aws_security_group", ["delete"])), ["delete-resource"])

    def test_delete_stateful(self):
        self.assertEqual(rules_for(change("aws_s3_bucket", ["delete"])), ["delete-stateful"])

    def test_replace_stateless(self):
        self.assertEqual(rules_for(change("aws_security_group", ["delete", "create"])), ["replace-resource"])

    def test_replace_stateful(self):
        self.assertEqual(rules_for(change("aws_db_instance", ["delete", "create"])), ["replace-stateful"])


class IngressRuleTests(unittest.TestCase):
    def test_sg_all_ports_world(self):
        c = change(
            "aws_security_group",
            ["create"],
            {"ingress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}]},
        )
        self.assertEqual(rules_for(c), ["ingress-world-open"])

    def test_sg_web_only_world(self):
        c = change(
            "aws_security_group",
            ["create"],
            {"ingress": [{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]},
        )
        self.assertEqual(rules_for(c), ["ingress-world-open-web"])

    def test_sg_private_cidr_clean(self):
        c = change(
            "aws_security_group",
            ["create"],
            {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"]}]},
        )
        self.assertEqual(rules_for(c), [])

    def test_sg_ipv6_world(self):
        c = change(
            "aws_security_group",
            ["create"],
            {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "ipv6_cidr_blocks": ["::/0"]}]},
        )
        self.assertEqual(rules_for(c), ["ingress-world-open"])

    def test_sg_rule_egress_ignored(self):
        c = change(
            "aws_security_group_rule",
            ["create"],
            {"type": "egress", "from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]},
        )
        self.assertEqual(rules_for(c), [])

    def test_sg_rule_ingress_world(self):
        c = change(
            "aws_security_group_rule",
            ["create"],
            {"type": "ingress", "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]},
        )
        self.assertEqual(rules_for(c), ["ingress-world-open"])

    def test_vpc_sg_ingress_rule(self):
        c = change(
            "aws_vpc_security_group_ingress_rule",
            ["create"],
            {"from_port": 443, "to_port": 443, "ip_protocol": "tcp", "cidr_ipv4": "0.0.0.0/0"},
        )
        self.assertEqual(rules_for(c), ["ingress-world-open-web"])

    def test_range_spanning_ssh(self):
        c = change(
            "aws_security_group",
            ["create"],
            {"ingress": [{"from_port": 0, "to_port": 65535, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]},
        )
        self.assertEqual(rules_for(c), ["ingress-world-open"])

    def test_port_range_80_443(self):
        c = change(
            "aws_security_group",
            ["create"],
            {"ingress": [{"from_port": 80, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]},
        )
        self.assertEqual(rules_for(c), ["ingress-world-open"])

    def test_none_ports_is_all_ports(self):
        c = change(
            "aws_security_group",
            ["create"],
            {"ingress": [{"protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]},
        )
        self.assertEqual(rules_for(c), ["ingress-world-open"])

    def test_message_names_port(self):
        c = change(
            "aws_security_group",
            ["create"],
            {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]},
        )
        self.assertIn("port 22", analyse_change(c)[0].message)


class S3RuleTests(unittest.TestCase):
    def test_public_acl(self):
        self.assertEqual(rules_for(change("aws_s3_bucket", ["update"], {"acl": "public-read"})), ["s3-public-acl"])

    def test_public_read_write_acl(self):
        self.assertEqual(
            rules_for(change("aws_s3_bucket_acl", ["create"], {"acl": "public-read-write"})), ["s3-public-acl"]
        )

    def test_private_acl_clean(self):
        self.assertEqual(rules_for(change("aws_s3_bucket", ["update"], {"acl": "private"})), [])

    def test_public_access_block_disabled(self):
        c = change(
            "aws_s3_bucket_public_access_block",
            ["create"],
            {"block_public_acls": False, "block_public_policy": True, "ignore_public_acls": True, "restrict_public_buckets": True},
        )
        findings = analyse_change(c)
        self.assertEqual([f.rule for f in findings], ["s3-public-access-block-disabled"])
        self.assertIn("block_public_acls", findings[0].message)

    def test_public_access_block_all_true(self):
        c = change(
            "aws_s3_bucket_public_access_block",
            ["create"],
            {"block_public_acls": True, "block_public_policy": True, "ignore_public_acls": True, "restrict_public_buckets": True},
        )
        self.assertEqual(rules_for(c), [])

    def test_bucket_policy_wildcard(self):
        policy = json.dumps(
            {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]}
        )
        self.assertEqual(
            rules_for(change("aws_s3_bucket_policy", ["create"], {"policy": policy})),
            ["s3-policy-principal-wildcard"],
        )

    def test_bucket_policy_wildcard_with_condition_clean(self):
        policy = {
            "Statement": [
                {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "true"}}}
            ]
        }
        self.assertEqual(rules_for(change("aws_s3_bucket_policy", ["create"], {"policy": policy})), [])

    def test_bucket_policy_specific_principal_clean(self):
        policy = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:root"}, "Action": "s3:GetObject", "Resource": "*"}]}
        self.assertEqual(rules_for(change("aws_s3_bucket_policy", ["create"], {"policy": policy})), [])


class IamRuleTests(unittest.TestCase):
    def test_wildcard_admin(self):
        policy = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        self.assertEqual(rules_for(change("aws_iam_policy", ["create"], {"policy": json.dumps(policy)})), ["iam-wildcard-admin"])

    def test_wildcard_action_specific_resource(self):
        policy = {"Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": "arn:aws:s3:::b/*"}]}
        self.assertEqual(rules_for(change("aws_iam_policy", ["create"], {"policy": json.dumps(policy)})), ["iam-wildcard-action"])

    def test_deny_wildcard_ignored(self):
        policy = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
        self.assertEqual(rules_for(change("aws_iam_policy", ["create"], {"policy": json.dumps(policy)})), [])

    def test_policy_document(self):
        c = change(
            "aws_iam_policy_document",
            ["create"],
            {"statement": [{"effect": "Allow", "actions": ["*"], "resources": ["*"]}]},
        )
        self.assertEqual(rules_for(c), ["iam-wildcard-admin"])

    def test_admin_attachment(self):
        c = change(
            "aws_iam_role_policy_attachment",
            ["create"],
            {"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        )
        self.assertEqual(rules_for(c), ["iam-admin-attachment"])

    def test_custom_policy_attachment_clean(self):
        c = change("aws_iam_role_policy_attachment", ["create"], {"policy_arn": "arn:aws:iam::123:policy/deploy"})
        self.assertEqual(rules_for(c), [])


class DatabaseRuleTests(unittest.TestCase):
    def test_public_db(self):
        self.assertEqual(
            rules_for(change("aws_db_instance", ["update"], {"publicly_accessible": True})),
            ["db-publicly-accessible"],
        )

    def test_unencrypted_db(self):
        self.assertEqual(
            rules_for(change("aws_db_instance", ["update"], {"storage_encrypted": False})),
            ["storage-unencrypted"],
        )

    def test_skip_snapshot_and_no_backups(self):
        c = change("aws_db_instance", ["create"], {"skip_final_snapshot": True, "backup_retention_period": 0})
        self.assertEqual(rules_for(c), ["db-skip-final-snapshot", "db-no-backups"])

    def test_rds_cluster_public(self):
        self.assertEqual(
            rules_for(change("aws_rds_cluster", ["create"], {"publicly_accessible": True})),
            ["db-publicly-accessible"],
        )

    def test_ebs_unencrypted(self):
        self.assertEqual(rules_for(change("aws_ebs_volume", ["create"], {"encrypted": False})), ["storage-unencrypted"])


class KmsAndSecretRuleTests(unittest.TestCase):
    def test_kms_rotation_off(self):
        self.assertEqual(rules_for(change("aws_kms_key", ["create"], {"enable_key_rotation": False})), ["kms-key-rotation-off"])

    def test_kms_rotation_missing(self):
        self.assertEqual(rules_for(change("aws_kms_key", ["create"], {})), ["kms-key-rotation-off"])

    def test_kms_rotation_on_clean(self):
        self.assertEqual(rules_for(change("aws_kms_key", ["create"], {"enable_key_rotation": True})), [])

    def test_lambda_secret(self):
        c = change("aws_lambda_function", ["update"], {"environment": [{"variables": {"DB_PASSWORD": "s3cr3t"}}]})
        findings = analyse_change(c)
        self.assertEqual([f.rule for f in findings], ["secret-in-plan"])
        self.assertIn("DB_PASSWORD", findings[0].message)

    def test_lambda_reference_not_secret(self):
        c = change(
            "aws_lambda_function",
            ["update"],
            {"environment": [{"variables": {"DB_PASSWORD": "{{resolve:secretsmanager:db:SecretString:password}}"}}]},
        )
        self.assertEqual(rules_for(c), [])

    def test_lambda_non_secret_name(self):
        c = change("aws_lambda_function", ["update"], {"environment": [{"variables": {"LOG_LEVEL": "info"}}]})
        self.assertEqual(rules_for(c), [])

    def test_ecs_task_definition_secret(self):
        c = change(
            "aws_ecs_task_definition",
            ["create"],
            {"container_definitions": json.dumps([{"name": "app", "environment": [{"name": "API_TOKEN", "value": "abc123"}]}])},
        )
        self.assertEqual(rules_for(c), ["secret-in-plan"])

    def test_ecs_task_definition_reference_not_secret(self):
        c = change(
            "aws_ecs_task_definition",
            ["create"],
            {"container_definitions": json.dumps([{"name": "app", "environment": [{"name": "API_TOKEN", "value": "arn:aws:ssm:us-east-1:1:parameter/x"}]}])},
        )
        self.assertEqual(rules_for(c), [])


class AnalyseTests(unittest.TestCase):
    def test_sorted_by_severity(self):
        changes = [
            change("aws_kms_key", ["create"], {"enable_key_rotation": False}, address="aws_kms_key.a"),
            change("aws_s3_bucket", ["update"], {"acl": "public-read"}, address="aws_s3_bucket.b"),
        ]
        findings = analyse(changes)
        self.assertEqual([f.severity for f in findings], ["high", "low"])

    def test_sort_is_stable_on_address(self):
        findings = sort_findings(
            [
                type("F", (), {"severity": "high", "address": "b", "rule": "r", "attribute": "", "message": "", "as_dict": lambda s: {}})(),
                type("F", (), {"severity": "high", "address": "a", "rule": "r", "attribute": "", "message": "", "as_dict": lambda s: {}})(),
            ]
        )
        self.assertEqual([f.address for f in findings], ["a", "b"])


if __name__ == "__main__":
    unittest.main()
