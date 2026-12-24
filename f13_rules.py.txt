"""Rules for tfplanvet. Each rule reads one ResourceChange from a plan JSON."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional

from .plan import ResourceChange, first_block

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

WORLD_CIDRS = ("0.0.0.0/0", "::/0")
WEB_PORTS = {80, 443}

SECRET_NAME = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)",
    re.IGNORECASE,
)

STATEFUL_TYPES = {
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_s3_bucket",
    "aws_ebs_volume",
    "aws_efs_file_system",
    "aws_dynamodb_table",
    "aws_elasticache_cluster",
    "aws_elasticache_replication_group",
    "aws_kms_key",
    "aws_redshift_cluster",
    "aws_s3_bucket_object",
    "aws_rds_cluster_instance",
    "google_sql_database_instance",
    "google_storage_bucket",
    "google_compute_disk",
    "azurerm_storage_account",
    "azurerm_mssql_database",
    "azurerm_postgresql_server",
    "azurerm_linux_virtual_machine",
    "azurerm_windows_virtual_machine",
}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    address: str
    attribute: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "address": self.address,
            "attribute": self.attribute,
        }


RULE_SEVERITY: Dict[str, str] = {
    "delete-resource": "medium",
    "replace-resource": "medium",
    "replace-stateful": "high",
    "delete-stateful": "high",
    "ingress-world-open": "high",
    "ingress-world-open-web": "medium",
    "s3-public-acl": "high",
    "s3-public-access-block-disabled": "high",
    "s3-policy-principal-wildcard": "high",
    "iam-wildcard-admin": "high",
    "iam-wildcard-action": "medium",
    "iam-admin-attachment": "high",
    "db-publicly-accessible": "high",
    "storage-unencrypted": "medium",
    "db-skip-final-snapshot": "medium",
    "db-no-backups": "medium",
    "kms-key-rotation-off": "low",
    "secret-in-plan": "high",
}

RULE_IDS = list(RULE_SEVERITY.keys())


def _finding(rule: str, address: str, message: str, attribute: str = "") -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        address=address,
        attribute=attribute,
    )


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _parse_json_document(value: Any) -> Optional[Any]:
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str):
        return None
    try:
        return json.loads(value)
    except (json.JSONDecodeError, ValueError):
        return None


def _statements(document: Any) -> List[Dict[str, Any]]:
    """Return the statement dicts of an IAM policy document in either shape."""
    if isinstance(document, str):
        document = _parse_json_document(document)
    if not isinstance(document, dict):
        return []
    if "Statement" in document or "statement" in document:
        raw = document.get("Statement", document.get("statement"))
        return [s for s in _as_list(raw) if isinstance(s, dict)]
    return []


def _values(value: Any) -> List[str]:
    return [str(v) for v in _as_list(value)]


def _contains_world(cidrs: Any) -> bool:
    return any(c in WORLD_CIDRS for c in _values(cidrs))


def _port_text(from_port: Any, to_port: Any) -> str:
    if from_port == to_port:
        return str(from_port)
    return f"{from_port}-{to_port}"


def _ports_cover_web_only(from_port: Any, to_port: Any) -> bool:
    try:
        low = int(from_port)
        high = int(to_port)
    except (TypeError, ValueError):
        return False
    if low < 0 or high < low:
        return False
    return all(port in WEB_PORTS for port in range(low, high + 1))


def _check_ingress(change: ResourceChange, out: List[Finding]) -> None:
    after = change.effective
    if change.type == "aws_security_group":
        blocks = _as_list(after.get("ingress"))
        for block in blocks:
            if not isinstance(block, dict):
                continue
            if _contains_world(block.get("cidr_blocks")) or _contains_world(block.get("ipv6_cidr_blocks")):
                _ingress_finding(change, block, out)
        return
    if change.type in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
        if change.type == "aws_security_group_rule" and after.get("type") != "ingress":
            return
        if _contains_world(after.get("cidr_blocks")) or _contains_world(after.get("cidr_ipv4")) or _contains_world(after.get("cidr_ipv6")):
            _ingress_finding(change, after, out)


def _ingress_finding(change: ResourceChange, block: Dict[str, Any], out: List[Finding]) -> None:
    from_port = block.get("from_port")
    to_port = block.get("to_port")
    protocol = block.get("protocol", block.get("ip_protocol", "tcp"))
    port_text = _port_text(from_port, to_port)
    if str(protocol).lower() in ("-1", "all") or from_port is None or to_port is None:
        port_text = "all ports"
    elif from_port == 0 and to_port == 0:
        port_text = "all ports"
    if _ports_cover_web_only(from_port, to_port):
        out.append(
            _finding(
                "ingress-world-open-web",
                change.address,
                f"ingress is open to the internet on port {port_text}",
                "ingress",
            )
        )
    else:
        out.append(
            _finding(
                "ingress-world-open",
                change.address,
                f"ingress is open to 0.0.0.0/0 on port {port_text}",
                "ingress",
            )
        )


def _check_s3(change: ResourceChange, out: List[Finding]) -> None:
    after = change.effective
    if change.type in ("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl = after.get("acl")
        if acl in ("public-read", "public-read-write"):
            out.append(
                _finding(
                    "s3-public-acl",
                    change.address,
                    f"bucket ACL is {acl}; anyone can read the bucket",
                    "acl",
                )
            )
    if change.type == "aws_s3_bucket_public_access_block":
        flags = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
        disabled = [flag for flag in flags if after.get(flag) is False]
        if disabled:
            out.append(
                _finding(
                    "s3-public-access-block-disabled",
                    change.address,
                    "public access block is disabled for: " + ", ".join(disabled),
                    "block_public_acls",
                )
            )
    if change.type == "aws_s3_bucket_policy":
        for statement in _statements(after.get("policy")):
            effect = str(statement.get("Effect", "")).lower()
            principal = statement.get("Principal")
            if effect != "allow":
                continue
            principal_wild = principal == "*" or (isinstance(principal, dict) and "*" in _as_list(principal.get("AWS")))
            if principal_wild and not statement.get("Condition"):
                out.append(
                    _finding(
                        "s3-policy-principal-wildcard",
                        change.address,
                        "bucket policy allows any principal with no condition",
                        "policy",
                    )
                )
                break


def _check_iam(change: ResourceChange, out: List[Finding]) -> None:
    after = change.effective
    if change.type in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
        for statement in _statements(after.get("policy")):
            if str(statement.get("Effect", "")).lower() != "allow":
                continue
            actions = _values(statement.get("Action"))
            resources = _values(statement.get("Resource"))
            if "*" in actions and "*" in resources:
                out.append(
                    _finding(
                        "iam-wildcard-admin",
                        change.address,
                        "policy allows Action * on Resource *",
                        "policy",
                    )
                )
                break
            if "*" in actions:
                out.append(
                    _finding(
                        "iam-wildcard-action",
                        change.address,
                        "policy allows Action * on specific resources",
                        "policy",
                    )
                )
                break
    if change.type == "aws_iam_policy_document":
        for statement in _as_list(after.get("statement")):
            if not isinstance(statement, dict):
                continue
            if str(statement.get("effect", "")).lower() != "allow":
                continue
            actions = _values(statement.get("actions"))
            resources = _values(statement.get("resources"))
            if "*" in actions and "*" in resources:
                out.append(
                    _finding(
                        "iam-wildcard-admin",
                        change.address,
                        "policy document allows Action * on Resource *",
                        "statement",
                    )
                )
                break
            if "*" in actions:
                out.append(
                    _finding(
                        "iam-wildcard-action",
                        change.address,
                        "policy document allows Action * on specific resources",
                        "statement",
                    )
                )
                break
    if change.type in (
        "aws_iam_role_policy_attachment",
        "aws_iam_user_policy_attachment",
        "aws_iam_group_policy_attachment",
        "aws_iam_policy_attachment",
    ):
        arn = str(after.get("policy_arn", ""))
        if arn.endswith(":policy/AdministratorAccess") or arn.endswith(":policy/PowerUserAccess"):
            out.append(
                _finding(
                    "iam-admin-attachment",
                    change.address,
                    "managed policy grants broad admin access: " + arn.rsplit("/", 1)[-1],
                    "policy_arn",
                )
            )


def _check_database(change: ResourceChange, out: List[Finding]) -> None:
    after = change.effective
    if change.type in ("aws_db_instance", "aws_rds_cluster", "aws_redshift_cluster"):
        if after.get("publicly_accessible") is True:
            out.append(
                _finding(
                    "db-publicly-accessible",
                    change.address,
                    "database is publicly accessible",
                    "publicly_accessible",
                )
            )
        if after.get("storage_encrypted") is False:
            out.append(
                _finding(
                    "storage-unencrypted",
                    change.address,
                    "database storage encryption is disabled",
                    "storage_encrypted",
                )
            )
    if change.type == "aws_db_instance":
        if after.get("skip_final_snapshot") is True:
            out.append(
                _finding(
                    "db-skip-final-snapshot",
                    change.address,
                    "final snapshot is skipped when the database is deleted",
                    "skip_final_snapshot",
                )
            )
        if after.get("backup_retention_period") == 0:
            out.append(
                _finding(
                    "db-no-backups",
                    change.address,
                    "automated backups are disabled (backup_retention_period = 0)",
                    "backup_retention_period",
                )
            )
    if change.type == "aws_ebs_volume" and after.get("encrypted") is False:
        out.append(
            _finding(
                "storage-unencrypted",
                change.address,
                "EBS volume encryption is disabled",
                "encrypted",
            )
        )


def _check_kms(change: ResourceChange, out: List[Finding]) -> None:
    after = change.effective
    if change.type != "aws_kms_key":
        return
    if after.get("enable_key_rotation") is not True:
        out.append(
            _finding(
                "kms-key-rotation-off",
                change.address,
                "automatic key rotation is not enabled",
                "enable_key_rotation",
            )
        )


def _looks_like_secret(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if value.startswith("{{resolve:") or value.startswith("arn:"):
        return False
    return True


def _check_secrets(change: ResourceChange, out: List[Finding]) -> None:
    after = change.effective
    pairs: List[tuple] = []
    if change.type == "aws_lambda_function":
        env = first_block(after.get("environment"))
        variables = env.get("variables") if isinstance(env, dict) else None
        if isinstance(variables, dict):
            pairs.extend(variables.items())
    if change.type in ("aws_ecs_task_definition", "aws_ecs_task_set"):
        definitions = _parse_json_document(after.get("container_definitions"))
        for container in _as_list(definitions):
            if not isinstance(container, dict):
                continue
            for item in _as_list(container.get("environment")):
                if isinstance(item, dict) and "name" in item:
                    pairs.append((item.get("name"), item.get("value")))
    for name, value in pairs:
        if isinstance(name, str) and SECRET_NAME.search(name) and _looks_like_secret(value):
            out.append(
                _finding(
                    "secret-in-plan",
                    change.address,
                    f"environment variable {name} holds a literal secret in the plan",
                    f"environment.{name}",
                )
            )


def analyse_change(change: ResourceChange) -> List[Finding]:
    out: List[Finding] = []
    actions = change.actions
    if not actions or actions == ["no-op"] or actions == ["read"]:
        return out

    stateful = change.type in STATEFUL_TYPES
    if change.is_delete:
        if stateful:
            out.append(
                _finding(
                    "delete-stateful",
                    change.address,
                    f"{change.type} will be destroyed; state in it is not recoverable",
                    "",
                )
            )
        else:
            out.append(_finding("delete-resource", change.address, f"{change.type} will be destroyed", ""))
        return out

    if change.is_replace:
        if stateful:
            out.append(
                _finding(
                    "replace-stateful",
                    change.address,
                    f"{change.type} will be replaced (delete then create); data is lost",
                    "",
                )
            )
        else:
            out.append(
                _finding(
                    "replace-resource",
                    change.address,
                    f"{change.type} will be replaced (delete then create)",
                    "",
                )
            )

    _check_ingress(change, out)
    _check_s3(change, out)
    _check_iam(change, out)
    _check_database(change, out)
    _check_kms(change, out)
    _check_secrets(change, out)
    return out


def analyse(changes: Iterable[ResourceChange]) -> List[Finding]:
    findings: List[Finding] = []
    for change in changes:
        findings.extend(analyse_change(change))
    return sort_findings(findings)


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.address, f.rule, f.attribute),
    )
