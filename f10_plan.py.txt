"""Read a Terraform plan JSON (terraform show -json planfile) into flat records."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, List


class PlanError(ValueError):
    """The file is not a Terraform plan JSON document."""


@dataclass
class ResourceChange:
    address: str
    type: str
    name: str
    provider: str
    actions: List[str]
    before: Dict[str, Any]
    after: Dict[str, Any]
    after_unknown: Dict[str, Any]

    @property
    def is_delete(self) -> bool:
        return "delete" in self.actions and "create" not in self.actions

    @property
    def is_replace(self) -> bool:
        return "delete" in self.actions and "create" in self.actions

    @property
    def is_create(self) -> bool:
        return self.actions == ["create"]

    @property
    def effective(self) -> Dict[str, Any]:
        """The attributes that describe the state after the apply."""
        if self.is_delete:
            return self.before if isinstance(self.before, dict) else {}
        return self.after if isinstance(self.after, dict) else {}


def load_plan(path: str) -> List[ResourceChange]:
    with open(path, "r", encoding="utf-8") as handle:
        try:
            document = json.load(handle)
        except json.JSONDecodeError as exc:
            raise PlanError(f"{path}: not valid JSON ({exc.msg})") from exc
    return parse_plan(document)


def parse_plan(document: Any) -> List[ResourceChange]:
    if not isinstance(document, dict) or "resource_changes" not in document:
        raise PlanError("not a Terraform plan JSON: missing resource_changes")
    changes = document.get("resource_changes")
    if changes is None:
        return []
    if not isinstance(changes, list):
        raise PlanError("not a Terraform plan JSON: resource_changes is not a list")

    records: List[ResourceChange] = []
    for entry in changes:
        if not isinstance(entry, dict):
            continue
        change = entry.get("change") or {}
        actions = change.get("actions") or []
        if not isinstance(actions, list):
            actions = []
        records.append(
            ResourceChange(
                address=str(entry.get("address", "")),
                type=str(entry.get("type", "")),
                name=str(entry.get("name", "")),
                provider=str(entry.get("provider_name", "")),
                actions=[str(a) for a in actions],
                before=change.get("before") or {},
                after=change.get("after") or {},
                after_unknown=change.get("after_unknown") or {},
            )
        )
    return records


def first_block(value: Any) -> Dict[str, Any]:
    """Return the first element of a Terraform block list, or {}."""
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                return item
        return {}
    if isinstance(value, dict):
        return value
    return {}


def is_unknown(node: Any, *path: str) -> bool:
    """True when the plan marks this attribute (or an ancestor) as unknown."""
    for part in path:
        if node is True:
            return True
        if isinstance(node, list):
            node = node[0] if node else None
        if not isinstance(node, dict):
            return False
        node = node.get(part)
    return node is True
