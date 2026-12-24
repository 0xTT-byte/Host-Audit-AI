"""Baseline policy and waiver configuration loader."""

from __future__ import annotations

import importlib.resources
from pathlib import Path
from typing import Any

import yaml

from host_audit_ai.models.policy import BaselinePolicy, BaselineRuleOverride, WaiverRule


def _normalize_policy_dict(raw_data: dict[str, Any]) -> dict[str, Any]:
    """Ensure each rule entry in raw YAML dictionary includes its rule_id and uppercase severity."""
    normalized = dict(raw_data)
    raw_rules = raw_data.get("rules")
    if raw_rules is None and "rules" in raw_data:
        normalized["rules"] = {}
    elif isinstance(raw_rules, dict):
        rules_copy: dict[str, Any] = {}
        for r_id, r_cfg in raw_rules.items():
            if isinstance(r_cfg, dict):
                entry = dict(r_cfg)
                entry.setdefault("rule_id", r_id)
                if entry.get("params") is None and "params" in entry:
                    entry["params"] = {}
                if isinstance(entry.get("severity_override"), str):
                    entry["severity_override"] = entry["severity_override"].upper()
                rules_copy[r_id] = entry
            else:
                rules_copy[r_id] = r_cfg
        normalized["rules"] = rules_copy
    return normalized


def load_default_baseline() -> BaselinePolicy:
    """Load the built-in default hardening baseline packaged with the distribution."""
    ref = importlib.resources.files("host_audit_ai.engine.baselines").joinpath("default.yaml")
    data = yaml.safe_load(ref.read_text(encoding="utf-8"))
    return BaselinePolicy.model_validate(_normalize_policy_dict(data))


def load_baseline(
    path: Path | str | None = None, merge_with_default: bool = True
) -> BaselinePolicy:
    """Load a custom baseline YAML file, optionally merging onto the default baseline."""
    default_policy = load_default_baseline()
    if path is None:
        return default_policy

    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Baseline file not found: {file_path}")

    content = file_path.read_text(encoding="utf-8")
    raw_data = yaml.safe_load(content)
    if not isinstance(raw_data, dict):
        raise ValueError(f"Invalid YAML baseline structure in {file_path}")

    normalized = _normalize_policy_dict(raw_data)
    if not merge_with_default:
        return BaselinePolicy.model_validate(normalized)

    # Validate custom YAML strictly (enforcing extra="forbid" and field types) before merging
    normalized.setdefault("name", default_policy.name)
    normalized.setdefault("description", default_policy.description)
    custom_policy = BaselinePolicy.model_validate(normalized)

    # Merge validated custom overrides onto default policy
    merged_rules: dict[str, BaselineRuleOverride] = dict(default_policy.rules)
    raw_rules = raw_data.get("rules") or {}

    for r_id, custom_override in custom_policy.rules.items():
        existing = merged_rules.get(r_id)
        raw_entry = raw_rules.get(r_id) if isinstance(raw_rules, dict) else {}
        if existing is None:
            merged_rules[r_id] = custom_override
        else:
            enabled = (
                custom_override.enabled
                if isinstance(raw_entry, dict) and "enabled" in raw_entry
                else existing.enabled
            )
            sev_override = (
                custom_override.severity_override
                if isinstance(raw_entry, dict) and "severity_override" in raw_entry
                else existing.severity_override
            )
            params = dict(existing.params)
            params.update(custom_override.params)
            merged_rules[r_id] = BaselineRuleOverride(
                rule_id=r_id,
                enabled=enabled,
                severity_override=sev_override,
                params=params,
            )

    return BaselinePolicy(
        schema_version=custom_policy.schema_version,
        name=custom_policy.name,
        description=custom_policy.description,
        rules=merged_rules,
    )


def load_waivers(path: Path | str | None = None) -> list[WaiverRule]:
    """Load waiver exception rules from a YAML file."""
    if path is None:
        return []

    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Waiver file not found: {file_path}")

    raw_data = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    if raw_data is None:
        return []
    if not isinstance(raw_data, dict):
        raise ValueError(f"Invalid waiver YAML root in {file_path}: expected mapping")

    waivers_list = raw_data.get("waivers", [])
    if waivers_list is None:
        return []
    if not isinstance(waivers_list, list):
        raise ValueError(f"Invalid 'waivers' field in {file_path}: expected list")

    waivers: list[WaiverRule] = []
    for idx, item in enumerate(waivers_list):
        if not isinstance(item, dict):
            raise ValueError(f"Invalid waiver entry at index {idx} in {file_path}: expected dict")
        waivers.append(WaiverRule.model_validate(item))

    return waivers
