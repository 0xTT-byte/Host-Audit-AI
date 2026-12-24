"""Tests for Phase 2 deterministic security rule registry and all 31 rules."""

from __future__ import annotations

from pathlib import Path

import pytest

import host_audit_ai.engine.rules  # noqa: F401
from host_audit_ai.collectors.framing import decode_envelope
from host_audit_ai.engine import RuleRegistry, evaluate, load_default_baseline
from host_audit_ai.models.finding import Severity
from host_audit_ai.parsers import parse_envelope

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "phase2"

EXPECTED_RULE_IDS = {
    "SSH-001",
    "SSH-002",
    "SSH-003",
    "SSH-004",
    "SSH-005",
    "SSH-006",
    "USR-001",
    "USR-002",
    "EXP-001",
    "EXP-002",
    "FW-001",
    "FW-002",
    "SYS-001",
    "SYS-002",
    "SYS-003",
    "SYS-004",
    "PRV-001",
    "PRV-002",
    "PRV-003",
    "PRV-004",
    "FS-001",
    "FS-002",
    "FS-003",
    "CRN-001",
    "CNT-001",
    "CNT-002",
    "CNT-003",
    "CNT-004",
    "IOC-001",
    "IOC-002",
    "IOC-003",
}


def test_rule_registry_count_and_metadata() -> None:
    assert RuleRegistry.count() >= 25
    assert RuleRegistry.count() == len(EXPECTED_RULE_IDS)
    registered_ids = {meta.rule_id for meta, _ in RuleRegistry.all_rules()}
    assert registered_ids == EXPECTED_RULE_IDS


@pytest.mark.parametrize("rule_id", sorted(EXPECTED_RULE_IDS))
def test_each_rule_triggers_on_vulnerable_and_is_clean_on_hardened(rule_id: str) -> None:
    baseline = load_default_baseline()

    hardened_env = decode_envelope((FIXTURES_DIR / "ubuntu_hardened.raw").read_bytes())
    hardened_snap = parse_envelope(hardened_env)
    hardened_report = evaluate(hardened_snap, baseline)
    hardened_ids = {f.rule_id for f in hardened_report.findings}
    assert rule_id not in hardened_ids

    vuln_env = decode_envelope((FIXTURES_DIR / "ubuntu_vulnerable.raw").read_bytes())
    vuln_snap = parse_envelope(vuln_env)
    vuln_report = evaluate(vuln_snap, baseline)
    matching = [f for f in vuln_report.findings if f.rule_id == rule_id]
    assert len(matching) >= 1, f"Expected rule {rule_id} to trigger on ubuntu_vulnerable.raw"

    for f in matching:
        assert len(f.fingerprint) >= 16
        assert isinstance(f.severity, Severity)
        assert f.evidence
        assert f.target


def test_hardened_ubuntu_produces_zero_findings() -> None:
    baseline = load_default_baseline()
    env = decode_envelope((FIXTURES_DIR / "ubuntu_hardened.raw").read_bytes())
    snap = parse_envelope(env)
    report = evaluate(snap, baseline)
    assert report.findings == []
    assert report.summary.total_findings == 0


def test_rule_metadata_validity() -> None:
    for meta, _ in RuleRegistry.all_rules():
        assert meta.title
        assert meta.category in {
            "ssh",
            "identity",
            "exposure",
            "firewall",
            "kernel",
            "privesc",
            "filesystem",
            "cron",
            "containers",
            "ioc",
        }
        assert meta.cis_ref or meta.mitre_attack


def test_phase2_rule_regression_fixes() -> None:
    """Regression tests for v1.1.0 Phase 2 rule engine fixes."""
    from datetime import UTC, datetime

    from host_audit_ai.engine.evaluator import evaluate
    from host_audit_ai.engine.policy import load_default_baseline
    from host_audit_ai.models.snapshot import (
        ContainerInstance,
        ContainerState,
        FilePermCheck,
        HostMetadata,
        HostSnapshot,
        IocSurface,
        ListeningSocket,
        ProcessEntry,
        SshdConfig,
        SudoRule,
    )

    now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)

    # 1. IOC-001 fingerprint must be stable across PID restarts
    snap_pid1 = HostSnapshot(
        collected_at=now,
        metadata=HostMetadata(hostname="h1"),
        ioc=IocSurface(
            deleted_binary_processes=[
                ProcessEntry(
                    pid=101,
                    user="www-data",
                    command="/tmp/evil (deleted)",  # noqa: S108
                    deleted_binary=True,
                )
            ]
        ),
    )
    snap_pid2 = HostSnapshot(
        collected_at=now,
        metadata=HostMetadata(hostname="h1"),
        ioc=IocSurface(
            deleted_binary_processes=[
                ProcessEntry(
                    pid=9999,
                    user="www-data",
                    command="/tmp/evil (deleted)",  # noqa: S108
                    deleted_binary=True,
                )
            ]
        ),
    )
    baseline = load_default_baseline()
    r1 = evaluate(snap_pid1, baseline)
    r2 = evaluate(snap_pid2, baseline)
    fp1 = [f.fingerprint for f in r1.findings if f.rule_id == "IOC-001"]
    fp2 = [f.fingerprint for f in r2.findings if f.rule_id == "IOC-001"]
    assert len(fp1) == 1 and fp1 == fp2

    # 2. PRV-004 older libcap format (`path = cap_setuid+ep`) & deterministic capability ordering
    # 3. PRV-002 ignores negated `!/usr/bin/vim`, catches inline `NOPASSWD: /usr/bin/find`
    # 4. EXP-002 catches port 3307 (no blind spot)
    # 5. FS-001 catches 0620 shadow, FS-002 catches 0664 group-writable /etc/passwd,
    #    FS-003 skips regular files (is_dir=False)
    # 6. CNT-004 catches /run/docker.sock and /etc/shadow
    snap = HostSnapshot(
        collected_at=now,
        metadata=HostMetadata(hostname="h2"),
        capabilities=["/usr/bin/python3 = cap_sys_admin,cap_setuid+ep"],
        sudo_rules=[
            SudoRule(
                user_or_group="alice",
                hosts="ALL",
                run_as="ALL",
                commands=["!/usr/bin/vim", "NOPASSWD: /usr/bin/find"],
                nopasswd=True,
            )
        ],
        listening_sockets=[
            ListeningSocket(protocol="tcp", local_address="0.0.0.0", local_port=3307)  # noqa: S104
        ],
        file_permissions=[
            FilePermCheck(
                path="/etc/shadow", permissions="620", owner="root", group="shadow", is_dir=False
            ),
            FilePermCheck(
                path="/etc/passwd", permissions="664", owner="root", group="root", is_dir=False
            ),
            FilePermCheck(
                path="/etc/crontab",
                permissions="666",
                owner="root",
                group="root",
                is_world_writable=True,
                is_dir=False,
            ),
        ],
        containers=ContainerState(
            running_containers=[
                ContainerInstance(
                    id="c1",
                    name="escape",
                    image="alpine",
                    mounts=["/run/docker.sock", "/etc/shadow/"],
                )
            ]
        ),
        sshd_config=SshdConfig(
            permit_root_login="no",
            password_authentication=False,
            raw_options={"allowtcpforwarding": "yes"},
        ),
    )

    # Override SSH-005 to disallow TCP forwarding
    strict_baseline = baseline.model_copy(deep=True)
    strict_baseline.rules["SSH-005"].params["allow_tcp_forwarding"] = False
    rep = evaluate(snap, strict_baseline)
    by_rule: dict[str, list[str]] = {}
    for f in rep.findings:
        by_rule.setdefault(f.rule_id, []).append(f.target)

    assert "PRV-004" in by_rule
    assert "cap_setuid" in [f.title for f in rep.findings if f.rule_id == "PRV-004"][0]
    assert by_rule["PRV-002"] == ["sudoers:alice:find"]  # !vim ignored, find caught
    assert by_rule["EXP-002"] == ["0.0.0.0:3307"]  # noqa: S104
    assert by_rule["FS-001"] == ["/etc/shadow"]
    assert set(by_rule["FS-002"]) == {"/etc/passwd", "/etc/crontab"}
    assert "FS-003" not in by_rule  # regular file /etc/crontab (is_dir=False) not flagged as dir
    assert set(by_rule["CNT-004"]) == {
        "container:escape:/run/docker.sock",
        "container:escape:/etc/shadow",
    }
    assert by_rule["SSH-005"] == ["sshd:AllowTcpForwarding"]
