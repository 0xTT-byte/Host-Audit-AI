"""Playwright headless Chromium tests for the interactive HTML audit report exporter."""

from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from host_audit_ai.collectors.framing import decode_envelope
from host_audit_ai.engine import evaluate, load_default_baseline
from host_audit_ai.exporters import export_report
from host_audit_ai.models.finding import DriftStatus, Evidence, Finding, Severity
from host_audit_ai.models.policy import WaiverRule
from host_audit_ai.models.triage import (
    AdvisoryMatch,
    RemediationArtifact,
    TriageReport,
    VerifiedEvidence,
)
from host_audit_ai.parsers import parse_envelope
from host_audit_ai.storage.diff import diff_runs

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "phase2"


def test_playwright_interactive_html_report_filters_theme_accordion_and_xss(
    tmp_path: Path,
) -> None:
    """Verify HTML report interactivity, theme toggle, responsive container, and XSS safety."""
    pw = pytest.importorskip("playwright.sync_api")

    hard_snap = parse_envelope(decode_envelope((FIXTURES_DIR / "ubuntu_hardened.raw").read_bytes()))
    vuln_snap = parse_envelope(
        decode_envelope((FIXTURES_DIR / "ubuntu_vulnerable.raw").read_bytes())
    )
    baseline = load_default_baseline()

    hard_rep = evaluate(hard_snap, baseline, as_of=date(2026, 12, 24))
    initial_vuln = evaluate(vuln_snap, baseline, as_of=date(2026, 12, 24))

    ssh001 = next(f for f in initial_vuln.findings if f.rule_id == "SSH-001")
    waiver = WaiverRule(
        fingerprint=ssh001.fingerprint,
        owner="secops",
        reason="Temporary bastion waiver",
        expires_at=date(2026, 12, 31),
    )
    vuln_rep = evaluate(vuln_snap, baseline, waivers=[waiver], as_of=date(2026, 12, 24))

    # Inject hostile XSS telemetry finding to prove strict HTML escaping in real browser DOM
    xss_finding = Finding(
        rule_id="IOC-999",
        title=(
            '<script>window.__xss_fired=true</script><img src=x onerror="window.__xss_fired=true">'
        ),
        severity=Severity.CRITICAL,
        category="ioc",
        target='proc:<svg onload="window.__xss_fired=true">',
        key_attribute="xss_probe",
        expected="inert text",
        actual="<script>window.__xss_fired=true</script>",
        evidence=[
            Evidence(
                source_section="ioc_surface",
                snippet="</pre><script>window.__xss_fired=true</script>",
            )
        ],
        fingerprint="e" * 64,
        drift_status=DriftStatus.NEW,
    )
    vuln_rep = vuln_rep.model_copy(update={"findings": [xss_finding, *vuln_rep.findings]})
    delta = diff_runs(hard_rep, vuln_rep)

    triage = TriageReport(
        run_id=vuln_rep.run_id,
        llm_model="ollama/deepseek-qwen-4b",
        created_at=datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC),
        executive_summary="Prioritize disabling root SSH password login and fixing shadow perms.",
        verified_evidence=[
            VerifiedEvidence(
                finding_fingerprint=ssh001.fingerprint,
                verified=True,
                live_observation="Confirmed PermitRootLogin yes in /etc/ssh/sshd_config",
                confidence="high",
            )
        ],
        advisories=[
            AdvisoryMatch(
                cve_id="CVE-2024-6387",
                reference_url="https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
                summary="regreSSHion signal handler race condition in OpenSSH",
                fixed_version="9.8p1",
            )
        ],
        artifacts=[
            RemediationArtifact(
                filename="harden-ssh.sh",
                language="bash",
                summary="Disable root SSH login",
                approved=False,
                sha256="a" * 64,
            )
        ],
    )

    html_doc = export_report(vuln_rep, "html", diff=delta, triage_runs=[triage])
    report_file = tmp_path / "audit_report.html"
    report_file.write_text(html_doc, encoding="utf-8")

    page_errors: list[str] = []
    console_errors: list[str] = []

    with pw.sync_playwright() as p:
        try:
            browser = p.chromium.launch(headless=True)
        except Exception as exc:  # pragma: no cover - environment without browser binary
            pytest.skip(f"Playwright Chromium binary unavailable: {exc}")

        try:
            context = browser.new_context(
                color_scheme="light",
                viewport={"width": 1280, "height": 900},
            )
            page = context.new_page()
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )

            page.goto(report_file.as_uri(), wait_until="load")

            # 1. Zero JS/CSP errors and zero XSS execution
            assert page_errors == []
            assert console_errors == []
            assert page.evaluate("() => window.__xss_fired ?? null") is None

            # 2. Triage, Drift Delta, and KPI sections rendered
            assert "Prioritize disabling root SSH" in (
                page.get_by_test_id("triage-executive-summary").text_content() or ""
            )
            assert page.get_by_test_id("diff-section").is_visible()
            total_rows = len(vuln_rep.findings)
            assert f"Showing {total_rows} of {total_rows} findings" in (
                page.get_by_test_id("visible-count").text_content() or ""
            )

            # 3. Accordion Expand/Collapse All behavior
            toggle_chains = page.get_by_test_id("toggle-all-chains")
            assert toggle_chains.get_attribute("aria-expanded") == "false"
            toggle_chains.click()
            assert toggle_chains.get_attribute("aria-expanded") == "true"
            open_count = page.locator("details.chain-item[open]").count()
            assert open_count == len(vuln_rep.exposure_chains)
            toggle_chains.click()
            assert toggle_chains.get_attribute("aria-expanded") == "false"
            assert page.locator("details.chain-item[open]").count() == 0

            # 4. Two-state dark mode toggle & revert-to-system persistence
            meta_before = page.locator('meta[name="color-scheme"]').get_attribute("content")
            assert meta_before == "light dark"
            page.get_by_test_id("theme-toggle").click()
            assert page.locator('meta[name="color-scheme"]').get_attribute("content") == "dark"
            assert page.evaluate('() => localStorage.getItem("host-audit-color-scheme")') == "dark"
            # Second click returns to system scheme ("light") -> removes localStorage pin
            page.get_by_test_id("theme-toggle").click()
            assert (
                page.locator('meta[name="color-scheme"]').get_attribute("content") == "light dark"
            )
            assert page.evaluate('() => localStorage.getItem("host-audit-color-scheme")') is None

            # 5. Severity pill, status select, and live search filtering
            crit_count = sum(1 for f in vuln_rep.findings if f.severity == Severity.CRITICAL)
            page.locator('[data-sev-filter="CRITICAL"]').click()
            assert f"Showing {crit_count} of {total_rows} findings" in (
                page.get_by_test_id("visible-count").text_content() or ""
            )

            # Reset to ALL, filter waived only -> should show strictly the 1 waived SSH-001 row
            page.locator('[data-sev-filter="ALL"]').click()
            page.get_by_test_id("status-filter").select_option("waived")
            assert f"Showing 1 of {total_rows} findings" in (
                page.get_by_test_id("visible-count").text_content() or ""
            )

            # Reset status, search for "IOC-999" -> 1 row
            page.get_by_test_id("status-filter").select_option("ALL")
            page.get_by_test_id("finding-search").fill("ioc-999")
            assert f"Showing 1 of {total_rows} findings" in (
                page.get_by_test_id("visible-count").text_content() or ""
            )

            # 6. Responsive @container (width < 640px) hides desktop thead
            page.set_viewport_size({"width": 480, "height": 800})
            thead_display = page.locator("#findings-table thead").evaluate(
                "(el) => getComputedStyle(el).display"
            )
            assert thead_display == "none"
        finally:
            browser.close()
