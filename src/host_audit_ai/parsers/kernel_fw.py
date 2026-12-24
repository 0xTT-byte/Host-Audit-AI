"""Pure parser for sysctl settings and firewall rulesets."""

from __future__ import annotations

from host_audit_ai.models.snapshot import FirewallState, ParseWarning, SysctlEntry


def parse_sysctl(raw_text: str, warnings: list[ParseWarning]) -> list[SysctlEntry]:
    """Parse sysctl key-value lines into SysctlEntry list."""
    entries: list[SysctlEntry] = []

    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        if "=" in line:
            k, v = line.split("=", 1)
            entries.append(SysctlEntry(key=k.strip(), value=v.strip()))
        elif ":" in line:
            k, v = line.split(":", 1)
            entries.append(SysctlEntry(key=k.strip(), value=v.strip()))

    return entries


def parse_firewall(raw_text: str, warnings: list[ParseWarning]) -> FirewallState:
    """Parse firewall ruleset output (nftables, ufw, iptables) into FirewallState."""
    rules_summary: list[str] = []
    docker_user_bypasses = False

    lines = [line.strip() for line in raw_text.splitlines() if line.strip()]

    has_nft_header = any("=== NFTABLE RULESET ===" in line for line in lines)
    has_ufw_header = any("=== UFW STATUS ===" in line for line in lines)
    has_iptables_header = any("=== IPTABLES" in line for line in lines)

    section = ""
    docker_user_lines: list[str] = []
    ufw_active = False
    ufw_inactive = False
    nft_active = False
    iptables_active = False
    generic_active = False
    nft_in_nat_chain = False

    for line in lines:
        if line == "=== NFTABLE RULESET ===":
            section = "nft"
            nft_in_nat_chain = False
            continue
        if line == "=== UFW STATUS ===":
            section = "ufw"
            continue
        if line == "=== IPTABLES RULES ===":
            section = "iptables"
            continue
        if line == "=== IPTABLES DOCKER-USER CHAIN ===":
            section = "docker_user"
            continue
        if line.startswith("==="):
            section = ""
            continue

        if section == "docker_user":
            docker_user_lines.append(line)
            continue

        rules_summary.append(line)
        if section == "ufw":
            lower = line.lower()
            if lower.startswith("status: inactive"):
                ufw_inactive = True
            elif lower.startswith("status: active"):
                ufw_active = True
        elif section == "nft":
            lower = line.lower()
            if lower.startswith("chain "):
                nft_in_nat_chain = False
            elif lower.startswith("type nat "):
                nft_in_nat_chain = True
            elif lower == "}":
                nft_in_nat_chain = False
            elif not nft_in_nat_chain:
                if "policy drop" in lower or "policy reject" in lower:
                    nft_active = True
                elif not lower.startswith(("table ", "type ", "flush ", "#")):
                    # Actual filter rule statement inside a non-NAT chain
                    nft_active = True
        elif section == "iptables":
            if line.startswith(("-P INPUT DROP", "-P INPUT REJECT")) or (
                line.startswith("-A ") and not line.startswith("-A DOCKER")
            ):
                iptables_active = True
        else:
            # Generic fallback when headers aren't present
            if not line.startswith("Status: inactive"):
                generic_active = True

    # Prefer the actively enforcing backend; fall back to detected header order
    if ufw_active:
        backend = "ufw"
        active = True
    elif nft_active:
        backend = "nftables"
        active = True
    elif iptables_active:
        backend = "iptables"
        active = True
    elif generic_active:
        backend = "none"
        active = True
    else:
        active = False
        if has_ufw_header and ufw_inactive:
            backend = "ufw"
        elif has_nft_header:
            backend = "nftables"
        elif has_ufw_header:
            backend = "ufw"
        elif has_iptables_header:
            backend = "iptables"
        else:
            backend = "none"

    rules_summary = [line for line in rules_summary if not line.startswith("Status: inactive")][:50]

    # Real `iptables -S DOCKER-USER` outputs `-N DOCKER-USER` followed by `-A DOCKER-USER ...`
    docker_user_rules = [line for line in docker_user_lines if line.startswith("-A DOCKER-USER")]
    if len(docker_user_rules) == 1 and "-j RETURN" in docker_user_rules[0]:
        docker_user_bypasses = True

    return FirewallState(
        backend=backend,
        active=active,
        rules_summary=rules_summary,
        docker_user_bypasses=docker_user_bypasses,
    )
