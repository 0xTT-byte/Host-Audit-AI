"""Pure parser for sshd_effective section into SshdConfig."""

from __future__ import annotations

import re

from host_audit_ai.models.snapshot import ParseWarning, SshdConfig

_KV_SPLIT_RE = re.compile(r"[\s=]+")


def _parse_sshd_block(lines: list[str], raw_options: dict[str, str], *, is_raw_file: bool) -> None:
    in_match_block = False
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        parts = _KV_SPLIT_RE.split(line, maxsplit=1)
        if len(parts) != 2:
            continue

        key = parts[0].lower()
        val = parts[1].strip().strip('"')

        if is_raw_file:
            if key == "match":
                in_match_block = True
                continue
            if in_match_block or key == "include":
                continue

        # First appearance in sshd -T or raw files wins in OpenSSH first-match semantics
        if key not in raw_options:
            raw_options[key] = val


def parse_sshd(raw_text: str, warnings: list[ParseWarning]) -> SshdConfig:
    """Parse sshd -T effective dump and raw sshd_config into SshdConfig.

    Effective sshd -T options take precedence over raw sshd_config.d drop-ins,
    which in turn take precedence over /etc/ssh/sshd_config (matching OpenSSH
    top-of-file Include first-match semantics).
    """
    raw_options: dict[str, str] = {}

    effective_lines: list[str] = []
    file_blocks: list[tuple[str, list[str]]] = []
    current_file: str | None = None
    current_lines: list[str] = []

    for line in raw_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("### FILE:"):
            if current_file is not None:
                file_blocks.append((current_file, current_lines))
            current_file = stripped.split(":", 1)[1].strip()
            current_lines = []
        elif current_file is None:
            effective_lines.append(line)
        else:
            current_lines.append(line)

    if current_file is not None:
        file_blocks.append((current_file, current_lines))

    # 1. sshd -T effective options (highest priority)
    _parse_sshd_block(effective_lines, raw_options, is_raw_file=False)

    # 2. Drop-in files under sshd_config.d/ take precedence over main sshd_config
    dropin_blocks = [b for b in file_blocks if "/sshd_config.d/" in b[0]]
    other_blocks = [b for b in file_blocks if "/sshd_config.d/" not in b[0]]
    for _, block_lines in dropin_blocks + other_blocks:
        _parse_sshd_block(block_lines, raw_options, is_raw_file=True)

    port = 22
    if "port" in raw_options:
        try:
            port = int(raw_options["port"].split()[0])
        except ValueError:
            warnings.append(
                ParseWarning(
                    section_name="sshd_effective",
                    message=f"Non-integer SSH port '{raw_options['port']}'",
                )
            )

    permit_root = raw_options.get("permitrootlogin", "unknown").lower()
    # OpenSSH defaults PasswordAuthentication to yes when omitted
    pass_auth_str = raw_options.get("passwordauthentication", "yes").lower()
    pass_auth = pass_auth_str in ("yes", "true", "1")

    pubkey_auth_str = raw_options.get("pubkeyauthentication", "yes").lower()
    pubkey_auth = pubkey_auth_str in ("yes", "true", "1")

    return SshdConfig(
        port=port,
        permit_root_login=permit_root,
        password_authentication=pass_auth,
        pubkey_authentication=pubkey_auth,
        raw_options=raw_options,
    )
