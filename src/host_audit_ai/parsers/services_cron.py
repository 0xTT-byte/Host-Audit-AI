"""Pure parser for systemd service units and cron jobs."""

from __future__ import annotations

import re

from host_audit_ai.models.snapshot import CronEntry, ParseWarning, ServiceUnit

_LS_LINE_RE = re.compile(r"^[-dlcbps][-rwxsStT]{9}\s")
_SPECIAL_SCHEDULES = frozenset(
    {
        "@reboot",
        "@yearly",
        "@annually",
        "@monthly",
        "@weekly",
        "@daily",
        "@midnight",
        "@hourly",
    }
)


def parse_systemd_units(raw_text: str, warnings: list[ParseWarning]) -> list[ServiceUnit]:
    """Parse systemctl active units and unit files into ServiceUnit list."""
    units: dict[str, ServiceUnit] = {}

    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.startswith("=") or line.startswith("UNIT"):
            continue

        parts = line.split()
        if not parts:
            continue

        # Under LC_ALL=C or UTF-8, failed units are prefixed with '*' or '●'
        if parts[0] in ("*", "●") and len(parts) > 1:
            parts = parts[1:]

        name = parts[0]
        if not (name.endswith(".service") or name.endswith(".timer")):
            continue

        # Active unit listing line: name load_state active_state sub_state ...
        if len(parts) >= 4 and parts[1] in (
            "loaded",
            "not-found",
            "error",
            "masked",
            "bad-setting",
        ):
            load_state = parts[1]
            active_state = parts[2]
            sub_state = parts[3]
            units[name] = ServiceUnit(
                name=name,
                load_state=load_state,
                active_state=active_state,
                sub_state=sub_state,
                enabled=units.get(name, ServiceUnit(name=name)).enabled,
            )
        elif len(parts) >= 2 and parts[1] in (
            "enabled",
            "enabled-runtime",
            "disabled",
            "static",
            "masked",
            "indirect",
            "generated",
            "transient",
        ):
            # Unit file listing line: name status
            enabled = parts[1] in ("enabled", "enabled-runtime")
            if name in units:
                existing = units[name]
                units[name] = ServiceUnit(
                    name=name,
                    load_state=existing.load_state,
                    active_state=existing.active_state,
                    sub_state=existing.sub_state,
                    enabled=enabled,
                )
            else:
                units[name] = ServiceUnit(
                    name=name,
                    load_state="",
                    active_state="",
                    sub_state="",
                    enabled=enabled,
                )

    return list(units.values())


def parse_cron(raw_text: str, warnings: list[ParseWarning]) -> list[CronEntry]:
    """Parse crontab and cron spool text into CronEntry list."""
    entries: list[CronEntry] = []
    current_source = "/etc/crontab"
    is_spool = False
    spool_user = "current_user"
    in_ls_block = False

    for line in raw_text.splitlines():
        line = line.strip()
        if not line:
            continue

        if line.startswith("=== CRON SPOOLS AND DIRECTORIES ==="):
            in_ls_block = True
            continue

        if line.startswith("### FILE:"):
            current_source = line.split(":", 1)[1].strip()
            is_spool = False
            in_ls_block = False
            continue

        if line.startswith("### SPOOL:"):
            current_source = line.split(":", 1)[1].strip()
            is_spool = True
            in_ls_block = False
            spool_user = current_source.rstrip("/").rsplit("/", 1)[-1] or "current_user"
            continue

        if in_ls_block:
            continue

        # Skip ls -la rows, directory headers, comments, section markers, and env assignments
        if (
            line.startswith("#")
            or line.startswith("===")
            or _LS_LINE_RE.match(line)
            or line.startswith("total ")
            or (line.endswith(":") and " " not in line)
        ):
            continue

        parts = line.split()
        if not parts or "=" in parts[0]:
            continue

        # Special @reboot / @daily / ... schedules
        if parts[0].lower() in _SPECIAL_SCHEDULES:
            schedule = parts[0]
            if is_spool:
                if len(parts) >= 2:
                    entries.append(
                        CronEntry(
                            schedule=schedule,
                            user=spool_user,
                            command=" ".join(parts[1:]),
                            source_file=current_source,
                        )
                    )
            elif len(parts) >= 3:
                entries.append(
                    CronEntry(
                        schedule=schedule,
                        user=parts[1],
                        command=" ".join(parts[2:]),
                        source_file=current_source,
                    )
                )
            continue

        # User spool crontab format: min hour dom mon dow cmd... (no user field)
        if is_spool:
            if len(parts) >= 6:
                entries.append(
                    CronEntry(
                        schedule=" ".join(parts[:5]),
                        user=spool_user,
                        command=" ".join(parts[5:]),
                        source_file=current_source,
                    )
                )
            continue

        # System crontab format: min hour dom mon dow user cmd... (>= 7 fields)
        if len(parts) >= 7:
            entries.append(
                CronEntry(
                    schedule=" ".join(parts[:5]),
                    user=parts[5],
                    command=" ".join(parts[6:]),
                    source_file=current_source,
                )
            )
        elif len(parts) >= 6:
            entries.append(
                CronEntry(
                    schedule=" ".join(parts[:5]),
                    user="current_user",
                    command=" ".join(parts[5:]),
                    source_file=current_source,
                )
            )

    return entries
