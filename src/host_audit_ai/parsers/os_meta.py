"""Pure parser for os_release section into HostMetadata."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from host_audit_ai.models.snapshot import HostMetadata, ParseWarning


def parse_os_meta(
    raw_text: str,
    warnings: list[ParseWarning],
    *,
    collected_at: datetime | None = None,
) -> HostMetadata:
    """Parse os_release command output into HostMetadata."""
    os_name = ""
    os_version = ""
    kernel_release = ""
    architecture = ""
    hostname = "unknown"
    uptime_seconds: float | None = None

    for line in raw_text.splitlines():
        line = line.strip()
        if not line:
            continue

        if line.startswith("PRETTY_NAME=") or (line.startswith("NAME=") and not os_name):
            os_name = line.split("=", 1)[1].strip("\"'")
        elif line.startswith("VERSION_ID="):
            os_version = line.split("=", 1)[1].strip("\"'")
        elif line.startswith("Linux ") and (" GNU/Linux" in line or line.endswith(" Linux")):
            # Output of uname -a: Linux hostname 6.8.0-generic ... x86_64 GNU/Linux (or Alpine)
            parts = line.split()
            if len(parts) >= 3:
                hostname = parts[1]
                kernel_release = parts[2]
            for part in parts:
                if part in ("x86_64", "aarch64", "armv7l", "i686", "riscv64", "s390x"):
                    architecture = part
                    break
        elif re.match(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}", line):
            # Output of uptime -s e.g. 2026-11-24 18:00:00
            if collected_at is not None:
                try:
                    boot_dt = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
                    ref_dt = (
                        collected_at.astimezone(UTC)
                        if collected_at.tzinfo is not None
                        else collected_at.replace(tzinfo=UTC)
                    )
                    uptime_seconds = max(0.0, (ref_dt - boot_dt).total_seconds())
                except ValueError:
                    uptime_seconds = 3600.0
            else:
                uptime_seconds = 3600.0

    return HostMetadata(
        hostname=hostname,
        os_name=os_name,
        os_version=os_version,
        kernel_release=kernel_release,
        architecture=architecture,
        uptime_seconds=uptime_seconds,
    )
