"""Pure parser for container workloads, IOC surface, and auth logs."""

from __future__ import annotations

import json
import re

from host_audit_ai.models.snapshot import (
    AuthLogSummary,
    ContainerInstance,
    ContainerState,
    FilePermCheck,
    IocSurface,
    ParseWarning,
    ProcessEntry,
)


def parse_containers(raw_text: str, warnings: list[ParseWarning]) -> ContainerState:
    """Parse container socket status, process lists, and docker inspect output."""
    socket_paths: list[str] = []
    socket_permissions: list[FilePermCheck] = []
    containers: list[ContainerInstance] = []

    lines = raw_text.splitlines()
    in_inspect = False
    inspect_json_lines: list[str] = []

    for line in lines:
        stripped = line.strip()
        if stripped == "=== DOCKER INSPECT ===":
            in_inspect = True
            continue
        if in_inspect:
            if stripped.startswith("==="):
                in_inspect = False
            else:
                inspect_json_lines.append(line)
                continue

        # Socket permission lines e.g. srw-rw---- 1 root docker 0 Nov 24 /var/run/docker.sock
        if any(
            sock in stripped
            for sock in (
                "/var/run/docker.sock",
                "/run/podman/podman.sock",
                "/run/containerd/containerd.sock",
            )
        ):
            parts = stripped.split()
            if len(parts) >= 8 and parts[0].startswith("s"):
                perms = parts[0]
                owner = parts[2]
                group = parts[3]
                path = parts[-1]
                socket_paths.append(path)
                socket_permissions.append(
                    FilePermCheck(
                        path=path,
                        permissions=perms,
                        owner=owner,
                        group=group,
                        is_world_writable="w" in perms[-3:],
                    )
                )

    # Parse docker inspect JSON if present
    if inspect_json_lines:
        inspect_raw = "\n".join(inspect_json_lines).strip()
        if inspect_raw:
            if not (inspect_raw.startswith("[") and inspect_raw.endswith("]")):
                warnings.append(
                    ParseWarning(
                        section_name="containers",
                        message="Truncated or malformed docker inspect JSON output",
                    )
                )
            else:
                try:
                    inspect_data = json.loads(inspect_raw)
                    if isinstance(inspect_data, list):
                        for item in inspect_data:
                            if not isinstance(item, dict):
                                continue
                            c_id = item.get("Id", "")[:12]
                            name = item.get("Name", "").lstrip("/")
                            config = item.get("Config", {}) or {}
                            host_config = item.get("HostConfig", {}) or {}

                            image = config.get("Image", "")
                            privileged = bool(host_config.get("Privileged", False))
                            net_mode = str(host_config.get("NetworkMode", ""))
                            pid_mode = str(host_config.get("PidMode", ""))
                            ipc_mode = str(host_config.get("IpcMode", ""))
                            caps_add = list(host_config.get("CapAdd") or [])

                            # Extract mounts from both HostConfig.Binds (-v) and Mounts (--mount)
                            mounts: list[str] = []
                            seen_mounts: set[str] = set()
                            for bind in host_config.get("Binds") or []:
                                if isinstance(bind, str):
                                    src = bind.split(":")[0]
                                    if src and src not in seen_mounts:
                                        seen_mounts.add(src)
                                        mounts.append(src)
                            for mount_obj in (host_config.get("Mounts") or []) + (
                                item.get("Mounts") or []
                            ):
                                if isinstance(mount_obj, dict):
                                    m_type = str(mount_obj.get("Type", "")).lower()
                                    src = str(mount_obj.get("Source", ""))
                                    if m_type == "bind" and src and src not in seen_mounts:
                                        seen_mounts.add(src)
                                        mounts.append(src)

                            state_dict = item.get("State", {}) or {}
                            status = state_dict.get("Status", "running")

                            containers.append(
                                ContainerInstance(
                                    id=c_id,
                                    name=name,
                                    image=image,
                                    privileged=privileged,
                                    network_mode=net_mode,
                                    pid_mode=pid_mode,
                                    ipc_mode=ipc_mode,
                                    caps_add=caps_add,
                                    mounts=mounts,
                                    status=status,
                                )
                            )
                except Exception as e:
                    warnings.append(
                        ParseWarning(
                            section_name="containers",
                            message=f"Failed to parse docker inspect JSON: {e}",
                        )
                    )

    return ContainerState(
        socket_paths=socket_paths,
        socket_permissions=socket_permissions,
        running_containers=containers,
    )


def _is_executable_regular_file(ls_line: str) -> bool:
    """Return True if an `ls -la` line represents a regular file with any execute/SUID bit."""
    parts = ls_line.split()
    if not parts:
        return False
    perms = parts[0]
    if len(perms) < 10 or perms[0] != "-":
        return False
    return any(perms[idx] in ("x", "s", "t") for idx in (3, 6, 9))


def parse_ioc_surface(raw_text: str, warnings: list[ParseWarning]) -> IocSurface:
    """Parse IOC telemetry: deleted binary processes, ld.so.preload, temp executables, auth keys."""
    deleted_procs: list[ProcessEntry] = []
    ld_preload_lines: list[str] = []
    temp_executables: list[str] = []
    auth_keys: list[FilePermCheck] = []

    lines = raw_text.splitlines()
    section = ""
    current_temp_dir = ""
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("==="):
            current_temp_dir = ""
            if "TEMPORARY" in stripped:
                section = "temp_dirs"
            elif "PRELOAD" in stripped:
                section = "preload"
            elif "AUTHORIZED KEYS" in stripped:
                section = "auth_keys"
            elif "DELETED" in stripped:
                section = "deleted_procs"
            else:
                section = ""
            continue
        if stripped in ("/tmp:", "/var/tmp:", "/dev/shm:"):  # noqa: S108
            current_temp_dir = stripped[:-1]
            continue

        # 1. Deleted binary execution e.g. ... /proc/1234/exe -> /tmp/miner (deleted)
        if "/proc/" in stripped and "deleted" in stripped:
            match = re.search(r"/proc/(\d+)/exe\s*->\s*(.+)", stripped)
            if match:
                pid = int(match.group(1))
                cmd = match.group(2).strip()
                deleted_procs.append(
                    ProcessEntry(
                        pid=pid,
                        user="unknown",
                        command=cmd,
                        deleted_binary=True,
                    )
                )
            continue

        # 2. SSH authorized_keys stat metadata e.g. 600 0:0 /root/.ssh/authorized_keys
        if section == "auth_keys" or (
            section == "" and stripped.endswith("/authorized_keys") and stripped[0].isdigit()
        ):
            ak_match = re.match(r"^([0-7]{3,4})\s+(\S+):(\S+)\s+(/.*)$", stripped)
            if ak_match:
                mode = ak_match.group(1)
                auth_keys.append(
                    FilePermCheck(
                        path=ak_match.group(4).strip(),
                        permissions=mode,
                        owner=ak_match.group(2),
                        group=ak_match.group(3),
                        is_world_writable=bool(int(mode[-1]) & 2),
                    )
                )
                continue

        # 3. Preload contents
        if section == "preload":
            if not re.match(r"^[-dlcbps][-rwxsStT]{9}\s", stripped) and stripped.startswith("/"):
                ld_preload_lines.append(stripped)
            continue
        if section == "" and line.startswith("/") and (".so" in line or "/lib" in line):
            ld_preload_lines.append(stripped)
            continue

        # 4. Executables in /tmp, /var/tmp, or /dev/shm
        if _is_executable_regular_file(stripped):
            parts = stripped.split()
            name_token = parts[-1]
            if any(d in stripped for d in ("/tmp/", "/var/tmp/", "/dev/shm/")):  # noqa: S108
                temp_executables.append(name_token)
            elif current_temp_dir in ("/tmp", "/var/tmp", "/dev/shm") and name_token not in (  # noqa: S108
                ".",
                "..",
            ):
                temp_executables.append(f"{current_temp_dir}/{name_token}")

    ld_preload = "\n".join(ld_preload_lines) if ld_preload_lines else None

    return IocSurface(
        deleted_binary_processes=deleted_procs,
        ld_preload_contents=ld_preload,
        temp_executables=temp_executables,
        authorized_keys_files=auth_keys,
        capabilities=[],
    )


def parse_auth_logs(raw_text: str, warnings: list[ParseWarning]) -> AuthLogSummary:
    """Parse authentication logs for failed and successful logins."""
    failed = 0
    accepted = 0
    root_logins = 0

    for line in raw_text.splitlines():
        line_lower = line.lower()
        if "failed password" in line_lower or "authentication failure" in line_lower:
            failed += 1
        elif "accepted password" in line_lower or "accepted publickey" in line_lower:
            accepted += 1
            if "for root" in line_lower:
                root_logins += 1
        elif "session opened for user root" in line_lower:
            root_logins += 1

    return AuthLogSummary(
        failed_logins=failed,
        accepted_logins=accepted,
        root_logins=root_logins,
        summary_window="last_500_lines",
    )
