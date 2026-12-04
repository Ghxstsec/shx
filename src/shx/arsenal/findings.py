"""Turn enumeration output into compact, structured findings.

An agent should not read 1 MB of linpeas. It should read this.
"""

from __future__ import annotations

import re

SUID_RE = re.compile(r"^(-rws|.+ -rws)", re.MULTILINE)
SUDO_RE = re.compile(r"(?i)(NOPASSWD|\(ALL(?::ALL)?\)|sudoers)")
CAP_RE = re.compile(r"(?i)(cap_[a-z_]+[+=][epi]+)")
CRON_RE = re.compile(r"(?i)(cron|/etc/cron)")
KERNEL_RE = re.compile(r"(?i)(?:linux version|kernel)[:\s]+([0-9][\w.\-]+)")
USER_RE = re.compile(
    r"^([a-z_][a-z0-9_\-]*):[^:]*:\d+:\d+:[^:]*:[^:]*:(/bin/(?:ba|z|da|fi)?sh)$",
    re.MULTILINE,
)
PATH_RE = re.compile(r"(/[\w./\-]+)")


def _paths(lines: list[str]) -> list[str]:
    seen: list[str] = []
    for line in lines:
        for path in PATH_RE.findall(line):
            if path not in seen:
                seen.append(path)
    return seen[:25]


def parse(text: str) -> dict:
    lines = text.splitlines()
    suid_lines = [ln for ln in lines if "-rws" in ln or ln.strip().startswith("SUID")]
    sudo_lines = [ln for ln in lines if SUDO_RE.search(ln)]
    cap_lines = [ln for ln in lines if CAP_RE.search(ln)]
    cron_lines = [ln for ln in lines if CRON_RE.search(ln)]
    users = [m.group(1) for m in USER_RE.finditer(text)]

    kernel = None
    match = KERNEL_RE.search(text)
    if match:
        kernel = match.group(1)

    flags: list[str] = []
    lowered = text.lower()
    if "pkexec" in lowered:
        flags.append("pkexec present → check CVE-2021-4034 (PwnKit)")
    if re.search(r"sudo(?:edit)?\s+1\.8\.", lowered):
        flags.append("old sudo → check CVE-2021-3156 (Baron Samedit)")
    if "docker" in lowered and "group" in lowered:
        flags.append("docker group → host escape via docker.sock")
    if "lxd" in lowered or "lxc" in lowered:
        flags.append("lxd/lxc group → container escape")
    if "cap_setuid" in lowered:
        flags.append("cap_setuid → direct root via python/perl")
    if "cap_setgid" in lowered:
        flags.append("cap_setgid → group manipulation")
    if "cap_dac_read_search" in lowered or "cap_dac_override" in lowered:
        flags.append("CAP_DAC_* → read/write files as root")
    if "nopasswd" in lowered:
        flags.append("NOPASSWD sudo rule → check for shell escapes (GTFOBins)")
    if "alwaysinstallelevated" in lowered:
        flags.append("AlwaysInstallElevated → SYSTEM via MSI")
    if "seimpersonate" in lowered:
        flags.append("SeImpersonate → Potato family")
    if "unquoted service path" in lowered:
        flags.append("unquoted service path → binary planting")
    if "writable" in lowered and ("service" in lowered or "path" in lowered):
        flags.append("writable service path → replace binary")
    if "credential" in lowered and "manager" in lowered:
        flags.append("credential material found → check saved secrets")

    credentials = [
        ln.strip()[:200]
        for ln in lines
        if re.search(r"(?i)(password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]", ln)
    ][:20]

    guides = _build_guides(lowered, lines)

    return {
        "suid": _paths(suid_lines),
        "sudo": [ln.strip() for ln in sudo_lines[:20]],
        "capabilities": [ln.strip() for ln in cap_lines[:20]],
        "cron": [ln.strip() for ln in cron_lines[:15]],
        "kernel": kernel,
        "users": users[:20],
        "flags": flags,
        "guides": guides,
        "credentials": credentials,
        "lines": len(lines),
    }


def _build_guides(lowered: str, lines: list[str]) -> list[dict]:
    guides: list[dict] = []

    if ("docker" in lowered and "group" in lowered) or "docker.sock" in lowered:
        guides.append(
            {
                "id": "docker-group",
                "title": "Docker group / docker.sock exposure",
                "severity": "high",
                "summary": (
                    "Access to the Docker daemon (via group membership or a writable "
                    "docker.sock) grants root-equivalent control over the host because "
                    "the daemon runs as root and can bind-mount host filesystems."
                ),
                "steps": [
                    "Verify group membership and socket permissions: id && ls -la /var/run/docker.sock",
                    "Check available local images (no internet needed): docker images",
                    "Review whether the socket is mounted inside a container: find / -name docker.sock 2>/dev/null",
                    "Remediation: remove non-admin users from the docker group and restrict /var/run/docker.sock to root.",
                ],
            }
        )

    if (
        "cap_sys_admin" in lowered
        or "privileged" in lowered
        or "containerd.sock" in lowered
        or "crio.sock" in lowered
    ):
        guides.append(
            {
                "id": "docker-privileged",
                "title": "Privileged container / dangerous capabilities",
                "severity": "high",
                "summary": (
                    "Containers running with --privileged, CAP_SYS_ADMIN, or exposed "
                    "runtime sockets lack isolation and can often access host devices "
                    "or kernel interfaces directly."
                ),
                "steps": [
                    "Inspect current process capabilities: grep CapEff /proc/self/status",
                    "Check visible host devices and mounts: ls -la /dev && mount | head -n 30",
                    "Check if cgroup release_agent or host devices are exposed: cat /proc/1/cgroup",
                    "Remediation: drop CAP_SYS_ADMIN, disable --privileged, and avoid mounting runtime sockets.",
                ],
            }
        )

    if "lxd" in lowered or "lxc" in lowered:
        guides.append(
            {
                "id": "lxd-group",
                "title": "LXD / LXC group membership",
                "severity": "high",
                "summary": (
                    "Members of the lxd/lxc group can interact with the local LXD daemon "
                    "to manage containers and attach host paths."
                ),
                "steps": [
                    "Verify group membership and LXD socket: id && ls -la /var/lib/lxd/unix.socket /var/snap/lxd/common/lxd/unix.socket 2>/dev/null",
                    "List existing images and containers: lxc image list && lxc list",
                    "Remediation: remove unprivileged users from the lxd/lxc group.",
                ],
            }
        )

    if "nopasswd" in lowered:
        guides.append(
            {
                "id": "sudo-nopasswd",
                "title": "NOPASSWD sudo rule",
                "severity": "high",
                "summary": (
                    "A NOPASSWD sudo entry allows running the listed command(s) as another "
                    "user (often root) without authenticating. Many binaries can spawn a "
                    "subshell or read/write privileged files."
                ),
                "steps": [
                    "List exact allowed commands and target user: sudo -l",
                    "Inspect permissions and scripts for any custom binary listed: ls -la <binary>",
                    "Check GTFOBins for the allowed binary to see if it supports shell escapes or file read/write.",
                    "Remediation: remove NOPASSWD, restrict arguments, or use absolute paths with noenv/noexec.",
                ],
            }
        )

    if "cap_setuid" in lowered:
        guides.append(
            {
                "id": "cap-setuid",
                "title": "CAP_SETUID capability on binary",
                "severity": "high",
                "summary": (
                    "A binary with cap_setuid+ep can call setuid(0) to change its effective "
                    "UID to root without being SUID."
                ),
                "steps": [
                    "Confirm exact capabilities on the binary: getcap -r / 2>/dev/null",
                    "Check who can execute the binary: ls -la <binary>",
                    "Remediation: remove cap_setuid (setcap -r <binary>) unless strictly required.",
                ],
            }
        )

    if "cap_dac_read_search" in lowered or "cap_dac_override" in lowered:
        guides.append(
            {
                "id": "cap-dac",
                "title": "CAP_DAC_READ_SEARCH / CAP_DAC_OVERRIDE capability",
                "severity": "high",
                "summary": (
                    "CAP_DAC_READ_SEARCH bypasses file read permission checks, and "
                    "CAP_DAC_OVERRIDE bypasses read/write/execute permission checks."
                ),
                "steps": [
                    "Confirm capabilities: getcap -r / 2>/dev/null",
                    "Identify sensitive files readable/writable by that binary (e.g., /etc/shadow, SSH keys, config files).",
                    "Remediation: strip unnecessary DAC capabilities from the binary.",
                ],
            }
        )

    if "pkexec" in lowered:
        guides.append(
            {
                "id": "pkexec",
                "title": "pkexec SUID binary present (check CVE-2021-4034)",
                "severity": "medium",
                "summary": (
                    "Polkit pkexec is SUID root. Versions prior to the 2022 patch are "
                    "vulnerable to PwnKit (CVE-2021-4034) memory corruption."
                ),
                "steps": [
                    "Check installed policykit-1 / polkit package version: dpkg -l policykit-1 2>/dev/null || rpm -q polkit",
                    "Verify permissions: ls -la /usr/bin/pkexec",
                    "Remediation: update polkit to a patched version or remove SUID bit if unused.",
                ],
            }
        )

    if re.search(r"sudo(?:edit)?\s+1\.8\.", lowered):
        guides.append(
            {
                "id": "sudo-old",
                "title": "Legacy sudo 1.8.x detected (check CVE-2021-3156)",
                "severity": "medium",
                "summary": (
                    "sudo 1.8.x prior to 1.8.31p2 may be vulnerable to Baron Samedit "
                    "(CVE-2021-3156) heap-based buffer overflow."
                ),
                "steps": [
                    "Check exact sudo version: sudo --version",
                    "Verify vendor patch status: dpkg -l sudo 2>/dev/null || rpm -q sudo",
                    "Remediation: upgrade sudo to >= 1.9.5p2 or vendor-patched package.",
                ],
            }
        )

    if "seimpersonate" in lowered:
        guides.append(
            {
                "id": "windows-impersonate",
                "title": "SeImpersonatePrivilege enabled",
                "severity": "high",
                "summary": (
                    "Service accounts with SeImpersonatePrivilege can impersonate client "
                    "tokens (e.g. SYSTEM) when a privileged client authenticates to a "
                    "controlled named pipe or COM endpoint."
                ),
                "steps": [
                    "Verify active token privileges: whoami /priv",
                    "Check Windows build version: systeminfo | findstr /B /C:\"OS\"",
                    "Remediation: restrict SeImpersonatePrivilege to built-in service accounts where required.",
                ],
            }
        )

    if "alwaysinstallelevated" in lowered:
        guides.append(
            {
                "id": "windows-aie",
                "title": "AlwaysInstallElevated policy enabled",
                "severity": "high",
                "summary": (
                    "When AlwaysInstallElevated is set to 1 in both HKLM and HKCU, any "
                    "standard user can run Windows Installer (.msi) packages with SYSTEM privileges."
                ),
                "steps": [
                    "Verify both registry keys: reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated && reg query HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated",
                    "Remediation: set AlwaysInstallElevated to 0 or delete the policy value in both hives.",
                ],
            }
        )

    if "unquoted service path" in lowered or (
        "writable" in lowered and ("service" in lowered or "path" in lowered)
    ):
        guides.append(
            {
                "id": "windows-service",
                "title": "Unquoted or writable Windows service path",
                "severity": "high",
                "summary": (
                    "An unquoted service binary path containing spaces or a writable "
                    "service executable/directory allows planting a binary that runs "
                    "under the service account (often SYSTEM)."
                ),
                "steps": [
                    "Inspect service configuration: sc qc <ServiceName>",
                    "Check directory/file ACLs along the path: icacls \"<Path>\"",
                    "Remediation: quote all ImagePath values and restrict write permissions on service directories.",
                ],
            }
        )

    cve_count = sum(1 for ln in lines if "cve-" in ln.lower())
    if cve_count > 0:
        guides.append(
            {
                "id": "kernel-cves",
                "title": f"Kernel exploit suggestions ({cve_count} CVE line(s))",
                "severity": "info",
                "summary": (
                    "Kernel exploit suggesters match the base kernel version string, "
                    "which often ignores distribution backports and mitigations."
                ),
                "steps": [
                    "Check exact kernel and distro release: uname -a && cat /etc/os-release",
                    "Check userns / unprivileged BPF / compiler availability: sysctl kernel.unprivileged_userns_clone 2>/dev/null; command -v gcc",
                    "Verify whether the distro kernel package already includes the CVE backport before testing.",
                ],
            }
        )

    return guides
