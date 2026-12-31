"""Stage 5: confirm Ubuntu version and locate OpenSCAP + CIS content.

Authoritative determination over SSH:
  * read /etc/os-release -> confirm ID=ubuntu, capture VERSION_ID
  * confirm passwordless ``sudo -n`` is usable (scans need root)
  * confirm the ``oscap`` binary is present (capture its version)
  * confirm the matching SSG datastream exists for that exact version
  * confirm the resolved CIS profile id actually lives inside that datastream
    (via ``oscap info``) so a scan cannot fail mid-run on a missing profile

Honoring the approved design, this stage never installs anything. It never
writes ``host.status`` or ``host.detail`` either: it returns a Verdict that
``assess.assess_host`` records, so the report is honest about coverage:
  * sudo password required / oscap missing / SSG content missing -> SCANNER_ABSENT
  * no SSG CIS level 1 or 2 profile for the version -> UNSUPPORTED_VERSION
  * otherwise returns a ready ScanPlan
It does record what it learned about the OS (``is_ubuntu``, ``ubuntu_version``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Union

from . import profiles
from .config import Config
from .logging_setup import get_logger
from .models import HostRecord, HostStatus, Verdict
from .remote import RemoteHostProtocol

log = get_logger()

# apt package that ships the 'oscap' binary on Ubuntu; named in the operator-facing
# detail so a human can see exactly what is missing (we never install it). The SSG
# *datastream* has no reliable apt package on Ubuntu 22.04 (the ssg-* packages are not
# in the archive), so its detail points at the ComplianceAsCode content instead.
_OSCAP_APT_PACKAGE = "libopenscap8"


@dataclass
class ScanPlan:
    """Everything scan.py needs to evaluate one host."""

    datastream_path: str
    profile_id: str
    cis_level: int
    ubuntu_version: str
    fetch_remote_resources: bool = False
    # Whether oscap must be wrapped in `sudo -n`. False when the credential group
    # logs in as root already (group.sudo: false) -- scan.py honors this so a
    # root-login host is not failed by a `sudo -n` that the box may not provide.
    sudo: bool = True
    # The detail assess records when the scan certifies as SCANNED. Set only
    # when the oscap version is known; None leaves the host's detail unchanged.
    ready_detail: Optional[str] = None


def _parse_os_release(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        out[key.strip()] = val.strip().strip('"').strip("'")
    return out


def _oscap_version(conn: RemoteHostProtocol) -> Optional[str]:
    """Best-effort capture of the remote oscap version string (first line)."""
    res = conn.run("oscap --version", timeout=30)
    if not res.ok or not res.stdout.strip():
        return None
    first = res.stdout.strip().splitlines()[0].strip()
    return first or None


def _sudo_available(conn: RemoteHostProtocol, group_uses_sudo: bool) -> bool:
    """True if passwordless ``sudo -n`` works (or sudo is not required).

    Scans run with ``sudo -n``; if the credential group disables sudo we assume
    the login user is already root and skip the probe.
    """
    if not group_uses_sudo:
        return True
    return conn.run("true", sudo=True, timeout=30).ok


def detect(host: HostRecord, conn: RemoteHostProtocol,
           cfg: Config) -> Union[ScanPlan, Verdict]:
    """Inspect a connected host. Return a ScanPlan if it is scannable, else the
    Verdict that explains why not. Never writes host.status or host.detail."""
    res = conn.run("cat /etc/os-release", timeout=30)
    if not res.ok:
        return Verdict(HostStatus.SCAN_ERROR,
                       f"could not read /etc/os-release (exit {res.exit_code})")

    osr = _parse_os_release(res.stdout)
    distro = osr.get("ID", "").lower()
    version = osr.get("VERSION_ID", "")

    if not distro:
        # The read succeeded but carried no ID= field (empty, garbled, or
        # truncated os-release). That is an inconclusive read, NOT positive
        # evidence of a non-Ubuntu host, so it is recorded as a retry-able
        # SCAN_ERROR rather than a terminal NON_UBUNTU -- a transient truncation
        # must never permanently bucket an Ubuntu host as out of scope.
        return Verdict(
            HostStatus.SCAN_ERROR,
            "os-release readable but has no ID= field (inconclusive; not "
            "classified -- re-run to confirm)",
        )

    if distro != "ubuntu":
        host.is_ubuntu = False
        return Verdict(HostStatus.NON_UBUNTU,
                       f"os-release ID={distro} (not Ubuntu)")

    host.is_ubuntu = True
    host.ubuntu_version = version

    ds_path = profiles.datastream_path(version, cfg.ssg_dir)
    if ds_path is None:
        return Verdict(
            HostStatus.UNSUPPORTED_VERSION,
            f"Ubuntu {version}: no SSG CIS profile available at level 1 or 2 "
            f"(supported: {', '.join(profiles.supported_versions())})",
        )

    group = cfg.credential_group_for(host.ip)
    level = cfg.cis_level_for(group)
    resolved_profile = profiles.profile_id(level)
    group_uses_sudo = group.sudo if group is not None else True

    # (a) sudo password required: distinguish this from a missing scanner so the
    # operator fixes credentials/sudoers rather than chasing a phantom install.
    if not _sudo_available(conn, group_uses_sudo):
        return Verdict(
            HostStatus.SCANNER_ABSENT,
            "passwordless sudo unavailable ('sudo -n' failed); the CIS scan "
            "needs root. Grant NOPASSWD sudo for oscap or set sudo: false for "
            "a root login. Not installing anything (audit integrity).",
        )

    # (b) oscap binary missing.
    if not conn.run("command -v oscap", timeout=30).ok:
        return Verdict(
            HostStatus.SCANNER_ABSENT,
            f"oscap binary not found (likely apt package '{_OSCAP_APT_PACKAGE}'); "
            f"not installing - audit integrity",
        )

    oscap_ver = _oscap_version(conn)

    # (c) oscap present but the SSG datastream is absent on this host.
    if not conn.run_argv(["test", "-f", ds_path], timeout=30).ok:
        return Verdict(
            HostStatus.SCANNER_ABSENT,
            f"oscap present but SSG content missing at {ds_path}; provision the "
            f"SCAP Security Guide datastream there (an ssg-ubuntu*-ds.xml from a "
            f"ComplianceAsCode release) or point ssg_dir at it; not installing",
        )

    # Verify the resolved profile actually exists *inside* the datastream before
    # we declare the host scannable -- otherwise the scan fails mid-run. We ask
    # oscap itself (authoritative) and match the id as a whole token.
    info = conn.run_argv(["oscap", "info", ds_path], timeout=60)
    if not info.ok:
        detail = info.stderr.strip() or info.stdout.strip()
        return Verdict(HostStatus.SCAN_ERROR,
                       f"oscap info failed on {ds_path}: {detail[:200]}")
    if not profiles.profile_present_in_info(info.stdout, resolved_profile):
        return Verdict(
            HostStatus.UNSUPPORTED_VERSION,
            f"profile {resolved_profile} not present in {ds_path} "
            f"(SSG content for Ubuntu {version} ships no CIS L{level} server "
            f"profile); flagged, not mis-scanned",
        )

    plan = ScanPlan(
        datastream_path=ds_path,
        profile_id=resolved_profile,
        cis_level=level,
        ubuntu_version=version,
        fetch_remote_resources=cfg.fetch_remote_resources,
        sudo=group_uses_sudo,
        ready_detail=(f"Ubuntu {version}, {oscap_ver}, CIS L{level} ready"
                      if oscap_ver else None),
    )
    log.info("detect[%s]: Ubuntu %s, CIS L%d ready (%s)",
             host.ip, version, level, oscap_ver or "oscap version unknown")
    return plan
