"""Package update and CVE vulnerability collector (APT/dpkg, DNF/rpm + OSV.dev)."""

from __future__ import annotations

import math
import re
import shlex
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

from sentinux.executors.base import CommandExecutor
from sentinux.models import (
    DistroFamily,
    Finding,
    OSInfo,
    PackageVulnerability,
    RemediationAction,
    RiskLevel,
    Severity,
)

# High-value security packages prioritized for fast OSV.dev batch queries.
PRIORITY_PACKAGES = {
    "openssl",
    "libssl3",
    "libssl3t64",
    "openssh-server",
    "openssh-client",
    "openssh",
    "sudo",
    "glibc",
    "libc6",
    "systemd",
    "curl",
    "libcurl4",
    "libcurl4t64",
    "nginx",
    "apache2",
    "httpd",
    "python3",
    "docker.io",
    "docker-ce",
    "containerd",
    "podman",
    "postgresql",
    "mariadb-server",
    "mysql-server",
    "redis-server",
    "samba",
    "cups",
    "cups-browsed",
    "xz-utils",
    "xz",
    "zlib1g",
    "zlib",
    "bind9",
    "postfix",
    "exim4",
    "firefox",
    "chromium",
    "bash",
    "gnupg",
    "git",
    "polkitd",
    "polkit",
    "kernel",
    "raspi-firmware",
    "rpi-eeprom",
    "firmware-brcm80211",
}

OSV_ECOSYSTEM_MAP: dict[DistroFamily, str] = {
    DistroFamily.UBUNTU: "Ubuntu",
    DistroFamily.DEBIAN: "Debian",
    DistroFamily.FEDORA: "Fedora",
}

_OSV_UNSUPPORTED_FEDORA_IDS = {"fedora", "nobara"}

_SEV_SORT_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
    Severity.KNOWN: 5,
}


def resolve_osv_ecosystem(family: DistroFamily, os_info: OSInfo | None = None) -> str | None:
    """Resolve the most specific OSV.dev ecosystem string for the detected OS release.

    Using release-scoped ecosystems (e.g. ``Ubuntu:24.04:LTS``, ``Debian:12``, ``Debian:13``)
    avoids cross-release false positives and Ubuntu Pro ESM-only advisories on standard installs.
    """
    did = (os_info.distro_id or "").lower().strip() if os_info else ""
    ver = (os_info.version or "").strip() if os_info else ""
    distro_name = (os_info.distro_name or "").lower() if os_info else ""

    if family == DistroFamily.UBUNTU:
        if did == "ubuntu" and re.fullmatch(r"\d{2}\.\d{2}", ver):
            yy_s, mm_s = ver.split(".")
            is_lts = "lts" in distro_name or (mm_s == "04" and int(yy_s) % 2 == 0)
            return f"Ubuntu:{ver}:LTS" if is_lts else f"Ubuntu:{ver}"
        return "Ubuntu"

    if family == DistroFamily.DEBIAN:
        if did in ("debian", "raspbian"):
            if re.fullmatch(r"\d+", ver):
                return f"Debian:{ver}"
            for codename, num in (("trixie", "13"), ("bookworm", "12"), ("bullseye", "11"), ("forky", "14")):
                if codename in distro_name:
                    return f"Debian:{num}"
        return "Debian"

    if family == DistroFamily.FEDORA:
        if did == "rocky":
            return "Rocky Linux"
        if did == "almalinux":
            return "AlmaLinux"
        if did in ("rhel", "centos"):
            return "Red Hat"
        if did in _OSV_UNSUPPORTED_FEDORA_IDS:
            # OSV.dev does not index a Fedora ecosystem yet (returns HTTP 400);
            # Fedora relies on `dnf check-update --security`.
            return None
        return OSV_ECOSYSTEM_MAP.get(family)

    return OSV_ECOSYSTEM_MAP.get(family)


def parse_apt_upgradable(output: str) -> tuple[list[str], list[str]]:
    """Parse `apt list --upgradable` into (all_upgradable, security_upgradable)."""
    all_pkgs: list[str] = []
    sec_pkgs: list[str] = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("Listing") or "/" not in line:
            continue
        pkg_name = line.split("/", 1)[0].strip()
        all_pkgs.append(pkg_name)
        if "-security" in line.lower() or "security" in line.lower():
            sec_pkgs.append(pkg_name)
    return all_pkgs, sec_pkgs


def parse_dnf_updates(output: str) -> list[str]:
    """Parse `dnf check-update` output lines into package names."""
    pkgs: list[str] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("Last metadata", "Updating", "Obsoleting")):
            continue
        parts = stripped.split()
        if len(parts) >= 3 and "." in parts[0]:
            pkgs.append(parts[0].split(".", 1)[0])
    return pkgs


def parse_installed_packages(output: str) -> dict[str, str]:
    """Parse installed package lists in 2-col (`name\\tversion`) or 3-col (`status\\tname\\tversion`) format.

    When dpkg status is provided in column 1 (`${db:Status-Status}`), only truly ``installed``
    packages are kept — filtering out removed packages left in ``config-files`` (``rc``) state.
    """
    pkgs: dict[str, str] = {}
    for line in output.splitlines():
        if "\t" not in line:
            continue
        parts = line.split("\t")
        if len(parts) >= 3:
            status = parts[0].strip().lower()
            if status != "installed":
                continue
            name = parts[1].strip()
            version = parts[2].strip()
        else:
            name = parts[0].strip()
            version = parts[1].strip()
        if name and version:
            pkgs[name] = version
    return pkgs


def _score_cvss3_vector(vector: str) -> float | None:
    """Compute CVSS v3.0 / v3.1 Base Score from a vector string (stdlib-only)."""
    if not vector or not vector.upper().startswith("CVSS:3."):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k.upper()] = v.upper()

    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"N": 0.0, "L": 0.22, "H": 0.56}
    scope = metrics.get("S")
    if scope not in ("U", "C"):
        return None
    pr_map = {"N": 0.85, "L": 0.68 if scope == "C" else 0.62, "H": 0.50 if scope == "C" else 0.27}

    try:
        av = av_map[metrics["AV"]]
        ac = ac_map[metrics["AC"]]
        pr = pr_map[metrics["PR"]]
        ui = ui_map[metrics["UI"]]
        c = cia_map[metrics["C"]]
        i = cia_map[metrics["I"]]
        a = cia_map[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0:
        return 0.0
    impact = 6.42 * iss if scope == "U" else (7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15))
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = min(impact + exploitability, 10.0) if scope == "U" else min(1.08 * (impact + exploitability), 10.0)
    return math.ceil(raw * 10.0) / 10.0


def _extract_osv_affected_info(
    detail: dict,
    pkg_name: str,
    ecosystem: str,
) -> tuple[bool, str, str]:
    """Inspect an OSV advisory's ``affected`` list for `(pkg_name, ecosystem)`.

    Returns ``(matched_affected, fixed_version, distro_urgency)``.
    """
    matched = False
    fixed_versions: list[str] = []
    urgencies: list[str] = []
    is_scoped_eco = ":" in ecosystem
    eco_prefix = f"{ecosystem}:"

    for aff in detail.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        aff_eco = str(pkg.get("ecosystem") or "")
        if is_scoped_eco:
            if aff_eco != ecosystem:
                continue
        else:
            if aff_eco != ecosystem:
                if not aff_eco.startswith(eco_prefix) or ":Pro:" in aff_eco:
                    continue

        aff_pkg_name = str(pkg.get("name") or "")
        eco_spec = aff.get("ecosystem_specific") or {}
        bin_names = {
            str(b.get("binary_name") or "")
            for b in (eco_spec.get("binaries") or [])
            if isinstance(b, dict)
        }
        if aff_pkg_name != pkg_name and pkg_name not in bin_names:
            continue

        matched = True
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fixed_versions.append(str(ev["fixed"]))

        urg = str(eco_spec.get("urgency") or "").strip().lower()
        if urg:
            urgencies.append(urg)

    fixed_ver = fixed_versions[-1] if fixed_versions else ""
    urgency = urgencies[0] if urgencies else ""
    return matched, fixed_ver, urgency


def _extract_osv_summary(detail: dict, vid: str, pkg_name: str) -> str:
    """Extract a concise human-readable advisory summary from an OSV record."""
    summary = str(detail.get("summary") or "").strip()
    if summary:
        return summary[:160]
    details = str(detail.get("details") or "").strip()
    if details:
        collapsed = " ".join(details.split())
        if collapsed.lower().startswith("issue summary:"):
            collapsed = collapsed[len("issue summary:") :].strip()
        if len(collapsed) > 140:
            collapsed = collapsed[:137].rstrip(" ,;:-") + "…"
        if collapsed:
            return collapsed
    return f"Vulnérabilité connue ({vid}) sur {pkg_name}"


def _fetch_osv_details(
    client: httpx.Client,
    vuln_ids: list[str],
    *,
    max_lookups: int = 500,
) -> dict[str, dict]:
    """Concurrently fetch full OSV advisory JSONs for unique IDs to obtain severity, summary, and fixed versions."""
    if not vuln_ids or max_lookups <= 0 or not hasattr(client, "get"):
        return {}
    targets = vuln_ids[:max_lookups]

    def _get_one(vid: str) -> tuple[str, dict | None]:
        try:
            resp = client.get(f"https://api.osv.dev/v1/vulns/{vid}")
            resp.raise_for_status()
            data = resp.json()
            return vid, data if isinstance(data, dict) else None
        except Exception:
            return vid, None

    details: dict[str, dict] = {}
    workers = max(1, min(16, len(targets)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for vid, payload in pool.map(_get_one, targets):
            if payload is not None:
                details[vid] = payload
    return details


def query_osv_vulnerabilities(
    packages: dict[str, str],
    family: DistroFamily,
    *,
    os_info: OSInfo | None = None,
    upgradable_packages: set[str] | None = None,
    timeout: float = 15.0,
    deep_scan: bool = False,
    batch_size: int = 200,
    max_detail_lookups: int | None = None,
    executor: CommandExecutor | None = None,
    stats_out: dict[str, int] | None = None,
) -> tuple[list[PackageVulnerability], str | None]:
    """Query OSV.dev batch API + advisory details for known CVEs.

    Standard mode checks up to 60 prioritized security packages in a single request.
    Deep scan mode queries 100% of installed packages across paginated batches.
    Matching advisories are enriched via ``GET /v1/vulns/{id}`` to retrieve real distro
    severity, concise summaries, and whether a fixed package version is actually published.
    """
    ecosystem = resolve_osv_ecosystem(family, os_info)
    if not ecosystem or not packages:
        if stats_out is not None:
            stats_out["packages_osv_checked"] = 0
        return [], None

    if deep_scan:
        selected: list[tuple[str, str]] = sorted(packages.items())
    else:
        selected = [
            (name, ver) for name, ver in packages.items() if name in PRIORITY_PACKAGES
        ]
        # Add linux-image-* packages on Ubuntu/Debian
        for name, ver in packages.items():
            if name.startswith("linux-image-") and len(selected) < 60:
                selected.append((name, ver))

        if not selected:
            selected = list(packages.items())[:40]
        else:
            selected = selected[:60]

    if stats_out is not None:
        stats_out["packages_osv_checked"] = len(selected)

    eff_batch = max(1, min(batch_size, 500))
    eff_detail_cap = (
        max_detail_lookups
        if max_detail_lookups is not None
        else (500 if deep_scan else 120)
    )
    chunks = [selected[i : i + eff_batch] for i in range(0, len(selected), eff_batch)]
    raw_hits: list[tuple[str, str, str, dict]] = []
    seen: set[tuple[str, str]] = set()
    total_batches = len(chunks)
    upgradable_set = upgradable_packages or set()

    try:
        limits = httpx.Limits(max_connections=20, max_keepalive_connections=16)
        with httpx.Client(timeout=timeout, limits=limits) as client:
            for b_idx, chunk in enumerate(chunks, 1):
                queries = [
                    {"package": {"name": name, "ecosystem": ecosystem}, "version": ver}
                    for name, ver in chunk
                ]
                t0 = time.perf_counter()
                resp = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
                resp.raise_for_status()
                payload = resp.json()
                dur_ms = int((time.perf_counter() - t0) * 1000)

                results = payload.get("results", [])
                batch_hits = 0
                for (pkg_name, pkg_ver), entry in zip(chunk, results, strict=False):
                    for vuln in entry.get("vulns", [])[:5]:
                        vid = vuln.get("id", "UNKNOWN")
                        key = (pkg_name, vid)
                        if key in seen:
                            continue
                        seen.add(key)
                        batch_hits += 1
                        raw_hits.append((pkg_name, pkg_ver, vid, vuln))

                if executor is not None:
                    mode_tag = "deep" if deep_scan else "standard"
                    executor.record_external_event(
                        kind="api",
                        command=f"POST https://api.osv.dev/v1/querybatch ({ecosystem}, batch {b_idx}/{total_batches}, {len(chunk)} pkgs, {mode_tag})",
                        duration_ms=dur_ms,
                        status="ok" if batch_hits > 0 else "empty",
                        output_lines=batch_hits,
                        note=f"{batch_hits} CVE match(es)",
                        phase="packages",
                    )

            # Enrich unique advisory IDs (priority packages first) to determine real severity & fixed versions
            unique_ids: list[str] = []
            seen_ids: set[str] = set()
            for _pkg_name, _ver, vid, _raw in sorted(
                raw_hits, key=lambda item: (0 if item[0] in PRIORITY_PACKAGES else 1, item[0], item[2])
            ):
                if vid not in seen_ids:
                    seen_ids.add(vid)
                    unique_ids.append(vid)

            details_by_id: dict[str, dict] = {}
            if unique_ids and hasattr(client, "get"):
                t_det = time.perf_counter()
                details_by_id = _fetch_osv_details(client, unique_ids, max_lookups=eff_detail_cap)
                det_ms = int((time.perf_counter() - t_det) * 1000)
                if executor is not None and details_by_id:
                    det_note = (
                        f"{len(details_by_id)} enriched (cap {eff_detail_cap})"
                        if len(unique_ids) > eff_detail_cap
                        else f"{len(details_by_id)} enriched"
                    )
                    executor.record_external_event(
                        kind="api",
                        command=f"GET https://api.osv.dev/v1/vulns/<id> ({len(details_by_id)}/{len(unique_ids)} advisories)",
                        duration_ms=det_ms,
                        status="ok",
                        output_lines=len(details_by_id),
                        note=det_note,
                        phase="packages",
                    )
    except Exception as exc:
        if executor is not None:
            executor.record_external_event(
                kind="api",
                command=f"POST https://api.osv.dev/v1/querybatch ({ecosystem}, {len(selected)} pkgs)",
                duration_ms=0,
                status="error",
                note=str(exc)[:140],
                phase="packages",
            )
        return [], f"Consultation OSV.dev indisponible (mode hors-ligne ou erreur réseau) : {exc}"

    vulns: list[PackageVulnerability] = []
    for pkg_name, pkg_ver, vid, batch_vuln in raw_hits:
        detail = details_by_id.get(vid)
        merged = detail if detail is not None else batch_vuln
        fixed_ver = ""
        distro_urgency = ""
        fix_available: bool | None = None

        if detail is not None:
            matched_aff, fixed_ver, distro_urgency = _extract_osv_affected_info(detail, pkg_name, ecosystem)
            if fixed_ver or pkg_name in upgradable_set:
                fix_available = True
            elif matched_aff:
                fix_available = False
        elif pkg_name in upgradable_set:
            fix_available = True

        summary = _extract_osv_summary(merged, vid, pkg_name)
        sev = _infer_osv_severity(merged, distro_urgency=distro_urgency, related_details=details_by_id)
        vulns.append(
            PackageVulnerability(
                package_name=pkg_name,
                installed_version=pkg_ver,
                cve_id=vid,
                fixed_version=fixed_ver,
                severity=sev,
                summary=summary,
                fix_available=fix_available,
            )
        )

    vulns.sort(
        key=lambda v: (
            0 if v.fix_available is True else (1 if v.fix_available is None else 2),
            _SEV_SORT_RANK.get(v.severity, 99),
            v.package_name,
            v.cve_id,
        )
    )
    if stats_out is not None:
        stats_out["cves_unenriched"] = sum(1 for v in vulns if v.fix_available is None)
    return vulns, None


_CRITICAL_INTEGRITY_PREFIXES = (
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
    "/boot/",
)


def parse_package_integrity_output(output: str, package_manager: str) -> tuple[list[str], list[str]]:
    """Parse `dpkg --verify` or `rpm -Va` output into (modified_binaries_libs, modified_other).

    Configuration files marked `c` are ignored because normal admin customization is expected.
    Only files with an actual checksum/digest mismatch (`5` flag) are reported.
    """
    mod_critical: list[str] = []
    mod_other: list[str] = []
    _ = package_manager

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        flags = parts[0]
        # Both dpkg --verify (`??5??????`) and rpm -Va (`S.5....T.`) place digest mismatch at index 2 ('5')
        if len(flags) < 3 or flags[2] != "5":
            continue
        # Skip configuration files (`c` marker between flags and path)
        if len(parts) >= 3 and parts[1] == "c":
            continue
        path = parts[-1]
        if not path.startswith("/"):
            continue
        entry = f"{flags}  {path}"
        if path.startswith(_CRITICAL_INTEGRITY_PREFIXES):
            mod_critical.append(entry)
        else:
            mod_other.append(entry)

    return mod_critical, mod_other


_VALID_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+._:-]*$")


def _check_package_integrity(
    executor: CommandExecutor,
    os_info: OSInfo,
    *,
    installed_packages: dict[str, str] | None = None,
) -> list[Finding]:
    """Deep-scan check: verify critical system binaries/libraries against distro package hashes.

    On APT systems with 2,000+ installed packages, running unbounded `dpkg --verify` hashes
    every font/doc/locale file and frequently exceeds 120s. Targeting all `required`/`important`
    system packages plus installed security-critical packages completes in a few seconds while
    covering core binaries, libraries, auth/PAM, sudo, SSH, TLS, firewall, and server daemons.
    """
    if os_info.package_manager == "apt":
        prio_res = executor.run(
            "dpkg-query -W -f='${Priority} ${binary:Package}\\n' 2>/dev/null "
            "| awk '$1==\"required\" || $1==\"important\" {print $2}' || true",
            timeout=15,
        )
        target_pkgs: set[str] = set()
        for raw in prio_res.stdout.splitlines():
            pkg = raw.strip()
            if pkg and _VALID_PKG_NAME_RE.fullmatch(pkg):
                target_pkgs.add(pkg)
        if installed_packages:
            for pkg in installed_packages:
                if pkg in PRIORITY_PACKAGES and _VALID_PKG_NAME_RE.fullmatch(pkg):
                    target_pkgs.add(pkg)

        if target_pkgs:
            pkg_args = " ".join(shlex.quote(p) for p in sorted(target_pkgs))
            res = executor.run(f"dpkg --verify {pkg_args} 2>/dev/null | head -n 200 || true", timeout=90)
        else:
            res = executor.run("dpkg --verify 2>/dev/null | head -n 200 || true", timeout=90)
    elif os_info.package_manager == "dnf":
        res = executor.run("rpm -Va --nomtime --nocaps 2>/dev/null | head -n 200 || true", timeout=120)
    else:
        return []

    if not res.stdout.strip():
        return []

    mod_critical, mod_other = parse_package_integrity_output(res.stdout, os_info.package_manager)
    if not mod_critical and not mod_other:
        return []

    all_hits = mod_critical + mod_other
    sev = Severity.HIGH if mod_critical else Severity.MEDIUM
    verify_cmd = "dpkg --verify" if os_info.package_manager == "apt" else "rpm -Va"
    return [
        Finding(
            id="deep-pkg-integrity-modified",
            category="packages",
            severity=sev,
            title=f"Intégrité paquets : {len(all_hits)} fichier(s) système modifié(s) par rapport au paquet officiel",
            summary=(
                f"{len(mod_critical)} binaire(s)/bibliothèque(s) critique(s) et {len(mod_other)} autre(s) "
                f"fichier(s) non-config présentent une empreinte différente du paquet ({verify_cmd})."
            ),
            evidence="\n".join(all_hits[:25]),
            explanation=(
                "Un binaire ou une bibliothèque système dont l'empreinte diffère du paquet d'origine peut indiquer "
                "une altération manuelle, une mise à jour interrompue ou une compromission (trojanisation)."
            ),
            recommendation=(
                f"Identifiez le paquet propriétaire (`{'dpkg -S <fichier>' if os_info.package_manager == 'apt' else 'rpm -qf <fichier>'}`) "
                "et réinstallez le paquet officiel si la modification n'est pas expliquée."
            ),
        )
    ]


def _infer_osv_severity(
    vuln: dict,
    *,
    distro_urgency: str = "",
    related_details: dict[str, dict] | None = None,
    _depth: int = 0,
) -> Severity:
    # 1. Distro-native Ubuntu priority rating (reflects distro defaults/backports)
    sev_entries = vuln.get("severity") or []
    for entry in sev_entries:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("type") or "").lower() == "ubuntu":
            score_txt = str(entry.get("score") or "").strip().lower()
            if score_txt == "critical":
                return Severity.CRITICAL
            if score_txt == "high":
                return Severity.HIGH
            if score_txt == "medium":
                return Severity.MEDIUM
            if score_txt == "low":
                return Severity.LOW
            if score_txt in ("negligible", "untriaged"):
                return Severity.INFO

    # 2. Debian security tracker urgency
    urg = (distro_urgency or "").strip().lower()
    if urg in ("high", "end-of-life"):
        return Severity.HIGH
    if urg == "medium":
        return Severity.MEDIUM
    if urg == "low":
        return Severity.LOW
    if urg == "unimportant":
        return Severity.INFO

    # 3. Advisory database_specific severity (GHSA / batch mock payloads)
    db_sev = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    if "CRITICAL" in db_sev:
        return Severity.CRITICAL
    if "HIGH" in db_sev:
        return Severity.HIGH
    if "MODERATE" in db_sev or "MEDIUM" in db_sev:
        return Severity.MEDIUM
    if "LOW" in db_sev:
        return Severity.LOW

    # 4. CVSS v3 vector base score
    best_cvss: float | None = None
    for entry in sev_entries:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("type") or "").upper() == "CVSS_V3":
            sc = _score_cvss3_vector(str(entry.get("score") or ""))
            if sc is not None and (best_cvss is None or sc > best_cvss):
                best_cvss = sc
    if best_cvss is not None:
        if best_cvss >= 9.0:
            return Severity.CRITICAL
        if best_cvss >= 7.0:
            return Severity.HIGH
        if best_cvss >= 4.0:
            return Severity.MEDIUM
        return Severity.LOW

    # 5. USN/DSA notices often omit severity and point to related CVE entries
    if related_details and _depth == 0:
        rel_sevs: list[Severity] = []
        for rel_id in vuln.get("related") or []:
            rel_obj = related_details.get(str(rel_id))
            if rel_obj is not None:
                rel_sevs.append(_infer_osv_severity(rel_obj, _depth=1))
        if rel_sevs:
            return min(rel_sevs, key=lambda s: _SEV_SORT_RANK.get(s, 99))

    # 6. Keyword fallback
    text = f"{vuln.get('summary') or ''} {str(vuln.get('details') or '')[:240]}".lower()
    if any(w in text for w in ("remote code execution", "rce", "privilege escalation", "arbitrary code")):
        return Severity.CRITICAL
    if any(w in text for w in ("bypass", "overflow", "use-after-free", "injection")):
        return Severity.HIGH
    return Severity.MEDIUM


def collect_package_audit(
    executor: CommandExecutor,
    os_info: OSInfo,
    *,
    include_cve_lookup: bool = True,
    deep_scan: bool = False,
    stats_out: dict[str, int] | None = None,
) -> tuple[list[Finding], list[PackageVulnerability], list[str]]:
    """Collect outdated packages, security updates, optional OSV CVE matches, and deep integrity checks."""
    findings: list[Finding] = []
    vulns: list[PackageVulnerability] = []
    notes: list[str] = []
    installed: dict[str, str] = {}
    upgradable_pkgs: set[str] = set()
    upgradable_checked = False

    if os_info.package_manager == "apt":
        inst_res = executor.run(
            "dpkg-query -W -f='${db:Status-Status}\\t${Package}\\t${Version}\\n' 2>/dev/null"
        )
        if inst_res.ok:
            installed = parse_installed_packages(inst_res.stdout)

        upd_res = executor.run("apt list --upgradable 2>/dev/null")
        if upd_res.ok:
            upgradable_checked = True
            all_upd, sec_upd = parse_apt_upgradable(upd_res.stdout)
            upgradable_pkgs.update(all_upd)
            if sec_upd:
                sample = ", ".join(sec_upd[:15])
                findings.append(
                    Finding(
                        id="pkg-apt-security-updates",
                        category="packages",
                        severity=Severity.HIGH,
                        title=f"{len(sec_upd)} mise(s) à jour de sécurité APT en attente",
                        summary=f"Des correctifs de sécurité sont disponibles pour : {sample}",
                        evidence=f"Total évolutifs: {len(all_upd)} | Sécurité: {len(sec_upd)} ({sample})",
                        explanation=(
                            "Les paquets non mis à jour exposent la machine à des failles publiques "
                            "connues et activement exploitées."
                        ),
                        recommendation="Appliquer les mises à jour APT dès que possible.",
                        remediation=RemediationAction(
                            id="fix-apt-upgrade",
                            title="Installer les mises à jour APT",
                            description="Actualise l'index APT et installe les mises à jour de paquets en attente.",
                            commands=[
                                "apt-get update",
                                "DEBIAN_FRONTEND=noninteractive apt-get upgrade -y",
                            ],
                            files_affected=[],
                            risk_level=RiskLevel.HIGH,
                            requires_root=True,
                            crash_warning=(
                                "Une mise à jour système (noyau, pilotes GPU, services) peut redémarrer "
                                "des services actifs ou nécessiter un redémarrage du PC."
                            ),
                            rollback_hint="Consulter /var/log/apt/history.log pour identifier les paquets mis à jour.",
                        ),
                    )
                )
            elif all_upd:
                sample = ", ".join(all_upd[:15])
                findings.append(
                    Finding(
                        id="pkg-apt-pending-updates",
                        category="packages",
                        severity=Severity.MEDIUM if len(all_upd) > 15 else Severity.LOW,
                        title=f"{len(all_upd)} paquet(s) APT à mettre à jour",
                        summary=f"Des mises à jour logicielles sont disponibles ({sample}).",
                        evidence=f"Paquets évolutifs : {sample}",
                        explanation="Garder les logiciels à jour corrige bugs et failles de sécurité mineures.",
                        recommendation="Lancer `sudo apt update && sudo apt upgrade`.",
                        remediation=RemediationAction(
                            id="fix-apt-upgrade",
                            title="Mettre à jour les paquets APT",
                            description="Met à jour les paquets installés via apt-get.",
                            commands=[
                                "apt-get update",
                                "DEBIAN_FRONTEND=noninteractive apt-get upgrade -y",
                            ],
                            files_affected=[],
                            risk_level=RiskLevel.MEDIUM,
                            requires_root=True,
                        ),
                    )
                )

    elif os_info.package_manager == "dnf":
        inst_res = executor.run("rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n' 2>/dev/null")
        if inst_res.ok:
            installed = parse_installed_packages(inst_res.stdout)

        sec_res = executor.run("dnf check-update --security -q 2>/dev/null || true")
        if sec_res.ok:
            upgradable_checked = True
        sec_upd = parse_dnf_updates(sec_res.stdout)
        upgradable_pkgs.update(sec_upd)
        if sec_upd:
            sample = ", ".join(sec_upd[:15])
            findings.append(
                Finding(
                    id="pkg-dnf-security-updates",
                    category="packages",
                    severity=Severity.HIGH,
                    title=f"{len(sec_upd)} mise(s) à jour de sécurité DNF en attente",
                    summary=f"Correctifs de sécurité disponibles sur Fedora : {sample}",
                    evidence=f"Paquets sécurité : {sample}",
                    explanation="Installer les avis de sécurité DNF corrige les CVE publiées pour Fedora.",
                    recommendation="Exécuter `sudo dnf upgrade --security -y`.",
                    remediation=RemediationAction(
                        id="fix-dnf-security-upgrade",
                        title="Installer les mises à jour de sécurité DNF",
                        description="Applique uniquement les correctifs de sécurité Fedora.",
                        commands=["dnf upgrade --security -y"],
                        files_affected=[],
                        risk_level=RiskLevel.HIGH,
                        requires_root=True,
                        crash_warning="Peut redémarrer des services ou mettre à jour le noyau.",
                        rollback_hint="dnf history undo last",
                    ),
                )
            )
    else:
        notes.append("Gestionnaire de paquets non reconnu (seuls APT et DNF sont supportés nativement).")

    # Also check if a reboot is required after kernel/libc updates
    if executor.file_exists("/var/run/reboot-required"):
        pkgs_reboot = (executor.read_file("/var/run/reboot-required.pkgs") or "").strip()
        findings.append(
            Finding(
                id="pkg-reboot-required",
                category="updates",
                severity=Severity.MEDIUM,
                title="Redémarrage requis pour activer les correctifs noyau/système",
                summary="Des mises à jour critiques ont été installées mais l'ancien noyau ou anciennes bibliothèques tournent encore.",
                evidence=pkgs_reboot or "/var/run/reboot-required présent",
                explanation="Tant que la machine n'a pas redémarré, les failles du noyau déjà corrigées sur disque restent actives en mémoire.",
                recommendation="Planifier un redémarrage propre du PC ou du serveur.",
            )
        )

    if stats_out is not None:
        stats_out["packages_total"] = len(installed)
        stats_out["packages_osv_checked"] = 0

    if deep_scan:
        findings.extend(
            _check_package_integrity(executor, os_info, installed_packages=installed)
        )

    if include_cve_lookup and installed:
        vulns, osv_note = query_osv_vulnerabilities(
            installed,
            os_info.family,
            os_info=os_info,
            upgradable_packages=upgradable_pkgs,
            deep_scan=deep_scan,
            executor=executor,
            stats_out=stats_out,
        )
        if osv_note:
            notes.append(osv_note)

        has_enrichment = any(v.fix_available is not None for v in vulns)
        if upgradable_checked or has_enrichment:
            actionable_vulns = [v for v in vulns if v.fix_available is True]
            unfixed_vulns = [v for v in vulns if v.fix_available is not True]
        else:
            actionable_vulns = list(vulns)
            unfixed_vulns = []
        if stats_out is not None:
            stats_out["cves_fixable"] = len(actionable_vulns)
            stats_out["cves_unfixed"] = len(unfixed_vulns)

        if actionable_vulns:
            best_sev = min(
                (v.severity for v in actionable_vulns),
                key=lambda s: _SEV_SORT_RANK.get(s, 99),
            )
            sev = Severity.LOW if best_sev == Severity.INFO else best_sev
            pkg_names = sorted({v.package_name for v in actionable_vulns})
            cve_ids = sorted({v.cve_id for v in actionable_vulns})[:20]
            evidence_lines = [
                (
                    f"{v.package_name} ({v.installed_version} -> {v.fixed_version}) -> {v.cve_id} "
                    f"[{v.severity.value}] : {v.summary[:100]}"
                    if v.fixed_version
                    else f"{v.package_name} ({v.installed_version}) -> {v.cve_id} "
                    f"[{v.severity.value}] : {v.summary[:100]}"
                )
                for v in actionable_vulns[:15]
            ]
            upgrade_cmd = (
                [
                    f"apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y {' '.join(pkg_names[:20])}"
                ]
                if os_info.package_manager == "apt"
                else [f"dnf upgrade -y {' '.join(pkg_names[:20])}"]
            )
            findings.append(
                Finding(
                    id="pkg-cve-matches",
                    category="packages",
                    severity=sev,
                    title=f"{len(actionable_vulns)} vulnérabilité(s) CVE corrigible(s) détectée(s) sur {len(pkg_names)} paquet(s)",
                    summary=f"Correctifs publiés pour : {', '.join(pkg_names[:10])}",
                    evidence="\n".join(evidence_lines),
                    explanation=(
                        "Le croisement des versions installées avec OSV.dev indique que des correctifs "
                        "officiels sont publiés par votre distribution pour ces vulnérabilités."
                    ),
                    recommendation="Mettre à jour en priorité les paquets listés via le gestionnaire de paquets officiel.",
                    cve_ids=cve_ids,
                    remediation=RemediationAction(
                        id="fix-vulnerable-packages",
                        title="Mettre à jour les paquets affectés par des CVE corrigibles",
                        description="Actualise le cache et met à jour uniquement les paquets disposant d'un correctif officiel.",
                        commands=upgrade_cmd,
                        files_affected=[],
                        risk_level=RiskLevel.HIGH,
                        requires_root=True,
                        crash_warning="La mise à jour de bibliothèques système ou services peut provoquer un redémarrage de service.",
                        rollback_hint=(
                            "Consulter /var/log/apt/history.log pour identifier les paquets mis à jour."
                            if os_info.package_manager == "apt"
                            else "dnf history undo last"
                        ),
                    ),
                )
            )

        if unfixed_vulns:
            unfixed_pkgs = sorted({v.package_name for v in unfixed_vulns})
            unfixed_cves = sorted({v.cve_id for v in unfixed_vulns})[:20]
            has_severe_unfixed = any(
                v.fix_available is False and v.severity in (Severity.CRITICAL, Severity.HIGH)
                for v in unfixed_vulns
            )
            unfixed_sev = Severity.LOW if has_severe_unfixed else Severity.INFO
            unfixed_evidence = [
                (
                    f"{v.package_name} ({v.installed_version}) -> {v.cve_id} "
                    f"[{v.severity.value}, "
                    f"{'aucun correctif distro' if v.fix_available is False else 'correctif non vérifié'}] : "
                    f"{v.summary[:95]}"
                )
                for v in unfixed_vulns[:15]
            ]
            findings.append(
                Finding(
                    id="pkg-cve-unfixed",
                    category="packages",
                    severity=unfixed_sev,
                    title=(
                        f"{len(unfixed_vulns)} CVE suivie(s) sans correctif disponible dans les dépôts "
                        f"({len(unfixed_pkgs)} paquet(s))"
                    ),
                    summary=(
                        f"Paquets déjà à jour ({', '.join(unfixed_pkgs[:10])}) : "
                        "aucun correctif APT/DNF publié pour l'instant."
                    ),
                    evidence="\n".join(unfixed_evidence),
                    explanation=(
                        "OSV.dev recense des vulnérabilités ouvertes dans le suivi de sécurité de votre distribution "
                        "pour lesquelles aucune version corrigée n'est encore publiée dans les dépôts standards "
                        "(priorité basse/différée, correctif amont en attente ou couverture étendue type Ubuntu Pro ESM). "
                        "Exécuter `apt-get install --only-upgrade` ne peut donc rien modifier tant que l'éditeur "
                        "n'a pas publié de mise à jour."
                    ),
                    recommendation=(
                        "Aucune commande automatique n'est générée car vos paquets sont déjà en dernière version officielle. "
                        "Surveillez les prochaines mises à jour système ou marquez ce constat en KNOWN si le risque est accepté."
                    ),
                    cve_ids=unfixed_cves,
                    remediation=None,
                )
            )

    return findings, vulns, notes
