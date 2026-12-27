# Secuditor CLI – Copyright (c) 2026 Menahem Levinski

"""Cross-platform endpoint security settings audit."""

import glob
import json
import os
import platform
import re
import shutil
import time

import psutil

from ._utils import (
    _system_exe,
    find_powershell,
    is_server_core,
    is_windows_server,
    read_registry_value,
    run_command,
    run_command_result,
    run_powershell,
)

__all__ = ["SecurityAudit", "SecuritySettingsAudit", "EndpointSecurity"]


class SecuritySettingsAudit:
    """Collect endpoint security configuration and status across Windows, Linux, and macOS."""

    _KNOWN_FW_MANAGERS = (
        "AVG Antivirus",
        "Avast",
        "Kaspersky",
        "McAfee",
        "Bitdefender",
        "Norton",
        "Trend Micro",
        "Sophos",
    )

    _LINUX_EDR_PROCESSES = {
        "clamd": "ClamAV",
        "freshclam": "ClamAV",
        "falcon-sensor": "CrowdStrike Falcon",
        "mdatp": "Microsoft Defender for Endpoint",
        "wdavdaemon": "Microsoft Defender for Endpoint",
        "sentinelagent": "SentinelOne",
        "wazuh-agentd": "Wazuh Agent",
        "osqueryd": "osquery",
        "besclient": "BigFix",
    }

    _MACOS_EDR_PROCESSES = {
        "falcond": "CrowdStrike Falcon",
        "wdavdaemon": "Microsoft Defender for Endpoint",
        "sentineld": "SentinelOne",
        "osqueryd": "osquery",
        "Little Snitch Daemon": "Little Snitch",
    }

    _SERVER_EDR_SERVICES = (
        ("Microsoft Defender for Endpoint", "Sense"),
        ("CrowdStrike Falcon", "CSFalconService"),
        ("SentinelOne", "SentinelAgent"),
        ("Sophos Endpoint", "Sophos Endpoint Defense Service"),
        ("Sophos Endpoint", "SAVService"),
        ("ESET Endpoint Security", "ekrn"),
        ("Trend Micro", "TMBMServer"),
        ("Carbon Black", "CbDefense"),
        ("Palo Alto Cortex XDR", "cyserver"),
        ("Trellix / McAfee", "mfemms"),
        ("Symantec Endpoint Protection", "SepMasterService"),
        ("Bitdefender Endpoint", "EPProtectedService"),
    )

    @classmethod
    def _detect_server_edr_services(cls):
        """Read-only inspection of common enterprise AV/EDR Windows services (for Server SKUs without SecurityCenter2)."""
        found = {}
        for display_name, svc_name in cls._SERVER_EDR_SERVICES:
            try:
                svc = psutil.win_service_get(svc_name)
                running = str(svc.status() or "").strip().lower() == "running"
                if display_name not in found or running:
                    found[display_name] = running
            except Exception:
                continue
        return list(found.items())

    def _windows_bitlocker_manage_bde(self):
        """Read-only BitLocker status fallback via manage-bde.exe (works on Windows Server & Server Core)."""
        bde_exe = _system_exe("manage-bde.exe")
        if not bde_exe or not os.path.isfile(bde_exe):
            if is_windows_server():
                return "N/A (Feature Not Installed)"
            return None
        bde_out = self._run([bde_exe, "-status"])
        if not bde_out:
            return None
        saw_off = False
        for line in bde_out.splitlines():
            low = line.strip().lower()
            if "protection status:" in low:
                val = low.split(":", 1)[1].strip()
                if re.search(r"\bon\b", val):
                    return "Enabled"
                if re.search(r"\boff\b", val):
                    saw_off = True
        if saw_off:
            return "Disabled"
        return None

    def __init__(self, timeout=10.0):
        self.timeout = timeout
        self.system = platform.system()

    def _run(self, command):
        return run_command(command, timeout=self.timeout)

    def _run_result(self, command):
        return run_command_result(command, timeout=self.timeout)

    def _windows_ps_bundle(self):
        """Run a single batched PowerShell query for Windows endpoint security signals."""
        if not find_powershell():
            return {}

        on_server = is_windows_server()
        on_core = is_server_core()

        sc2_block = (
            "$av = @(); $fw = @(); "
            if on_server
            else (
                "$av = @(Get-CimInstance -Namespace 'root/SecurityCenter2' "
                "-ClassName AntiVirusProduct -ErrorAction SilentlyContinue "
                "| Select-Object displayName,productState); "
                "$fw = @(Get-CimInstance -Namespace 'root/SecurityCenter2' "
                "-ClassName FirewallProduct -ErrorAction SilentlyContinue "
                "| Select-Object displayName,productState); "
            )
        )
        shell_bl_block = (
            ""
            if on_core
            else (
                "if ($null -eq $bl) { "
                "try { "
                "$s = New-Object -ComObject Shell.Application; "
                "$vals = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' "
                "-ErrorAction SilentlyContinue | ForEach-Object { "
                "$p = ($_.DeviceID + '\\'); "
                "$s.NameSpace($p).Self.ExtendedProperty('System.Volume.BitLockerProtection') }); "
                "$bl = @{ source = 'shell'; values = $vals } "
                "} catch {} }; "
            )
        )

        script = (
            "$def = $null; "
            "try { $def = Get-MpComputerStatus -ErrorAction Stop "
            "| Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled } catch {}; "
            + sc2_block
            + "$dep = $null; "
            "try { $dep = (Get-CimInstance Win32_OperatingSystem "
            "-ErrorAction SilentlyContinue).DataExecutionPrevention_SupportPolicy } catch {}; "
            "$dg_run = $null; $dg_avail = $null; $dg_umci = $null; $dg_kmci = $null; "
            "try { $dg = Get-CimInstance -Namespace 'root\\Microsoft\\Windows\\DeviceGuard' "
            "-ClassName Win32_DeviceGuard -ErrorAction Stop; "
            "if ($null -ne $dg) { $dg_run = @($dg.SecurityServicesRunning); "
            "$dg_avail = @($dg.AvailableSecurityProperties); "
            "$dg_umci = $dg.UsermodeCodeIntegrityPolicyEnforcementStatus; "
            "$dg_kmci = $dg.CodeIntegrityPolicyEnforcementStatus } } catch {}; "
            "$ep = $null; "
            "try { $ep = [string](Get-ExecutionPolicy -ErrorAction SilentlyContinue) } catch {}; "
            "$bl = $null; "
            "try { "
            "$bl_vols = @(Get-BitLockerVolume -ErrorAction Stop "
            "| Select-Object -ExpandProperty ProtectionStatus); "
            "if ($bl_vols.Count -gt 0) { $bl = @{ source = 'cmdlet'; values = $bl_vols } } "
            "} catch {}; "
            + shell_bl_block
            + "$sb_wmi = $null; "
            "try { $sb_wmi = (Get-CimInstance -Namespace 'root\\Microsoft\\Windows\\HardwareManagement' "
            "-ClassName MS_SecureBoot -ErrorAction SilentlyContinue).SecureBootEnabled } catch {}; "
            "[PSCustomObject]@{ "
            "defender = $def; av = $av; fw = $fw; dep = $dep; dg_running = $dg_run; "
            "dg_available = $dg_avail; dg_umci = $dg_umci; dg_kmci = $dg_kmci; "
            "exec_policy = $ep; bitlocker = $bl; sb_wmi = $sb_wmi "
            "} | ConvertTo-Json -Depth 4 -Compress"
        )
        data = run_powershell(script, timeout=self.timeout, parse_json=True)
        return data if isinstance(data, dict) else {}

    def _windows_firewall_managed_by(self):
        for proc in psutil.process_iter(["name"]):
            try:
                pname = proc.info.get("name") or ""
                if pname:
                    for av in self._KNOWN_FW_MANAGERS:
                        if av.lower() in pname.lower():
                            return {"managed": True, "product_name": av}
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return {"managed": False, "product_name": None}

    @staticmethod
    def _parse_sc2_products(raw_items):
        """Decode SecurityCenter2 product entries into (display_name, is_active | None)."""
        if isinstance(raw_items, dict):
            items = [raw_items]
        elif isinstance(raw_items, list):
            items = raw_items
        else:
            return []

        parsed = []
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get("displayName") or "").strip()
            if not name:
                continue
            try:
                state = int(item.get("productState"))
                # SecurityCenter2 state nibble (0xF000): 0x1000 = enabled/active
                active = (state & 0xF000) == 0x1000
            except (TypeError, ValueError):
                active = None
            parsed.append((name, active))
        return parsed

    def _windows_firewall_state(self):
        try:
            # Verify the Windows Defender Firewall service (mpssvc) is running.
            svc_out = (self._run(["sc.exe", "query", "mpssvc"]) or "").upper()
            if "STOPPED" in svc_out or "STOP_PENDING" in svc_out:
                return "Off"

            import winreg

            profiles = {"Domain": True, "Private": True, "Public": True}
            gpo_reg_path = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"
            reg_path = (
                r"SYSTEM\CurrentControlSet\Services\SharedAccess"
                r"\Parameters\FirewallPolicy"
            )
            profile_keys = {
                "Domain": "DomainProfile",
                "Private": "StandardProfile",
                "Public": "PublicProfile",
            }
            access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, reg_path, 0, access
            ):
                pass

            for name, subkey in profile_keys.items():
                resolved = None
                for base_path in (gpo_reg_path, reg_path):
                    val = read_registry_value(
                        "HKLM", f"{base_path}\\{subkey}", "EnableFirewall"
                    )
                    if val is not None:
                        try:
                            resolved = bool(int(val))
                            break
                        except (TypeError, ValueError):
                            continue
                profiles[name] = True if resolved is None else resolved

            if all(profiles.values()):
                return "On"
            if any(profiles.values()):
                return "Partially"
            return "Off"
        except Exception:
            return "Unknown"

    _FW_HIGH_RISK_PUBLIC_PORTS = frozenset({
        21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986,
    })
    _FW_RISKY_LOLBINS = frozenset({
        "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe",
        "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
        "certutil.exe", "nc.exe", "ncat.exe",
    })

    @classmethod
    def _parse_firewall_rule_findings(cls, rule_entries, enabled_profiles):
        """Evaluate raw Windows Firewall registry rule strings for high-confidence inbound exposures."""
        findings = []
        seen = set()

        for val_name, raw_val in rule_entries:
            if not isinstance(raw_val, str) or "|" not in raw_val:
                continue
            fields = {}
            for part in raw_val.split("|"):
                if "=" in part:
                    fk, fv = part.split("=", 1)
                    fields.setdefault(fk, []).append(fv)

            if (fields.get("Action") or [""])[0].strip().lower() != "allow":
                continue
            if (fields.get("Active") or ["true"])[0].strip().lower() != "true":
                continue
            if (fields.get("Dir") or [""])[0].strip().lower() != "in":
                continue

            sec = (fields.get("Security") or fields.get("Auth") or [""])[0].strip().lower()
            if sec in ("authenticate", "authenc", "authdynenc", "authnoencap"):
                continue

            raw_profs = fields.get("Profile") or []
            if not raw_profs:
                rule_profs = {"Domain", "Private", "Public"}
            else:
                rule_profs = set()
                for rp in raw_profs:
                    rpl = rp.strip().lower()
                    if rpl == "domain":
                        rule_profs.add("Domain")
                    elif rpl == "private":
                        rule_profs.add("Private")
                    elif rpl == "public":
                        rule_profs.add("Public")
            active_profs = rule_profs & enabled_profiles
            if not active_profs:
                continue

            ra_vals = []
            for ra_key in ("RA4", "RA6", "RA42", "RA62"):
                ra_vals.extend(x.strip() for x in (fields.get(ra_key) or []) if x.strip())
            any_remote = (not ra_vals) or any(
                x.lower() in (
                    "*", "any", "0.0.0.0/0", "0.0.0.0/0.0.0.0",
                    "0.0.0.0-255.255.255.255", "::/0", "internet",
                )
                for x in ra_vals
            )
            if not any_remote:
                continue

            proto = [x.strip() for x in (fields.get("Protocol") or []) if x.strip()]
            lport = []
            for fk, fvals in fields.items():
                if fk == "LPort" or fk.startswith("LPort2_"):
                    lport.extend(x.strip() for x in fvals if x.strip())
            app = (fields.get("App") or [""])[0].strip()
            svc = (fields.get("Svc") or [""])[0].strip()
            pkg = (fields.get("AppPkgId") or [""])[0].strip()

            any_proto = (not proto) or any(x.lower() in ("*", "any") for x in proto)
            any_lport = (not lport) or any(x.lower() in ("*", "any") for x in lport)
            has_app = bool(app) and app.lower() not in ("*", "any")
            has_svc = bool(svc) and svc.lower() not in ("*", "any")
            has_pkg = bool(pkg) and pkg.lower() not in ("*", "any")
            any_app = (not has_app) and (not has_svc) and (not has_pkg)

            rule_name = (fields.get("Name") or [val_name])[0].strip() or val_name
            if rule_name.startswith("@") and val_name and not val_name.startswith("{"):
                rule_name = val_name
            prof_str = ", ".join(p for p in ("Domain", "Private", "Public") if p in active_profs)

            finding = None
            if any_app:
                if any_proto and any_lport:
                    finding = ("Any-Any Rule", f"{rule_name} [All Protocols/Ports | {prof_str}]")
                elif any_lport and any(x in ("6", "17") for x in proto):
                    p_lbl = "/".join("TCP" if x == "6" else "UDP" for x in proto if x in ("6", "17"))
                    finding = ("Any-Port Rule", f"{rule_name} [{p_lbl} All Ports | {prof_str}]")
                elif lport:
                    wide_range = None
                    for lp in lport:
                        if "-" in lp:
                            a, b = lp.split("-", 1)
                            if a.isdigit() and b.isdigit() and (int(b) - int(a) >= 1000):
                                wide_range = lp
                                break
                    if wide_range:
                        finding = ("Wide Port Range", f"{rule_name} [Ports {wide_range} | {prof_str}]")

            if finding is None and has_app:
                base = app.lower().rsplit("\\", 1)[-1]
                if base in cls._FW_RISKY_LOLBINS:
                    port_desc = ",".join(lport[:4]) if lport else "Any Port"
                    finding = ("LOLBin Inbound", f"{rule_name} [{base} ({port_desc}) | {prof_str}]")

            if finding is None and "Public" in active_profs:
                if any_lport and (any_proto or any(x in ("6", "17") for x in proto)):
                    finding = ("Public Risky Port", f"{rule_name} [All Ports | Public]")
                elif lport:
                    matched_ports = set()
                    for lp in lport:
                        lp_low = lp.lower()
                        if lp_low == "rpc-epmap":
                            if 135 in cls._FW_HIGH_RISK_PUBLIC_PORTS:
                                matched_ports.add(135)
                        elif lp.isdigit():
                            pnum = int(lp)
                            if pnum in cls._FW_HIGH_RISK_PUBLIC_PORTS:
                                matched_ports.add(pnum)
                        elif "-" in lp:
                            a, b = lp.split("-", 1)
                            if a.isdigit() and b.isdigit():
                                lo, hi = int(a), int(b)
                                for rp in cls._FW_HIGH_RISK_PUBLIC_PORTS:
                                    if lo <= rp <= hi:
                                        matched_ports.add(rp)
                    if matched_ports:
                        ports_str = ",".join(str(p) for p in sorted(matched_ports)[:5])
                        finding = ("Public Risky Port", f"{rule_name} [Port {ports_str} | Public]")

            if finding is not None and finding not in seen:
                seen.add(finding)
                findings.append(finding)

        return findings

    def _windows_firewall_weak_rules(self):
        """Read-only registry audit for Windows Firewall inbound exposures."""
        try:
            svc_out = (self._run(["sc.exe", "query", "mpssvc"]) or "").upper()
            if "STOPPED" in svc_out or "STOP_PENDING" in svc_out:
                return []

            import winreg

            gpo_base = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"
            loc_base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
            profile_keys = {
                "Domain": "DomainProfile",
                "Private": "StandardProfile",
                "Public": "PublicProfile",
            }
            access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
            enabled_profiles = set()
            rule_eval_profiles = set()
            local_merge_profiles = set()
            findings = []

            for prof_name, subkey in profile_keys.items():
                enabled = None
                default_in = None
                block_all_inbound = None
                allow_local_merge = None
                for base_path in (gpo_base, loc_base):
                    key_path = f"{base_path}\\{subkey}"
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, access) as key:
                            if enabled is None:
                                try:
                                    v, _ = winreg.QueryValueEx(key, "EnableFirewall")
                                    enabled = bool(int(v))
                                except (FileNotFoundError, TypeError, ValueError):
                                    pass
                            if default_in is None:
                                try:
                                    v, _ = winreg.QueryValueEx(key, "DefaultInboundAction")
                                    default_in = int(v)
                                except (FileNotFoundError, TypeError, ValueError):
                                    pass
                            if block_all_inbound is None:
                                try:
                                    v, _ = winreg.QueryValueEx(key, "DoNotAllowExceptions")
                                    block_all_inbound = bool(int(v))
                                except (FileNotFoundError, TypeError, ValueError):
                                    pass
                            if base_path == gpo_base and allow_local_merge is None:
                                try:
                                    v, _ = winreg.QueryValueEx(key, "AllowLocalPolicyMerge")
                                    allow_local_merge = bool(int(v))
                                except (FileNotFoundError, TypeError, ValueError):
                                    pass
                    except OSError:
                        continue

                is_on = True if enabled is None else enabled
                if is_on:
                    enabled_profiles.add(prof_name)
                    if not block_all_inbound:
                        rule_eval_profiles.add(prof_name)
                        if allow_local_merge is not False:
                            local_merge_profiles.add(prof_name)
                        if default_in == 0:
                            findings.append(
                                ("Default Inbound", f"{prof_name} profile allows all inbound traffic by default")
                            )

            if not enabled_profiles:
                return []

            if rule_eval_profiles:
                gpo_entries = []
                loc_entries = []
                for rules_path, target_list in (
                    (f"{gpo_base}\\FirewallRules", gpo_entries),
                    (f"{loc_base}\\FirewallRules", loc_entries),
                ):
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rules_path, 0, access) as rk:
                            idx = 0
                            while True:
                                try:
                                    vname, vval, _ = winreg.EnumValue(rk, idx)
                                    idx += 1
                                    if isinstance(vval, str):
                                        target_list.append((vname, vval))
                                except OSError:
                                    break
                    except OSError:
                        continue

                if gpo_entries:
                    findings.extend(self._parse_firewall_rule_findings(gpo_entries, rule_eval_profiles))
                if loc_entries and local_merge_profiles:
                    findings.extend(self._parse_firewall_rule_findings(loc_entries, local_merge_profiles))
            return findings
        except Exception:
            return []

    @staticmethod
    def _windows_defender_exclusions():
        """Read-only registry summary of broad/high-risk Windows Defender exclusions."""
        try:
            import winreg

            access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
            excl_paths = set()
            excl_exts = set()
            excl_procs = set()
            perm_denied = False
            readable_any = False

            for root_base in (
                r"SOFTWARE\Microsoft\Windows Defender\Exclusions",
                r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
            ):
                for sub_name, bucket in (
                    ("Paths", excl_paths),
                    ("Extensions", excl_exts),
                    ("Processes", excl_procs),
                ):
                    try:
                        with winreg.OpenKey(
                            winreg.HKEY_LOCAL_MACHINE,
                            f"{root_base}\\{sub_name}",
                            0,
                            access,
                        ) as k:
                            readable_any = True
                            idx = 0
                            while True:
                                try:
                                    vname, _, _ = winreg.EnumValue(k, idx)
                                    idx += 1
                                    if isinstance(vname, str) and vname.strip():
                                        bucket.add(vname.strip())
                                except OSError:
                                    break
                    except PermissionError:
                        perm_denied = True
                    except (FileNotFoundError, OSError):
                        continue

            if perm_denied and not readable_any:
                return "Admin Required (Exclusions restricted to Administrators)"

            broad_path_exact = {
                "*", "c:", "c:\\", "d:", "d:\\", "e:", "e:\\",
                "c:\\users", "c:\\programdata", "c:\\windows", "c:\\temp",
                "%temp%", "%tmp%", "%appdata%", "%localappdata%", "%userprofile%",
                "%systemdrive%", "%windir%", "%systemroot%", "%programdata%", "%public%",
            }
            broad_path_markers = ("\\appdata", "\\temp", "\\downloads", "\\desktop", "\\users\\public")
            risky_exts = {
                "exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "jse", "msi", "scr", "hta", "com", "pif", "jar", "sys",
            }
            risky_procs = {
                "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
            }

            risky_hits = []
            for p in sorted(excl_paths):
                p_low = p.lower().rstrip("\\")
                if (
                    p.lower() in broad_path_exact
                    or p_low in broad_path_exact
                    or (len(p_low) == 2 and p_low[1] == ":")
                    or any(m in p_low for m in broad_path_markers)
                ):
                    risky_hits.append(p)
            for e in sorted(excl_exts):
                e_raw = e.strip().lower()
                e_clean = e_raw.lstrip("*.")
                if e_raw in ("*", ".*", "*.*") or not e_clean:
                    risky_hits.append(e_raw or "*")
                elif e_clean in risky_exts:
                    risky_hits.append(f".{e_clean}")
            for pr in sorted(excl_procs):
                pr_base = os.path.basename(pr).strip().lower()
                if pr_base in ("*", "*.*", "*.exe") or pr_base in risky_procs:
                    risky_hits.append(pr_base)

            total_excl = len(excl_paths) + len(excl_exts) + len(excl_procs)
            denied_note = "; local exclusions access denied" if perm_denied else ""
            if risky_hits:
                sample = ", ".join(risky_hits[:3])
                more = f" +{len(risky_hits) - 3} more" if len(risky_hits) > 3 else ""
                return f"High Risk ({total_excl} total; risky: {sample}{more}{denied_note})"
            if total_excl > 0:
                return (
                    f"Configured ({total_excl} total: {len(excl_paths)} paths, "
                    f"{len(excl_exts)} ext, {len(excl_procs)} proc{denied_note})"
                )
            if perm_denied:
                return "Admin Required (Exclusions restricted to Administrators)"
            return "None (0 exclusions configured)"
        except Exception:
            return "Unknown"

    @staticmethod
    def _windows_powershell_hardening():
        """Read-only check for PSv2 downgrade risk and PowerShell audit logging policies."""
        try:
            ver_str = read_registry_value(
                "HKLM",
                r"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine",
                "PowerShellVersion",
            )
            psv2_engine = str(ver_str or "").strip().startswith("2.")

            inst_val = read_registry_value(
                "HKLM",
                r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v2.0.50727",
                "Install",
            )
            try:
                net2_present = inst_val is not None and int(inst_val) == 1
            except (TypeError, ValueError):
                net2_present = False
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            if not net2_present:
                net2_present = any(
                    os.path.isfile(os.path.join(sys_root, "Microsoft.NET", arch, "v2.0.50727", "mscorlib.dll"))
                    for arch in ("Framework64", "Framework")
                )

            psv2_gac_dll = os.path.join(
                sys_root,
                "assembly",
                "GAC_MSIL",
                "System.Management.Automation",
                "1.0.0.0__31bf3856ad364e35",
                "System.Management.Automation.dll",
            )
            psv2_installed = psv2_engine and net2_present and os.path.isfile(psv2_gac_dll)

            def _pol_on(subkey, val_name):
                v = read_registry_value("HKLM", subkey, val_name)
                try:
                    return v is not None and int(v) == 1
                except (TypeError, ValueError):
                    return False

            sbl_on = _pol_on(
                r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                "EnableScriptBlockLogging",
            )
            mod_on = _pol_on(
                r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging",
                "EnableModuleLogging",
            )
            tr_on = _pol_on(
                r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription",
                "EnableTranscripting",
            )

            ps_details = (
                f"PSv2: {'Installed' if psv2_installed else 'Absent'}, "
                f"ScriptBlock: {'On' if sbl_on else 'Off'}, "
                f"Module: {'On' if mod_on else 'Off'}, "
                f"Transcript: {'On' if tr_on else 'Off'}"
            )
            if psv2_installed:
                return f"Downgrade Risk ({ps_details})"
            if sbl_on or mod_on or tr_on:
                return f"Hardened ({ps_details})"
            return f"Default ({ps_details})"
        except Exception:
            return "Unknown"

    @staticmethod
    def _windows_application_control(umci_status=None, kmci_status=None):
        """Read-only WDAC (Code Integrity) and AppLocker policy check."""
        try:
            import winreg

            def _to_int(val):
                if val is None or isinstance(val, bool):
                    return None
                try:
                    return int(str(val).strip())
                except (TypeError, ValueError):
                    return None

            umci_val = _to_int(umci_status)
            kmci_val = _to_int(kmci_status)

            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            ci_root = os.path.join(sys_root, "System32", "CodeIntegrity")
            si_policy = os.path.isfile(os.path.join(ci_root, "SiPolicy.p7b"))
            active_cip_dir = os.path.join(ci_root, "CiPolicies", "Active")
            cip_count = 0
            if os.path.isdir(active_cip_dir):
                try:
                    cip_count = sum(
                        1 for fn in os.listdir(active_cip_dir)
                        if fn.lower().endswith(".cip") and os.path.isfile(os.path.join(active_cip_dir, fn))
                    )
                except OSError:
                    cip_count = 0
            total_policies = cip_count + (1 if si_policy else 0)
            pol_word = "policy" if total_policies == 1 else "policies"

            if umci_val == 2:
                wdac_state = "enforced"
                wdac_label = (
                    f"Enforced ({total_policies} {pol_word})"
                    if total_policies > 0
                    else "Enforced"
                )
            elif umci_val == 1:
                wdac_state = "audit"
                wdac_label = (
                    f"Audit Only ({total_policies} {pol_word})"
                    if total_policies > 0
                    else "Audit Only"
                )
            elif umci_val == 0:
                wdac_state = "off"
                if total_policies > 0:
                    scope_note = "inbox/kernel" if kmci_val == 2 else "inactive/inbox"
                    wdac_label = f"User-Mode Off ({total_policies} {scope_note} {pol_word})"
                else:
                    wdac_label = "Not Configured"
            else:
                # Fallback when Win32_DeviceGuard enforcement status is unavailable
                if total_policies > 0:
                    wdac_state = "enforced"
                    if si_policy and cip_count > 0:
                        wdac_label = f"Active ({total_policies} policies)"
                    elif cip_count > 0:
                        wdac_label = f"Active ({cip_count} {pol_word})"
                    else:
                        wdac_label = "Active (SiPolicy)"
                else:
                    wdac_state = "off"
                    wdac_label = "Not Configured"

            access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
            al_enforced = 0
            al_audit = 0
            for coll in ("Exe", "Script", "Msi", "Dll", "Appx"):
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        rf"SOFTWARE\Policies\Microsoft\Windows\SrpV2\{coll}",
                        0,
                        access,
                    ) as k:
                        sub_cnt, _, _ = winreg.QueryInfoKey(k)
                        if sub_cnt == 0:
                            continue
                        try:
                            mode_val, _ = winreg.QueryValueEx(k, "EnforcementMode")
                            if int(mode_val) == 0:
                                al_audit += 1
                            else:
                                al_enforced += 1
                        except FileNotFoundError:
                            al_enforced += 1
                        except (ValueError, TypeError):
                            al_audit += 1
                except (FileNotFoundError, PermissionError, OSError):
                    continue

            appid_running = False
            if al_enforced > 0 or al_audit > 0:
                try:
                    appid_running = psutil.win_service_get("AppIDSvc").status().lower() == "running"
                except Exception:
                    appid_running = False

            if al_enforced > 0 or al_audit > 0:
                if not appid_running:
                    al_label = f"Configured ({al_enforced + al_audit} collections, AppIDSvc stopped)"
                elif al_enforced > 0 and al_audit > 0:
                    al_label = f"Enforced ({al_enforced}) / Audit ({al_audit})"
                elif al_enforced > 0:
                    al_label = f"Enforced ({al_enforced} collections)"
                else:
                    al_label = f"Audit ({al_audit} collections)"
            else:
                al_label = "Not Configured"

            ac_details = f"WDAC: {wdac_label}, AppLocker: {al_label}"
            if wdac_state == "enforced" or (al_enforced > 0 and appid_running):
                return f"Enforced ({ac_details})"
            if wdac_state == "audit" or (al_audit > 0 and appid_running):
                return f"Audit Only ({ac_details})"
            if al_enforced > 0 or al_audit > 0:
                return f"Inactive ({ac_details})"
            if total_policies > 0:
                return f"Not Enforced ({ac_details})"
            return "Not Configured (No active WDAC or AppLocker policy)"
        except Exception:
            return "Unknown"

    @staticmethod
    def _windows_auto_screen_lock():
        try:
            inactivity = None
            lock_disabled_by_policy = False
            lock_on_sleep = True

            sys_pol_path = (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
            )
            raw_inactivity = read_registry_value(
                "HKLM", sys_pol_path, "InactivityTimeoutSecs"
            )
            if raw_inactivity is not None:
                try:
                    inactivity = int(raw_inactivity)
                except (TypeError, ValueError):
                    pass

            for root_name in ("HKLM", "HKCU"):
                disable_lock = read_registry_value(
                    root_name, sys_pol_path, "DisableLockWorkstation"
                )
                if disable_lock is not None:
                    try:
                        if int(disable_lock) == 1:
                            lock_disabled_by_policy = True
                    except (TypeError, ValueError):
                        pass

            console_lock_guid = "0e796bdb-100d-47d6-a2d5-f7d2daa51f51"
            gpo_wake_path = (
                rf"SOFTWARE\Policies\Microsoft\Power"
                rf"\PowerSettings\{console_lock_guid}"
            )
            wake_indices = []
            for idx_name in ("ACSettingIndex", "DCSettingIndex"):
                val = read_registry_value("HKLM", gpo_wake_path, idx_name)
                if val is not None:
                    try:
                        wake_indices.append(int(val))
                    except (TypeError, ValueError):
                        pass

            if wake_indices:
                lock_on_sleep = all(v != 0 for v in wake_indices)
            else:
                schemes_path = (
                    r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes"
                )
                active_guid = read_registry_value(
                    "HKLM", schemes_path, "ActivePowerScheme"
                )
                if active_guid:
                    user_wake_path = (
                        rf"{schemes_path}\{active_guid}"
                        r"\fea3413e-7e05-4911-9a71-700331f1c294"
                        rf"\{console_lock_guid}"
                    )
                    scheme_indices = []
                    for idx_name in ("ACSettingIndex", "DCSettingIndex"):
                        val = read_registry_value(
                            "HKLM", user_wake_path, idx_name
                        )
                        if val is not None:
                            try:
                                scheme_indices.append(int(val))
                            except (TypeError, ValueError):
                                pass
                    if scheme_indices:
                        lock_on_sleep = all(v != 0 for v in scheme_indices)

            desktop_paths = (
                r"Software\Policies\Microsoft\Windows\Control Panel\Desktop",
                r"Control Panel\Desktop",
            )
            ss_active = None
            ss_secure = None
            ss_timeout = None
            for d_path in desktop_paths:
                if ss_active is None:
                    val = read_registry_value("HKCU", d_path, "ScreenSaveActive")
                    if val is not None:
                        ss_active = str(val).strip()
                if ss_secure is None:
                    val = read_registry_value(
                        "HKCU", d_path, "ScreenSaverIsSecure"
                    )
                    if val is not None:
                        ss_secure = str(val).strip()
                if ss_timeout is None:
                    val = read_registry_value(
                        "HKCU", d_path, "ScreenSaveTimeOut"
                    )
                    if val is not None:
                        try:
                            ss_timeout = int(str(val).strip())
                        except (TypeError, ValueError):
                            pass

            screen_lock = (
                ss_active == "1"
                and ss_secure == "1"
                and (ss_timeout is None or ss_timeout > 0)
            )

            if lock_disabled_by_policy:
                return "Disabled (Workstation locking disabled by policy)"
            if inactivity is not None and inactivity > 0:
                timeout_label = (
                    f"{round(inactivity / 60)}min"
                    if inactivity >= 60
                    else f"{inactivity}s"
                )
                return f"Enforced ({timeout_label} inactivity timeout)"
            if inactivity == 0:
                if screen_lock:
                    return (
                        "Default (Secure screen saver lock; "
                        "inactivity policy 0s)"
                    )
                return "Disabled (Inactivity timeout set to 0s)"
            if is_server_core():
                return "N/A (Server Core)"
            if lock_on_sleep:
                if screen_lock:
                    return "Default (Sleep lock + secure screen lock)"
                return "Default (Sleep lock enabled)"
            if screen_lock:
                return "Default (Secure screen saver lock)"
            return "Disabled (No policy enforced)"
        except Exception:
            return "Unknown"

    @staticmethod
    def _windows_anonymous_access():
        try:
            checks = (
                (
                    r"SYSTEM\CurrentControlSet\Control\Lsa",
                    "RestrictAnonymous",
                    "Legacy default",
                ),
                (
                    r"SYSTEM\CurrentControlSet\Control\Lsa",
                    "RestrictAnonymousSAM",
                    "Anonymous SAM enumeration – Exposed",
                ),
                (
                    r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
                    "RestrictNullSessAccess",
                    "Null-session access – Exposed",
                ),
            )

            findings = []
            all_restricted = True

            for key_path, value_name, remark in checks:
                val = read_registry_value("HKLM", key_path, value_name)
                if val is None:
                    all_restricted = False
                    continue
                try:
                    int_val = int(val)
                except (TypeError, ValueError):
                    all_restricted = False
                    continue

                if int_val == 0:
                    all_restricted = False
                    findings.append(f"{value_name} = {int_val}: {remark}")

            if all_restricted:
                return "Restricted"
            if findings:
                return "; ".join(findings)
            return "Unknown (Policy Values Missing)"
        except Exception:
            return "Unknown"

    @staticmethod
    def _windows_defender_asr():
        try:
            import winreg

            asr_paths = (
                r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules",
                r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules",
            )
            rules = {}
            found_key = False
            access_denied = False
            access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)

            for path in asr_paths:
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE, path, 0, access
                    ) as key:
                        found_key = True
                        idx = 0
                        while True:
                            try:
                                name, value, _ = winreg.EnumValue(key, idx)
                                idx += 1
                            except OSError:
                                break
                            guid = str(name).strip().lower()
                            if not guid:
                                continue
                            try:
                                rules[guid] = int(str(value).strip())
                            except (TypeError, ValueError):
                                continue
                except FileNotFoundError:
                    continue
                except PermissionError:
                    access_denied = True
                    continue

            if not found_key:
                return "Unknown" if access_denied else "Not Configured"
            if not rules:
                return "Not Configured"

            enabled = sum(1 for v in rules.values() if v == 1)
            audit = sum(1 for v in rules.values() if v == 2)
            warn = sum(1 for v in rules.values() if v == 6)
            disabled = sum(1 for v in rules.values() if v == 0)

            details = f"Block: {enabled}, Audit: {audit}"
            if warn:
                details += f", Warn: {warn}"
            details += f", Disabled: {disabled}"
            return f"Configured ({len(rules)} rules - {details})"
        except Exception:
            return "Unknown"

    @staticmethod
    def _windows_uac():
        key_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        enable_uac = read_registry_value("HKLM", key_path, "EnableLUA")
        if enable_uac is None:
            return "Not Found"
        try:
            if int(enable_uac) == 0:
                return "Disabled"
        except (TypeError, ValueError):
            return "Unknown"

        raw_consent = read_registry_value(
            "HKLM", key_path, "ConsentPromptBehaviorAdmin"
        )
        if raw_consent is None:
            consent_behavior = 5
        else:
            try:
                consent_behavior = int(raw_consent)
            except (TypeError, ValueError):
                consent_behavior = None

        raw_approval = read_registry_value(
            "HKLM", key_path, "TypeOfAdminApprovalMode"
        )
        try:
            admin_protection = (
                raw_approval is not None and int(raw_approval) == 2
            )
        except (TypeError, ValueError):
            admin_protection = False

        uac_levels = {
            0: "Without prompting (Potentially Dangerous)",
            1: "Prompt for credentials (Desktop Environment)",
            2: "Prompt for consent (Desktop Environment)",
            3: "Prompt for credentials",
            4: "Prompt for consent",
            5: "Prompt for consent (Non-Windows binaries)",
        }
        if consent_behavior is None:
            level_desc = f"Invalid ({raw_consent})"
        else:
            level_desc = uac_levels.get(
                consent_behavior, f"Invalid ({consent_behavior})"
            )

        if admin_protection:
            if level_desc.endswith(")"):
                level_desc = f"{level_desc[:-1]}, Administrator Protection)"
            else:
                level_desc = f"{level_desc} (Administrator Protection)"
        return level_desc

    @staticmethod
    def _windows_macro_policy():
        office_apps = ("Word", "Excel", "PowerPoint", "Access")
        office_vers = ("16.0", "15.0")

        found_vals = []
        for ver in office_vers:
            for app_name in office_apps:
                app_paths = (
                    ("HKCU", rf"Software\Policies\Microsoft\Office\{ver}\{app_name}\Security"),
                    ("HKLM", rf"Software\Policies\Microsoft\Office\{ver}\{app_name}\Security"),
                    ("HKCU", rf"Software\Microsoft\Office\{ver}\{app_name}\Security"),
                )
                for root_name, path in app_paths:
                    val = read_registry_value(root_name, path, "VBAWarnings")
                    if val is not None:
                        try:
                            found_vals.append((int(str(val).strip()), app_name, val))
                        except (TypeError, ValueError):
                            found_vals.append((None, app_name, val))
                        break

        if not found_vals:
            office_installed = False
            try:
                import winreg

                access_64 = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
                access_32 = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_32KEY", 0)
                probe_keys = (
                    r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration",
                    r"SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot",
                    r"SOFTWARE\Microsoft\Office\15.0\Common\InstallRoot",
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Winword.exe",
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\excel.exe",
                )
                for kp in probe_keys:
                    for acc in (access_64, access_32):
                        try:
                            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, kp, 0, acc):
                                office_installed = True
                                break
                        except OSError:
                            continue
                    if office_installed:
                        break
            except Exception:
                office_installed = True
            return (
                ["Default (System controlled)"]
                if office_installed
                else ["N/A (Office Not Installed)"]
            )

        mapping = {
            4: "Disabled (No macros)",
            3: "Disabled (Except digitally signed)",
            2: "Disabled (With notification)",
            1: "Enabled (All macros allowed - Unsafe)",
        }
        numeric_vals = [(v, app) for v, app, _ in found_vals if v in mapping]
        if numeric_vals:
            # Report the weakest (most permissive) effective policy across apps (1 = weakest, 4 = strictest)
            weakest = min(v for v, _ in numeric_vals)
            label = mapping[weakest]
            if weakest == 1:
                unsafe_apps = list(dict.fromkeys(app for v, app in numeric_vals if v == 1))
                label = f"{label} [{', '.join(unsafe_apps)}]"
            return [label]
        raw_first = found_vals[0][2]
        return [f"Unknown ({raw_first})"]

    def _windows_system_restore(self):
        if is_windows_server():
            return "N/A (Windows Server)"
        try:
            import winreg

            policy_path = r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore"
            for val_name in ("DisableSR", "DisableConfig"):
                val = read_registry_value("HKLM", policy_path, val_name)
                if val is not None:
                    try:
                        if int(val) == 1:
                            return "Disabled"
                    except (TypeError, ValueError):
                        pass

            key_path = (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"
            )
            access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, key_path, 0, access
                ):
                    pass
            except FileNotFoundError:
                return "Unusable (Server)"

            disable_sr = read_registry_value("HKLM", key_path, "DisableSR")
            if disable_sr is not None:
                try:
                    return "Disabled" if int(disable_sr) == 1 else "Enabled"
                except (TypeError, ValueError):
                    pass

            rp_interval = read_registry_value(
                "HKLM", key_path, "RPSessionInterval"
            )
            if rp_interval is not None:
                try:
                    return "Enabled" if int(rp_interval) >= 1 else "Disabled"
                except (TypeError, ValueError):
                    pass
        except Exception:
            return "Unknown"

        sc_out = (self._run(["sc.exe", "qc", "SDRSVC"]) or "").upper()
        if "DISABLED" in sc_out:
            return "Disabled"
        return "Unknown"

    @staticmethod
    def _windows_efs_scan():
        try:
            import ctypes

            invalid_attrs = 0xFFFFFFFF
            reparse_point = 0x400
            encrypted_attr = 0x4000
            get_file_attrs = ctypes.windll.kernel32.GetFileAttributesW
            skip_dirs = {
                "appdata",
                "application data",
                "windowsapps",
                ".git",
                "node_modules",
                "__pycache__",
            }

            efs_found = False
            checked_files = 0
            max_files = 15000
            deadline = time.monotonic() + 3.0

            for root, dirs, files in os.walk(
                os.path.expanduser("~"), followlinks=False
            ):
                kept_dirs = []
                for d in dirs:
                    if d.lower() in skip_dirs:
                        continue
                    d_path = os.path.join(root, d)
                    d_attrs = get_file_attrs(d_path)
                    if d_attrs in (-1, invalid_attrs):
                        continue
                    if d_attrs & reparse_point:
                        continue
                    kept_dirs.append(d)
                dirs[:] = kept_dirs

                for filename in files:
                    if checked_files >= max_files or time.monotonic() > deadline:
                        break
                    checked_files += 1
                    file_path = os.path.join(root, filename)
                    try:
                        attrs = get_file_attrs(file_path)
                        if attrs not in (-1, invalid_attrs) and (
                            attrs & encrypted_attr
                        ):
                            efs_found = True
                            break
                    except Exception:
                        continue

                if (
                    efs_found
                    or checked_files >= max_files
                    or time.monotonic() > deadline
                ):
                    break

            return (
                "Encrypted files found"
                if efs_found
                else "No encrypted files"
            )
        except Exception:
            return "Unknown"

    def _windows_audit(self):
        ps_data = self._windows_ps_bundle()

        result = {
            "Windows Defender": [],
            "Endpoint Protection": [],
            "Host-based Firewall": "Unknown",
            "Auto Screen Lock": "Unknown",
            "Office Macro Policy": "Unknown",
            "Defender ASR Rules": "Unknown",
            "Defender Exclusions": "Unknown",
            "UAC Elevation": "Unknown",
            "PowerShell Scripts": "Unknown",
            "PowerShell Hardening": "Unknown",
            "Application Control": "Unknown",
            "Anonymous Access": "Unknown",
            "Core Isolation": "Unknown",
            "Data Execution Prevention": "Unknown",
            "UEFI Secure Boot": "Unknown",
            "Encrypted File System": "Unknown",
            "BitLocker Drive Encryption": "Unknown",
            "Removable Storage": "Unknown",
            "USB AutoRun": "Unknown",
            "System Restore": "Unknown",
        }

        # 1. Windows Defender
        def_info = ps_data.get("defender")
        if isinstance(def_info, dict) and def_info:
            active = (
                def_info.get("AMServiceEnabled") is True
                and def_info.get("AntivirusEnabled") is True
                and def_info.get("RealTimeProtectionEnabled") is True
            )
            result["Windows Defender"].append(
                f"Windows Defender ({'Active' if active else 'Inactive'})"
            )
        else:
            sc_def = (self._run(["sc.exe", "query", "WinDefend"]) or "").upper()
            if "RUNNING" in sc_def:
                result["Windows Defender"].append("Windows Defender (Active)")
            elif "STOPPED" in sc_def:
                result["Windows Defender"].append("Windows Defender (Inactive)")
            else:
                result["Windows Defender"].append("Windows Defender (Unknown)")

        # 2. Third-party Endpoint Protection (SecurityCenter2 on client; native EDR services on Server)
        on_server = is_windows_server()
        if on_server:
            for edr_name, edr_active in self._detect_server_edr_services():
                result["Endpoint Protection"].append(
                    f"{edr_name} ({'Active' if edr_active else 'Inactive'})"
                )
        else:
            for name, active in self._parse_sc2_products(ps_data.get("av")):
                if name.lower() == "windows defender":
                    continue
                if active is None:
                    result["Endpoint Protection"].append(f"{name} (Unknown)")
                else:
                    result["Endpoint Protection"].append(
                        f"{name} ({'Active' if active else 'Inactive'})"
                    )

        # 3. Host-based Firewall (SecurityCenter2 3rd-party aware on client + Windows Firewall fallback)
        active_3p_fw = None
        if not on_server:
            for fw_name, fw_active in self._parse_sc2_products(ps_data.get("fw")):
                if fw_active is True and fw_name.lower() != "windows firewall":
                    active_3p_fw = fw_name
                    break

        if active_3p_fw:
            result["Host-based Firewall"] = f"{active_3p_fw} (On)"
        else:
            fw_info = self._windows_firewall_managed_by()
            controller = (
                fw_info["product_name"]
                if fw_info["managed"]
                else "Windows Firewall"
            )
            fw_state = self._windows_firewall_state()
            if fw_state != "Unknown":
                weak_rules = (
                    self._windows_firewall_weak_rules()
                    if controller == "Windows Firewall" and fw_state in ("On", "Partially")
                    else []
                )
                if weak_rules:
                    result["Host-based Firewall"] = f"{controller} ({fw_state} (Weak Rules))"
                    result["Host-based Firewall Weak Rules"] = [
                        f"{cat}: {det}" for cat, det in weak_rules
                    ]
                else:
                    result["Host-based Firewall"] = f"{controller} ({fw_state})"
            else:
                result["Host-based Firewall"] = "Unknown"

        # 4. Auto Screen Lock
        result["Auto Screen Lock"] = self._windows_auto_screen_lock()

        # 5. Office Macro Policy
        result["Office Macro Policy"] = self._windows_macro_policy()

        # 6. Defender ASR Rules & Defender Exclusions
        result["Defender ASR Rules"] = self._windows_defender_asr()
        result["Defender Exclusions"] = self._windows_defender_exclusions()

        # 7. UAC Elevation
        result["UAC Elevation"] = self._windows_uac()

        # 8. Core Isolation (HVCI)
        hvc_path = (
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios"
            r"\HypervisorEnforcedCodeIntegrity"
        )
        raw_hvci = read_registry_value("HKLM", hvc_path, "Enabled")
        try:
            reg_hvci = int(raw_hvci) if raw_hvci is not None else None
        except (TypeError, ValueError):
            reg_hvci = None

        dg_running = ps_data.get("dg_running")
        if isinstance(dg_running, int):
            dg_running = [dg_running]
        dg_avail = ps_data.get("dg_available")
        if isinstance(dg_avail, int):
            dg_avail = [dg_avail]
        if isinstance(dg_running, list):
            services = {
                int(x) for x in dg_running if str(x).strip().isdigit()
            }
            avail_props = (
                {int(x) for x in dg_avail if str(x).strip().isdigit()}
                if isinstance(dg_avail, list)
                else None
            )
            if 2 in services:
                result["Core Isolation"] = "Enabled"
            elif avail_props is not None and 1 not in avail_props:
                result["Core Isolation"] = "N/A (Unsupported Hardware/VM)"
            elif reg_hvci == 1:
                result["Core Isolation"] = "Disabled (Configured, not running)"
            else:
                result["Core Isolation"] = "Disabled"
        else:
            if reg_hvci == 0:
                result["Core Isolation"] = "Disabled"
            elif reg_hvci == 1:
                result["Core Isolation"] = "Unknown (Runtime unverified)"
            else:
                result["Core Isolation"] = "Unknown"

        # 9. PowerShell Scripts, PowerShell Hardening & Application Control
        exec_pol = str(ps_data.get("exec_policy") or "").strip()
        valid_policies = {
            "Restricted",
            "RemoteSigned",
            "AllSigned",
            "Unrestricted",
            "Bypass",
            "Undefined",
        }
        result["PowerShell Scripts"] = (
            exec_pol if exec_pol in valid_policies else "Unknown"
        )
        result["PowerShell Hardening"] = self._windows_powershell_hardening()
        result["Application Control"] = self._windows_application_control(
            umci_status=ps_data.get("dg_umci"),
            kmci_status=ps_data.get("dg_kmci"),
        )

        # 10. Anonymous Access
        result["Anonymous Access"] = self._windows_anonymous_access()

        # 11. Data Execution Prevention (DEP)
        dep_map = {
            "0": "Disabled",
            "1": "Enabled (Always On)",
            "2": "Enabled (Opt In)",
            "3": "Enabled (Opt Out)",
        }
        dep_val = ps_data.get("dep")
        result["Data Execution Prevention"] = dep_map.get(
            str(dep_val).strip() if dep_val is not None else "",
            "Unknown",
        )

        # 12. Encrypted File System (EFS)
        result["Encrypted File System"] = self._windows_efs_scan()

        # 13. BitLocker Drive Encryption
        bl_info = ps_data.get("bitlocker")
        if isinstance(bl_info, dict):
            bl_source = bl_info.get("source")
            raw_vals = bl_info.get("values") or []
            if not isinstance(raw_vals, list):
                raw_vals = [raw_vals]
            if bl_source == "cmdlet":
                statuses = {
                    str(v).strip().lower() for v in raw_vals if v is not None
                }
                if statuses & {"1", "on"}:
                    result["BitLocker Drive Encryption"] = "Enabled"
                elif statuses & {"0", "off"}:
                    result["BitLocker Drive Encryption"] = "Disabled"
            elif bl_source == "shell":
                int_vals = {
                    int(v)
                    for v in raw_vals
                    if v is not None and str(v).strip().isdigit()
                }
                if int_vals & {1, 3, 6, 7}:
                    result["BitLocker Drive Encryption"] = "Enabled"
                elif int_vals & {2, 4, 5, 8}:
                    result["BitLocker Drive Encryption"] = "Disabled"
        if result["BitLocker Drive Encryption"] == "Unknown":
            bde_state = self._windows_bitlocker_manage_bde()
            if bde_state:
                result["BitLocker Drive Encryption"] = bde_state

        # 14. UEFI Secure Boot
        sb_reg = read_registry_value(
            "HKLM",
            r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
            "UEFISecureBootEnabled",
        )
        if sb_reg == 1:
            result["UEFI Secure Boot"] = "Enabled"
        elif sb_reg == 0:
            result["UEFI Secure Boot"] = "Disabled"
        else:
            sb_wmi = ps_data.get("sb_wmi")
            if sb_wmi is True or str(sb_wmi).lower() == "true":
                result["UEFI Secure Boot"] = "Enabled"
            elif sb_wmi is False or str(sb_wmi).lower() == "false":
                result["UEFI Secure Boot"] = "Disabled"
            else:
                result["UEFI Secure Boot"] = "Unsupported"

        # 15. Removable Storage
        usbstor = read_registry_value(
            "HKLM",
            r"SYSTEM\CurrentControlSet\Services\USBSTOR",
            "Start",
        )
        if usbstor is None:
            result["Removable Storage"] = "Unknown"
        elif usbstor == 4:
            result["Removable Storage"] = "Disabled"
        else:
            result["Removable Storage"] = "Enabled"

        # 16. USB AutoRun
        autorun = read_registry_value(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
            "NoDriveTypeAutoRun",
        )
        if autorun is None:
            result["USB AutoRun"] = "Default"
        elif autorun == 0:
            result["USB AutoRun"] = "Enabled"
        elif autorun == 255:
            result["USB AutoRun"] = "Disabled"
        else:
            result["USB AutoRun"] = "Partially Disabled"

        # 17. System Restore
        result["System Restore"] = self._windows_system_restore()

        return result

    def _linux_audit(self):
        result = {
            "Mandatory Access Control": "Unknown",
            "Endpoint Protection": [],
            "Host-based Firewall": "Unknown",
            "Auto Screen Lock": "Unknown",
            "Kernel Hardening (ASLR)": "Unknown",
            "UEFI Secure Boot": "Unknown",
            "Disk Encryption": "Unknown",
            "Removable Storage": "Unknown",
            "System Snapshots": "Unknown",
        }

        # 1. Mandatory Access Control (AppArmor / SELinux)
        try:
            aa_enabled = False
            if os.path.isfile("/sys/module/apparmor/parameters/enabled"):
                with open(
                    "/sys/module/apparmor/parameters/enabled",
                    encoding="utf-8",
                ) as f:
                    aa = f.read().strip().upper()
                aa_enabled = aa == "Y"
                result["Mandatory Access Control"] = (
                    "AppArmor (Enabled)"
                    if aa_enabled
                    else "AppArmor (Disabled)"
                )

            if not aa_enabled:
                se = None
                getenforce_bin = shutil.which("getenforce") or (
                    "/usr/sbin/getenforce" if os.path.isfile("/usr/sbin/getenforce") else None
                )
                if getenforce_bin:
                    se = self._run([getenforce_bin])
                elif os.path.isfile("/sys/fs/selinux/enforce"):
                    with open("/sys/fs/selinux/enforce", encoding="utf-8") as f:
                        val = f.read().strip()
                    if val == "1":
                        se = "Enforcing"
                    elif val == "0":
                        se = "Permissive"
                if se:
                    result["Mandatory Access Control"] = f"SELinux ({se})"
        except OSError:
            pass

        # 2. Endpoint Protection (running AV/EDR daemons) & desktop process inventory
        detected_edr = set()
        running_procs = set()
        for proc in psutil.process_iter(["name"]):
            try:
                pname = (proc.info.get("name") or "").lower()
                if pname:
                    running_procs.add(pname)
                if pname in self._LINUX_EDR_PROCESSES:
                    detected_edr.add(
                        f"{self._LINUX_EDR_PROCESSES[pname]} (Active)"
                    )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        result["Endpoint Protection"] = sorted(detected_edr)

        # 3. Host-based Firewall
        if shutil.which("ufw"):
            out = self._run(["ufw", "status"])
            if out:
                lower = out.lower()
                if "status: active" in lower:
                    result["Host-based Firewall"] = "UFW (On)"
                elif "status: inactive" in lower:
                    result["Host-based Firewall"] = "UFW (Off)"
        if (
            result["Host-based Firewall"] == "Unknown"
            and os.path.isfile("/etc/ufw/ufw.conf")
        ):
            try:
                with open(
                    "/etc/ufw/ufw.conf", encoding="utf-8", errors="replace"
                ) as f:
                    for line in f:
                        cleaned = line.split("#", 1)[0].strip().lower()
                        if cleaned.startswith("enabled="):
                            val = cleaned.split("=", 1)[1].strip().strip("\"'")
                            if val == "yes":
                                result["Host-based Firewall"] = "UFW (On)"
                            elif val == "no":
                                result["Host-based Firewall"] = "UFW (Off)"
                            break
            except OSError:
                pass
        if (
            result["Host-based Firewall"] == "Unknown"
            and shutil.which("firewall-cmd")
        ):
            res = self._run_result(["firewall-cmd", "--state"])
            if res is not None:
                rc, stdout, stderr = res
                combined = f"{stdout}\n{stderr}".strip().lower()
                if rc == 0 and "running" in combined and "not running" not in combined:
                    result["Host-based Firewall"] = "firewalld (On)"
                elif "not running" in combined:
                    result["Host-based Firewall"] = "firewalld (Off)"
        installed_inactive = None
        systemd_reachable = False
        if (
            result["Host-based Firewall"] == "Unknown"
            and shutil.which("systemctl")
        ):
            for svc, label in (
                ("ufw", "UFW"),
                ("firewalld", "firewalld"),
                ("nftables", "nftables"),
                ("netfilter-persistent", "iptables"),
                ("iptables", "iptables"),
            ):
                props = self._run([
                    "systemctl",
                    "show",
                    "-p",
                    "LoadState",
                    "-p",
                    "ActiveState",
                    svc,
                ])
                if props:
                    systemd_reachable = True
                    kv = {}
                    for line in props.splitlines():
                        if "=" in line:
                            k, v = line.split("=", 1)
                            kv[k.strip()] = v.strip().lower()
                    active_state = kv.get("ActiveState", "")
                    load_state = kv.get("LoadState", "")
                    if active_state == "active":
                        result["Host-based Firewall"] = f"{label} (On)"
                        break
                    if (
                        load_state == "loaded"
                        and active_state in ("inactive", "failed", "dead")
                        and installed_inactive is None
                    ):
                        installed_inactive = label
                else:
                    state = self._run(["systemctl", "is-active", svc])
                    if state and state.strip().lower() == "active":
                        result["Host-based Firewall"] = f"{label} (On)"
                        break

        if result["Host-based Firewall"] == "Unknown":
            is_root = hasattr(os, "geteuid") and os.geteuid() == 0
            if is_root and shutil.which("nft"):
                nft_out = self._run(["nft", "list", "ruleset"])
                if nft_out and "chain " in nft_out:
                    result["Host-based Firewall"] = "nftables (On)"
            if (
                result["Host-based Firewall"] == "Unknown"
                and is_root
                and shutil.which("iptables")
            ):
                ipt_out = self._run(["iptables", "-S"])
                if ipt_out:
                    has_rules = any(
                        ln.strip().startswith(
                            ("-A ", "-P INPUT DROP", "-P INPUT REJECT")
                        )
                        for ln in ipt_out.splitlines()
                    )
                    if has_rules:
                        result["Host-based Firewall"] = "iptables (On)"
            if result["Host-based Firewall"] == "Unknown":
                if installed_inactive:
                    result["Host-based Firewall"] = (
                        f"{installed_inactive} (Off)"
                    )
                elif systemd_reachable or is_root:
                    result["Host-based Firewall"] = "Not Detected (Off)"

        # 4. Auto Screen Lock (desktop-environment aware)
        result["Auto Screen Lock"] = self._linux_auto_screen_lock(running_procs)

        # 5. Kernel Hardening (ASLR)
        try:
            with open(
                "/proc/sys/kernel/randomize_va_space", encoding="utf-8"
            ) as f:
                aslr = f.read().strip()
            aslr_map = {
                "0": "Disabled",
                "1": "Enabled (Conservative)",
                "2": "Enabled (Full ASLR)",
            }
            result["Kernel Hardening (ASLR)"] = aslr_map.get(aslr, "Unknown")
        except OSError:
            pass

        # 6. Disk Encryption (LUKS / dm-crypt)
        if shutil.which("lsblk"):
            out = self._run(["lsblk", "-o", "NAME,TYPE,FSTYPE", "--json"])
            if out:
                try:
                    data = json.loads(out)
                    text_dump = json.dumps(data).lower()
                    if "crypto_luks" in text_dump or '"type": "crypt"' in text_dump:
                        result["Disk Encryption"] = "Enabled (LUKS/dm-crypt)"
                    else:
                        result["Disk Encryption"] = "Not Detected"
                except json.JSONDecodeError:
                    pass

        # 7. UEFI Secure Boot
        if not os.path.isdir("/sys/firmware/efi"):
            result["UEFI Secure Boot"] = "Unsupported"
        else:
            sb_files = glob.glob(
                "/sys/firmware/efi/efivars/SecureBoot-*"
            )
            if sb_files:
                try:
                    with open(sb_files[0], "rb") as f:
                        raw = f.read()
                    if len(raw) >= 5:
                        result["UEFI Secure Boot"] = (
                            "Enabled" if raw[-1] == 1 else "Disabled"
                        )
                except OSError:
                    pass
            if result["UEFI Secure Boot"] == "Unknown" and shutil.which("mokutil"):
                out = self._run(["mokutil", "--sb-state"])
                if out:
                    lower = out.lower()
                    if "enabled" in lower:
                        result["UEFI Secure Boot"] = "Enabled"
                    elif "disabled" in lower:
                        result["UEFI Secure Boot"] = "Disabled"
            if result["UEFI Secure Boot"] == "Unknown" and shutil.which("bootctl"):
                res = self._run_result(["bootctl", "status"])
                if res is not None:
                    _, stdout, _ = res
                    for line in stdout.splitlines():
                        low = line.strip().lower()
                        if low.startswith("secure boot:"):
                            val = low.split(":", 1)[1].strip()
                            if val.startswith("enabled"):
                                result["UEFI Secure Boot"] = "Enabled"
                            elif val.startswith("disabled"):
                                result["UEFI Secure Boot"] = "Disabled"
                            break

        # 8. Removable Storage
        usb_disabled = False
        for conf in glob.glob("/etc/modprobe.d/*.conf"):
            try:
                with open(conf, encoding="utf-8", errors="replace") as f:
                    for raw_line in f:
                        line = " ".join(raw_line.split("#", 1)[0].strip().lower().split())
                        if not line:
                            continue
                        if (
                            line in ("blacklist usb-storage", "blacklist usb_storage")
                            or re.match(
                                r"^install\s+usb[-_]storage\s+(/bin/false|/bin/true|/sbin/nologin)\b",
                                line,
                            )
                        ):
                            usb_disabled = True
                            break
                if usb_disabled:
                    break
            except OSError:
                continue
        result["Removable Storage"] = "Disabled" if usb_disabled else "Enabled"

        # 9. System Snapshots
        if shutil.which("timeshift"):
            result["System Snapshots"] = "Available (Timeshift)"
        elif shutil.which("snapper"):
            result["System Snapshots"] = "Available (Snapper)"
        else:
            result["System Snapshots"] = "Not Detected"

        return result

    def _linux_auto_screen_lock(self, running_procs=None):
        """Query auto screen-lock state for the active Linux desktop environment."""
        procs = running_procs or set()
        desktop_env = (
            f"{os.environ.get('XDG_CURRENT_DESKTOP', '')}:"
            f"{os.environ.get('DESKTOP_SESSION', '')}"
        ).lower()

        # XFCE (e.g. Kali Linux default desktop)
        if "xfce" in desktop_env or bool(
            procs & {"xfce4-session", "xfce4-screensaver"}
        ):
            if shutil.which("xfconf-query"):
                lock_val = (
                    self._run([
                        "xfconf-query",
                        "-c",
                        "xfce4-screensaver",
                        "-p",
                        "/lock/enabled",
                    ])
                    or ""
                ).strip().lower()
                if lock_val == "true":
                    return "Enabled (XFCE screensaver lock)"
                if lock_val == "false":
                    return "Disabled (XFCE screensaver lock)"

                saver_val = (
                    self._run([
                        "xfconf-query",
                        "-c",
                        "xfce4-screensaver",
                        "-p",
                        "/saver/enabled",
                    ])
                    or ""
                ).strip().lower()
                if saver_val == "false":
                    return "Disabled (XFCE screensaver lock)"

                pm_val = (
                    self._run([
                        "xfconf-query",
                        "-c",
                        "xfce4-power-manager",
                        "-p",
                        "/xfce4-power-manager/lock-screen-suspend-hibernate",
                    ])
                    or ""
                ).strip().lower()
                if pm_val == "true":
                    return "Enabled (XFCE power manager lock)"
                if pm_val == "false":
                    return "Disabled (XFCE power manager lock)"

            if "xfce4-screensaver" in procs:
                return "Enabled (XFCE screensaver lock)"
            if "light-locker" in procs:
                return "Enabled (light-locker)"
            return "Unknown"

        # KDE Plasma
        if (
            "kde" in desktop_env
            or "plasma" in desktop_env
            or "plasmashell" in procs
        ):
            cfg_path = os.path.expanduser("~/.config/kscreenlockerrc")
            try:
                with open(cfg_path, encoding="utf-8", errors="replace") as f:
                    for raw_line in f:
                        line = raw_line.strip().lower()
                        if line.startswith("autolock="):
                            val = line.split("=", 1)[1].strip()
                            if val == "false":
                                return "Disabled (KDE screen locker)"
                            if val == "true":
                                return "Enabled (KDE screen locker)"
            except OSError:
                pass
            return "Unknown"

        # Cinnamon
        if "cinnamon" in desktop_env or "cinnamon-screensaver" in procs:
            if shutil.which("gsettings"):
                lock_en = self._run([
                    "gsettings",
                    "get",
                    "org.cinnamon.desktop.screensaver",
                    "lock-enabled",
                ])
                if lock_en in ("true", "false"):
                    return (
                        "Enabled (Cinnamon screensaver lock)"
                        if lock_en == "true"
                        else "Disabled (Cinnamon screensaver lock)"
                    )
            return "Unknown"

        # MATE
        if "mate" in desktop_env or "mate-screensaver" in procs:
            if shutil.which("gsettings"):
                lock_en = self._run([
                    "gsettings",
                    "get",
                    "org.mate.screensaver",
                    "lock-enabled",
                ])
                if lock_en in ("true", "false"):
                    return (
                        "Enabled (MATE screensaver lock)"
                        if lock_en == "true"
                        else "Disabled (MATE screensaver lock)"
                    )
            return "Unknown"

        # GNOME / Ubuntu / Unity / Budgie / Pop / Pantheon only
        if (
            any(
                tok in desktop_env
                for tok in ("gnome", "ubuntu", "unity", "budgie", "pop", "pantheon")
            )
            or "gnome-shell" in procs
        ):
            if shutil.which("gsettings"):
                lock_en = self._run([
                    "gsettings",
                    "get",
                    "org.gnome.desktop.screensaver",
                    "lock-enabled",
                ])
                if lock_en in ("true", "false"):
                    return (
                        "Enabled (GNOME screensaver lock)"
                        if lock_en == "true"
                        else "Disabled (GNOME screensaver lock)"
                    )
            return "Unknown"

        return "Unknown"

    def _macos_audit(self):
        result = {
            "Gatekeeper": "Unknown",
            "Endpoint Protection": [],
            "Host-based Firewall": "Unknown",
            "Auto Screen Lock": "Unknown",
            "System Integrity Protection": "Unknown",
            "FileVault Disk Encryption": "Unknown",
            "Time Machine Backups": "Unknown",
        }

        # 1. Gatekeeper (spctl exits non-zero when assessments are disabled)
        gk_res = run_command_result(["spctl", "--status"], timeout=self.timeout)
        if gk_res is not None:
            lower = f"{gk_res[1]}\n{gk_res[2]}".lower()
            if "assessments enabled" in lower:
                result["Gatekeeper"] = "Enabled"
            elif "assessments disabled" in lower or "disabled" in lower:
                result["Gatekeeper"] = "Disabled"

        # 2. System Integrity Protection (SIP)
        out = self._run(["csrutil", "status"])
        if out:
            lower = out.lower()
            # Check "disabled" first so partial/custom SIP ("enabled (Custom Configuration)"
            # with individual disabled flags) does not falsely report full protection.
            if "disabled" in lower:
                result["System Integrity Protection"] = "Disabled"
            elif "enabled" in lower:
                result["System Integrity Protection"] = "Enabled"

        # 3. Endpoint Protection (XProtect + running EDR daemons)
        edr = set()
        if os.path.exists(
            "/Library/Apple/System/Library/CoreServices/XProtect.bundle"
        ):
            edr.add("Apple XProtect (Active)")
        for proc in psutil.process_iter(["name"]):
            try:
                pname = proc.info.get("name") or ""
                if pname in self._MACOS_EDR_PROCESSES:
                    edr.add(f"{self._MACOS_EDR_PROCESSES[pname]} (Active)")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        result["Endpoint Protection"] = sorted(edr)

        # 4. Host-based Firewall
        out = self._run([
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            "--getglobalstate",
        ])
        if out:
            lower = out.lower()
            if "enabled" in lower:
                result["Host-based Firewall"] = "Application Firewall (On)"
            elif "disabled" in lower:
                result["Host-based Firewall"] = "Application Firewall (Off)"

        # 5. Auto Screen Lock (modern macOS 13+ uses sysadminctl; legacy uses com.apple.screensaver)
        sl_res = run_command_result(
            ["sysadminctl", "-screenLock", "status"], timeout=self.timeout
        )
        if sl_res is not None:
            sl_combined = f"{sl_res[1]}\n{sl_res[2]}".lower()
            if "screenlock is off" in sl_combined:
                result["Auto Screen Lock"] = "Disabled"
            elif (
                "screenlock is immediate" in sl_combined
                or "screenlock delay is" in sl_combined
            ):
                result["Auto Screen Lock"] = "Enabled"

        if result["Auto Screen Lock"] == "Unknown":
            out = self._run([
                "defaults",
                "-currentHost",
                "read",
                "com.apple.screensaver",
                "askForPassword",
            ])
            if out in ("1", "0"):
                result["Auto Screen Lock"] = (
                    "Enabled" if out == "1" else "Disabled"
                )

        # 6. FileVault Disk Encryption
        out = self._run(["fdesetup", "status"])
        if out:
            lower = out.lower()
            if "filevault is on" in lower:
                result["FileVault Disk Encryption"] = "Enabled"
            elif "filevault is off" in lower:
                result["FileVault Disk Encryption"] = "Disabled"

        # 7. Time Machine Backups (tmutil exits non-zero when unconfigured)
        tm_res = run_command_result(["tmutil", "destinationinfo"], timeout=self.timeout)
        if tm_res is not None:
            tm_rc, tm_out, tm_err = tm_res
            tm_combined = f"{tm_out}\n{tm_err}".strip().lower()
            if "no destinations configured" in tm_combined:
                result["Time Machine Backups"] = "Disabled"
            elif tm_rc == 0 and tm_out.strip():
                result["Time Machine Backups"] = "Configured"

        return result

    def audit(self):
        """Return a structured endpoint security report."""
        if self.system == "Windows":
            checks = self._windows_audit()
        elif self.system == "Linux":
            checks = self._linux_audit()
        elif self.system == "Darwin":
            checks = self._macos_audit()
        else:
            checks = {}

        return {
            "platform": self.system,
            "hostname": platform.node(),
            "checks": checks,
            "notes": [
                "Unknown means the check could not be verified.",
                "Some checks may require elevated permissions.",
                "Configuration does not necessarily prove runtime enforcement.",
            ],
        }


SecurityAudit = SecuritySettingsAudit
EndpointSecurity = SecuritySettingsAudit

if __name__ == "__main__":
    print(json.dumps(
        SecuritySettingsAudit().audit(),
        indent=2,
        ensure_ascii=False,
    ))
