# Secuditor CLI – Copyright (c) 2026 Menahem Levinski

"""Cross-platform read-only Credential Integrity audit."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import platform
import re
import shutil
import socket
import stat
import sys

import psutil

from ._utils import (
    _system_exe,
    is_admin,
    is_domain_controller,
    read_registry_value,
    run_command_result,
    run_powershell,
    verify_authenticode_native,
)

__all__ = ["CredentialIntegrity", "CredentialIntegrityAudit"]


class CredentialIntegrityAudit:
    """Read-only credential store, LSASS/memory protection, and cached credential audit."""

    # Allowed privileged Windows SIDs for SAM / SECURITY hives:
    # SYSTEM, BUILTIN\Administrators, TrustedInstaller
    _ALLOWED_HIVE_SIDS = frozenset(
        {
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        }
    )

    # Risky non-admin Windows SIDs: Everyone, Users, Authenticated Users, Anonymous Logon
    _RISKY_HIVE_SIDS = frozenset(
        {
            "S-1-1-0",
            "S-1-5-32-545",
            "S-1-5-11",
            "S-1-5-7",
        }
    )

    _WINDOWS_DUMPER_PROCS = frozenset(
        {
            "procdump.exe",
            "procdump64.exe",
            "mimikatz.exe",
            "dumpertool.exe",
            "nanodump.exe",
            "pypykatz.exe",
            "lazagne.exe",
            "handlekatz.exe",
        }
    )

    _POSIX_DUMPER_PROCS = frozenset(
        {
            "mimipenguin",
            "pypykatz",
            "lazagne",
            "chainbreaker",
            "keychaindump",
            "linpeas",
        }
    )

    def __init__(self, timeout: float = 8.0):
        self.timeout = timeout
        self.system = platform.system()

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _hash_file(filepath: str, algo: str = "sha256") -> str | None:
        h = hashlib.new(algo)
        try:
            with open(filepath, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except OSError:
            return None

    def _check_dumper_processes(self) -> list[str]:
        """Scan running processes for known credential-dumping binaries."""
        targets = (
            self._WINDOWS_DUMPER_PROCS
            if self.system == "Windows"
            else self._POSIX_DUMPER_PROCS
        )
        found: list[str] = []
        seen: set[str] = set()
        my_pid = os.getpid()
        try:
            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    if proc.info.get("pid") == my_pid:
                        continue
                    name = (proc.info.get("name") or "").strip()
                    low = name.lower()
                    if low in targets and low not in seen:
                        seen.add(low)
                        found.append(name)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass
        return found

    def _query_posix_klist(self) -> str:
        """Count active Kerberos tickets via POSIX `klist` (counts only, no principals)."""
        if not shutil.which("klist"):
            return "Not installed"
        res = run_command_result(["klist"], timeout=min(self.timeout, 5.0))
        if res is None:
            return "Unknown"
        rc, stdout, stderr = res
        combined = f"{stdout}\n{stderr}"
        low = combined.lower()
        if (
            "no credentials cache" in low
            or "no ticket" in low
            or "credentials cache" in low and "not found" in low
        ):
            return "Not present (0 tickets)"
        if rc != 0 and not stdout.strip():
            return "Not present (0 tickets)"

        # Match Kerberos ticket entry lines (e.g. "01/01/26 12:00:00  01/01/26 22:00:00  krbtgt/...")
        ticket_lines = re.findall(
            r"(?m)^\s*(?:\d{2,4}[-/]\d{2}[-/]\d{2,4}|\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+",
            stdout,
        )
        cnt = len(ticket_lines)
        if cnt > 0:
            return f"Present ({cnt} ticket{'s' if cnt != 1 else ''})"
        return "Not present (0 tickets)"

    def _query_ssh_agent_keys(self) -> str:
        """Count keys loaded in the user's SSH agent without exposing fingerprints."""
        if not os.environ.get("SSH_AUTH_SOCK"):
            return "Not active (no SSH agent)"
        if not shutil.which("ssh-add"):
            return "Unknown"
        res = run_command_result(["ssh-add", "-l"], timeout=min(self.timeout, 5.0))
        if res is None:
            return "Unknown"
        rc, stdout, stderr = res
        combined = f"{stdout}\n{stderr}".lower()
        if rc == 1 and "no identities" in combined:
            return "Not present (0 keys)"
        if rc == 2 or "could not open a connection" in combined:
            return "Not active (agent unreachable)"
        if rc != 0:
            return "Unknown"
        key_lines = [
            line
            for line in stdout.splitlines()
            if line.strip() and not line.lower().startswith("the agent has no")
        ]
        cnt = len(key_lines)
        if cnt > 0:
            return f"Present ({cnt} key{'s' if cnt != 1 else ''})"
        return "Not present (0 keys)"

    # ------------------------------------------------------------------
    # Windows checks (pure ctypes + stdlib + psutil, zero pywin32)
    # ------------------------------------------------------------------

    @classmethod
    def _inspect_windows_hive_dacl(cls, path: str, admin: bool) -> str:
        """Inspect a Windows registry hive file DACL via advapi32 ctypes."""
        if sys.platform != "win32":
            return "Unknown"
        try:
            import ctypes
            from ctypes import wintypes

            SE_FILE_OBJECT = 1
            DACL_SECURITY_INFORMATION = 0x00000004
            AclSizeInformation = 2
            ACCESS_ALLOWED_ACE_TYPE = 0
            ACCESS_DENIED_ACE_TYPE = 1
            ACCESS_ALLOWED_OBJECT_ACE_TYPE = 5
            ACCESS_DENIED_OBJECT_ACE_TYPE = 6
            INHERIT_ONLY_ACE = 0x08

            class ACL_SIZE_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("AceCount", wintypes.DWORD),
                    ("AclBytesInUse", wintypes.DWORD),
                    ("AclBytesFree", wintypes.DWORD),
                ]

            class ACE_HEADER(ctypes.Structure):
                _fields_ = [
                    ("AceType", ctypes.c_ubyte),
                    ("AceFlags", ctypes.c_ubyte),
                    ("AceSize", wintypes.WORD),
                ]

            advapi32 = ctypes.WinDLL(_system_exe("advapi32.dll"), use_last_error=True)
            kernel32 = ctypes.WinDLL(_system_exe("kernel32.dll"), use_last_error=True)

            LocalFree = kernel32.LocalFree
            LocalFree.argtypes = [ctypes.c_void_p]
            LocalFree.restype = ctypes.c_void_p

            GetNamedSecurityInfoW = advapi32.GetNamedSecurityInfoW
            GetNamedSecurityInfoW.argtypes = [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(ctypes.c_void_p),
            ]
            GetNamedSecurityInfoW.restype = wintypes.DWORD

            GetAclInformation = advapi32.GetAclInformation
            GetAclInformation.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                wintypes.DWORD,
                wintypes.DWORD,
            ]
            GetAclInformation.restype = wintypes.BOOL

            GetAce = advapi32.GetAce
            GetAce.argtypes = [
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            GetAce.restype = wintypes.BOOL

            ConvertSidToStringSidW = advapi32.ConvertSidToStringSidW
            ConvertSidToStringSidW.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            ConvertSidToStringSidW.restype = wintypes.BOOL

            dacl_ptr = ctypes.c_void_p()
            sd_ptr = ctypes.c_void_p()
            err = GetNamedSecurityInfoW(
                path,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                ctypes.byref(dacl_ptr),
                None,
                ctypes.byref(sd_ptr),
            )
            if err != 0:
                # Non-admin ERROR_ACCESS_DENIED (5) confirms hive ACL is locked down
                if not admin and err == 5:
                    return "Protected (SYSTEM only)"
                return "Unknown"

            try:
                if not dacl_ptr.value:
                    return "Accessible"

                acl_info = ACL_SIZE_INFORMATION()
                if not GetAclInformation(
                    dacl_ptr,
                    ctypes.byref(acl_info),
                    ctypes.sizeof(acl_info),
                    AclSizeInformation,
                ):
                    return "Unknown"

                allow_types = {
                    ACCESS_ALLOWED_ACE_TYPE,
                    ACCESS_ALLOWED_OBJECT_ACE_TYPE,
                }
                deny_types = {
                    ACCESS_DENIED_ACE_TYPE,
                    ACCESS_DENIED_OBJECT_ACE_TYPE,
                }
                object_types = {
                    ACCESS_ALLOWED_OBJECT_ACE_TYPE,
                    ACCESS_DENIED_OBJECT_ACE_TYPE,
                }

                FILE_ALL_ACCESS = 0x001F01FF
                FILE_GENERIC_READ = 0x00120089
                FILE_GENERIC_WRITE = 0x00120116
                FILE_GENERIC_EXECUTE = 0x001200A0
                GENERIC_ALL = 0x10000000
                GENERIC_EXECUTE = 0x20000000
                GENERIC_WRITE = 0x40000000
                GENERIC_READ = 0x80000000

                def _expand_hive_mask(raw_m: int) -> int:
                    m = int(raw_m) & 0xFFFFFFFF
                    if m & GENERIC_ALL:
                        m |= FILE_ALL_ACCESS
                    if m & GENERIC_READ:
                        m |= FILE_GENERIC_READ
                    if m & GENERIC_WRITE:
                        m |= FILE_GENERIC_WRITE
                    if m & GENERIC_EXECUTE:
                        m |= FILE_GENERIC_EXECUTE
                    return m & ~0xF0000000

                denied_masks: dict[str, int] = {}
                has_system = False
                overly_permissive = False
                unexpected_principals = False

                for idx in range(acl_info.AceCount):
                    ace_ptr = ctypes.c_void_p()
                    if (
                        not GetAce(dacl_ptr, idx, ctypes.byref(ace_ptr))
                        or not ace_ptr.value
                    ):
                        continue

                    header = ctypes.cast(
                        ace_ptr, ctypes.POINTER(ACE_HEADER)
                    ).contents
                    ace_type = header.AceType
                    if header.AceFlags & INHERIT_ONLY_ACE:
                        continue
                    if ace_type not in allow_types and ace_type not in deny_types:
                        continue
                    if header.AceSize < 8:
                        continue

                    raw_mask = ctypes.cast(
                        ctypes.c_void_p(ace_ptr.value + 4),
                        ctypes.POINTER(wintypes.DWORD),
                    ).contents.value
                    ace_mask = _expand_hive_mask(raw_mask)

                    if ace_type in object_types:
                        if header.AceSize < 12:
                            continue
                        obj_flags = ctypes.cast(
                            ctypes.c_void_p(ace_ptr.value + 8),
                            ctypes.POINTER(wintypes.DWORD),
                        ).contents.value
                        sid_offset = 12
                        if obj_flags & 0x1:
                            sid_offset += 16
                        if obj_flags & 0x2:
                            sid_offset += 16
                    else:
                        sid_offset = 8

                    if sid_offset >= header.AceSize:
                        continue

                    sid_str_ptr = ctypes.c_void_p()
                    sid_str = None
                    try:
                        if (
                            ConvertSidToStringSidW(
                                ctypes.c_void_p(ace_ptr.value + sid_offset),
                                ctypes.byref(sid_str_ptr),
                            )
                            and sid_str_ptr.value
                        ):
                            sid_str = ctypes.wstring_at(sid_str_ptr.value)
                    finally:
                        if sid_str_ptr.value:
                            LocalFree(sid_str_ptr)

                    if not sid_str:
                        continue

                    if ace_type in deny_types:
                        denied_masks[sid_str] = denied_masks.get(sid_str, 0) | ace_mask
                        continue
                    effective_mask = ace_mask & ~denied_masks.get(sid_str, 0)
                    if not effective_mask:
                        continue

                    if sid_str == "S-1-5-18":
                        has_system = True
                    elif sid_str in cls._RISKY_HIVE_SIDS:
                        overly_permissive = True
                    elif sid_str not in cls._ALLOWED_HIVE_SIDS:
                        unexpected_principals = True

                if overly_permissive or unexpected_principals:
                    return "Accessible"
                if has_system:
                    return "Protected (SYSTEM only)"
                return "Unknown"
            finally:
                if sd_ptr.value:
                    LocalFree(sd_ptr)
        except Exception:
            return "Unknown"

    def check_hive_access(self) -> dict[str, str]:
        """Audit Windows SAM and SECURITY registry hive file DACLs."""
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        paths = (
            os.path.join(sys_root, "System32", "config", "SAM"),
            os.path.join(sys_root, "System32", "config", "SECURITY"),
        )
        admin = is_admin()
        return {
            path: self._inspect_windows_hive_dacl(path, admin=admin)
            for path in paths
        }

    def check_credential_manager(self) -> str:
        """Count stored entries in Windows Credential Manager without exposing secrets."""
        res = run_command_result(["cmdkey", "/list"], timeout=min(self.timeout, 5.0))
        if res is None:
            return "Unknown"
        rc, stdout, _ = res
        if rc != 0 and not stdout.strip():
            return "Unknown"
        if not stdout.strip():
            return "No stored credentials detected"

        count = len(re.findall(r"(?m)^\s*Target:", stdout))
        if count > 0:
            return f"{count} stored credential{'s' if count != 1 else ''} detected"
        return "No stored credentials detected"

    def _get_windows_domain_scope(self) -> tuple[str, str]:
        """Return (dtype, host_scope_label) using DomainSettingsAudit read-only affiliation."""
        try:
            from .domain_settings import DomainSettingsAudit

            dom = DomainSettingsAudit(timeout=min(self.timeout, 5.0))
            report = dom._base_report()
            dom._windows_affiliation(report)
            aff = report.get("affiliation")
            val = aff.get("value") if isinstance(aff, dict) else None
            if isinstance(val, dict):
                raw_type = str(val.get("type") or "").strip()
                low = raw_type.lower()
                if "hybrid" in low:
                    return "Hybrid Azure AD", "Domain host"
                if "entra" in low or "azure" in low:
                    return "Azure AD", "Entra ID host"
                if "active directory" in low or "domain" in low:
                    return "Domain", "Domain host"
                if "workgroup" in low:
                    return "Workgroup", "Workgroup host"
        except Exception:
            pass
        return "", ""

    def check_cached_credentials(self) -> dict[str, str]:
        """Read-only Windows cached credential indicators (policy, Kerberos, Vault)."""
        dtype, host_scope = self._get_windows_domain_scope()

        if is_domain_controller():
            policy_status = "N/A (Domain Controller)"
        elif dtype not in ("Domain", "Hybrid Azure AD"):
            scope_label = host_scope or "Local host"
            policy_status = f"N/A ({scope_label})"
        else:
            raw_val = read_registry_value(
                "HKLM",
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "CachedLogonsCount",
            )
            if raw_val is None:
                policy_status = f"Enabled (10 default; {host_scope})"
            else:
                try:
                    cnt = int(str(raw_val).strip())
                    if cnt <= 0:
                        policy_status = f"Disabled (0 allowed; {host_scope})"
                    else:
                        policy_status = f"Enabled ({cnt} allowed; {host_scope})"
                except (ValueError, TypeError):
                    policy_status = "Unknown"

        cmd_timeout = min(self.timeout, 5.0)

        def _query_klist() -> str:
            res = run_command_result(["klist"], timeout=cmd_timeout)
            if res is None:
                return "Unknown"
            rc, out, _ = res
            if rc != 0 and not out:
                return "Unknown"
            m = re.search(r"Cached Tickets:\s*\((\d+)\)", out, re.IGNORECASE)
            if m:
                cnt = int(m.group(1))
            else:
                cnt = len(re.findall(r"(?m)^\s*#\d+>", out))
                if cnt == 0 and rc != 0:
                    return "Unknown"
            if cnt > 0:
                return f"Present ({cnt} ticket{'s' if cnt != 1 else ''})"
            return "Not present (0 tickets)"

        def _query_vault(vault_name: str) -> int | None:
            res = run_command_result(
                ["vaultcmd", f"/listcreds:{vault_name}"],
                timeout=cmd_timeout,
            )
            if res is None:
                return None
            rc, out, _ = res
            if rc != 0:
                return None
            return len(re.findall(r"(?m)^\s*Resource:", out))

        kerberos_status = "Unknown"
        vault_status = "Unknown"
        try:
            with ThreadPoolExecutor(max_workers=3) as ex:
                f_klist = ex.submit(_query_klist)
                f_win = ex.submit(_query_vault, "Windows Credentials")
                f_web = ex.submit(_query_vault, "Web Credentials")

                kerberos_status = f_klist.result(timeout=cmd_timeout + 1.5)
                win_cnt = f_win.result(timeout=cmd_timeout + 1.5)
                web_cnt = f_web.result(timeout=cmd_timeout + 1.5)

            if win_cnt is None and web_cnt is None:
                vault_status = "Unknown"
            else:
                w_n = win_cnt or 0
                b_n = web_cnt or 0
                total = w_n + b_n
                if total > 0:
                    parts = []
                    if w_n > 0:
                        parts.append(f"{w_n} Windows")
                    if b_n > 0:
                        parts.append(f"{b_n} Web")
                    detail = f": {', '.join(parts)}" if parts else ""
                    vault_status = (
                        f"Present ({total} entr{'y' if total == 1 else 'ies'}{detail})"
                    )
                else:
                    vault_status = "Not present (0 entries)"
        except Exception:
            pass

        return {
            "Domain Logon Cache Policy": policy_status,
            "Kerberos Ticket Cache": kerberos_status,
            "Windows Vault": vault_status,
        }

    def check_credential_guard(self) -> str:
        """Check Windows Defender Credential Guard status via Win32_DeviceGuard."""
        if is_domain_controller():
            return "Not supported on Domain Controllers"

        # Windows Home editions (Core*) do not support Defender Credential Guard
        edition_id = read_registry_value(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "EditionID",
        )
        if isinstance(edition_id, str) and edition_id.strip().casefold() in (
            "core",
            "coren",
            "coresinglelanguage",
            "corecountryspecific",
        ):
            return "Not supported by current Windows edition"

        data = run_powershell(
            "$dg = Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard "
            "-ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue; "
            "if ($null -eq $dg) { '{\"supported\": false}' } "
            "else { @{ supported = $true; running = @($dg.SecurityServicesRunning) } "
            "| ConvertTo-Json -Compress }",
            timeout=self.timeout,
            parse_json=True,
        )
        if not isinstance(data, dict):
            return "Unknown"
        if not data.get("supported"):
            return "Not supported by current Windows edition"

        running = data.get("running") or []
        if not isinstance(running, list):
            running = [running]
        services = {int(x) for x in running if str(x).strip().isdigit()}
        # Win32_DeviceGuard: 1 = Credential Guard, 2 = HVCI (Core Isolation)
        return "Enabled" if 1 in services else "Disabled"

    def check_wdigest(self) -> str:
        """Check whether WDigest plaintext credential caching is enabled."""
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
                0,
                winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0),
            ) as key:
                value, _ = winreg.QueryValueEx(key, "UseLogonCredential")
            if value == 1:
                return "WDigest plaintext logon enabled (INSECURE)"
            return "WDigest plaintext disabled (safe)"
        except FileNotFoundError:
            return "WDigest key not present (safe)"
        except (ImportError, PermissionError, OSError):
            return "Unknown"

    def check_lsass_integrity(self) -> dict:
        """Verify lsass.exe binary path, SHA-256 hash, and credential-dumper activity."""
        lsass_path = _system_exe("lsass.exe")
        exists = os.path.isfile(lsass_path)
        details: dict = {
            "Path": lsass_path if exists else "lsass.exe not found",
            "SHA256": self._hash_file(lsass_path) if exists else None,
            "WDigest": self.check_wdigest(),
        }
        suspicious = self._check_dumper_processes()
        if suspicious:
            details["Suspicious Processes"] = suspicious
        return details

    def check_lsa_protection(self) -> str:
        """Check whether LSASS runs as Protected Process Light (RunAsPPL / RunAsPPLBoot)."""
        try:
            lsass_running = any(
                (proc.info.get("name") or "").lower() == "lsass.exe"
                for proc in psutil.process_iter(["name"])
            )
        except Exception:
            lsass_running = False

        if not lsass_running:
            return "Disabled (LSASS not running)"

        values = []
        for val_name in ("RunAsPPL", "RunAsPPLBoot"):
            val = read_registry_value(
                "HKLM",
                r"SYSTEM\CurrentControlSet\Control\Lsa",
                val_name,
            )
            if val is not None:
                values.append(val)

        if not values:
            return "Disabled (RunAsPPL key not found)"
        if any(v in (1, 2) for v in values):
            return "Enabled (Protected Process Light)"
        return "Disabled (LSASS not PPL-protected)"

    def check_lsass_signature(self) -> str:
        """Verify lsass.exe Authenticode/catalog signature natively via WinVerifyTrust."""
        lsass_path = _system_exe("lsass.exe")
        if not os.path.isfile(lsass_path):
            return "lsass.exe not found"
        sig = verify_authenticode_native(lsass_path)
        status = str(sig.get("status") or "") if isinstance(sig, dict) else ""
        if status == "Valid":
            return "Valid"
        if status in ("Unavailable", "Unknown", "Error", ""):
            return "Unknown"
        return "Invalid"

    # ------------------------------------------------------------------
    # Linux checks
    # ------------------------------------------------------------------

    @staticmethod
    def _inspect_posix_cred_file(path: str, allowed_group_read: bool = True) -> str:
        """Inspect permissions and ownership of sensitive POSIX credential files."""
        try:
            st = os.stat(path)
        except FileNotFoundError:
            return "Not Found"
        except PermissionError:
            return "Protected (root only)"
        except OSError:
            return "Unknown"

        mode = stat.S_IMODE(st.st_mode)
        mode_str = f"{mode:04o}"
        world_bits = mode & 0o007
        group_write = mode & 0o020
        group_read = mode & 0o040

        if st.st_uid != 0:
            return f"Exposed (non-root owner uid={st.st_uid}, {mode_str})"
        if world_bits:
            return f"Exposed (world-accessible, {mode_str})"
        if group_write or (group_read and not allowed_group_read):
            return f"Exposed (excessive group permissions, {mode_str})"
        return f"Protected ({mode_str}, root)"

    def check_linux_shadow_files(self) -> dict[str, str]:
        """Inspect /etc/shadow and /etc/gshadow permissions."""
        return {
            path: self._inspect_posix_cred_file(path, allowed_group_read=True)
            for path in ("/etc/shadow", "/etc/gshadow")
        }

    @staticmethod
    def check_linux_ptrace_scope() -> str:
        """Read Yama ptrace_scope to assess cross-process credential memory dumping risk."""
        path = "/proc/sys/kernel/yama/ptrace_scope"
        try:
            with open(path, encoding="utf-8") as fh:
                raw = fh.read().strip()
        except FileNotFoundError:
            return "Unavailable (Yama LSM not active)"
        except OSError:
            return "Unknown"

        mapping = {
            "0": "Unrestricted (Level 0 - any user process can ptrace)",
            "1": "Restricted (Level 1 - parent process only)",
            "2": "Admin-only (Level 2 - CAP_SYS_PTRACE required)",
            "3": "Disabled (Level 3 - no process may ptrace)",
        }
        return mapping.get(raw, f"Unknown (value: {raw})")

    def check_linux_sssd_cache(self) -> str:
        """Check read-only SSSD credential caching configuration if present."""
        conf_path = "/etc/sssd/sssd.conf"
        if not os.path.exists(conf_path):
            return "N/A (SSSD not configured)"
        try:
            with open(conf_path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except PermissionError:
            return "Protected (root-only SSSD config)"
        except OSError:
            return "Unknown"

        matches = re.findall(
            r"(?im)^\s*cache_credentials\s*=\s*(true|false|yes|no|1|0)\b", text
        )
        if not matches:
            return "Disabled (default)"
        if any(m.lower() in ("true", "yes", "1") for m in matches):
            return "Enabled (cache_credentials = true)"
        return "Disabled (cache_credentials = false)"

    # ------------------------------------------------------------------
    # macOS checks
    # ------------------------------------------------------------------

    def check_macos_credential_store(self) -> dict[str, str]:
        """Inspect macOS local directory user credential store permissions."""
        path = "/var/db/dslocal/nodes/Default/users"
        return {path: self._inspect_posix_cred_file(path, allowed_group_read=False)}

    def check_macos_keychain_lock(self) -> str:
        """Inspect login keychain auto-lock policy metadata (never unlocks secrets)."""
        if not shutil.which("security"):
            return "Unknown"
        res = run_command_result(
            ["security", "show-keychain-info"],
            timeout=min(self.timeout, 5.0),
        )
        if res is None:
            return "Unknown"
        _, stdout, stderr = res
        combined = f"{stdout}\n{stderr}".strip()
        if not combined:
            return "Unknown"

        low = combined.lower()
        lock_on_sleep = "lock-on-sleep" in low
        no_timeout = "no-timeout" in low
        tm = re.search(r"timeout=(\d+)s?", low)
        timeout_sec = int(tm.group(1)) if tm else None

        if timeout_sec is not None and timeout_sec > 0:
            suffix = ", lock-on-sleep" if lock_on_sleep else ""
            return f"Enabled (timeout {timeout_sec}s{suffix})"
        if lock_on_sleep:
            return "Enabled (lock-on-sleep)"
        if no_timeout:
            return "Disabled (no timeout, lock-on-sleep off)"
        return "Unknown"

    def check_macos_sip(self) -> str:
        """Check macOS System Integrity Protection status via csrutil."""
        if not shutil.which("csrutil"):
            return "Unknown"
        res = run_command_result(["csrutil", "status"], timeout=min(self.timeout, 5.0))
        if res is None:
            return "Unknown"
        _, stdout, stderr = res
        low = f"{stdout}\n{stderr}".lower()
        # Check "disabled" first so partial/custom SIP ("enabled (Custom Configuration)" +
        # individual disabled flags) does not falsely report full protection.
        if "disabled" in low:
            return "Disabled"
        if "enabled" in low:
            return "Enabled"
        return "Unknown"

    # ------------------------------------------------------------------
    # Audit orchestration & formatting
    # ------------------------------------------------------------------

    def audit(self) -> dict:
        """Run all cross-platform Credential Integrity checks and return structured data."""
        hostname = socket.gethostname() or "Unknown Host"
        warnings: list[str] = []

        if self.system == "Windows":
            cached = self.check_cached_credentials()
            cred_guard = self.check_credential_guard()
            lsass = self.check_lsass_integrity()
            lsass_sig = self.check_lsass_signature()
            lsa_ppl = self.check_lsa_protection()
            hives = self.check_hive_access()
            cred_mgr = self.check_credential_manager()

            checks = {
                "Cached Credentials": cached,
                "Credential Guard": cred_guard,
                "LSASS Validation": lsass,
                "LSASS Signature": lsass_sig,
                "LSA Protection (RunAsPPL)": lsa_ppl,
                "SAM & SECURITY Hives": hives,
                "Windows Credential Manager": cred_mgr,
            }

            critical_fail = False
            if str(cred_guard).startswith("Disabled"):
                warnings.append("Credential Guard is disabled.")
            if "INSECURE" in str(lsass.get("WDigest", "")):
                warnings.append("WDigest plaintext logon caching is enabled.")
                critical_fail = True
            if lsass.get("Suspicious Processes"):
                warnings.append(
                    f"Credential dumping process detected: {', '.join(lsass['Suspicious Processes'])}."
                )
                critical_fail = True
            if str(lsass_sig) in ("Invalid", "lsass.exe not found"):
                warnings.append(f"LSASS signature check failed: {lsass_sig}.")
                critical_fail = True
            if str(lsa_ppl).startswith("Disabled"):
                warnings.append("LSA Protection (RunAsPPL) is disabled.")
            for hive_path, hive_status in hives.items():
                if str(hive_status).startswith("Accessible"):
                    warnings.append(f"Registry hive has overly permissive ACL: {hive_path}.")
                    critical_fail = True

            if critical_fail:
                overall = "At Risk"
            elif warnings:
                overall = "Moderate"
            else:
                overall = "Protected"

        elif self.system == "Darwin":
            cred_store = self.check_macos_credential_store()
            keychain_lock = self.check_macos_keychain_lock()
            sip = self.check_macos_sip()
            cached = {
                "Kerberos Ticket Cache": self._query_posix_klist(),
                "SSH Agent Keys": self._query_ssh_agent_keys(),
            }
            dumpers = self._check_dumper_processes()

            checks = {
                "Cached Credentials": cached,
                "Credential Store Protection": cred_store,
                "Login Keychain Auto-Lock": keychain_lock,
                "Process Protection (SIP)": sip,
                "Credential Dumping Activity": (
                    f"Suspicious processes detected: {', '.join(dumpers)}"
                    if dumpers
                    else "None detected"
                ),
            }

            critical_fail = False
            for path, st in cred_store.items():
                if st.startswith("Exposed"):
                    warnings.append(f"Credential store has weak permissions: {path} ({st}).")
                    critical_fail = True
            if sip == "Disabled":
                warnings.append("System Integrity Protection (SIP) is disabled.")
                critical_fail = True
            if dumpers:
                warnings.append(f"Credential dumping process detected: {', '.join(dumpers)}.")
                critical_fail = True
            if keychain_lock.startswith("Disabled"):
                warnings.append("Login Keychain auto-lock is disabled.")

            if critical_fail:
                overall = "At Risk"
            elif warnings:
                overall = "Moderate"
            elif sip == "Unknown" and all(v == "Unknown" for v in cred_store.values()):
                overall = "Unknown"
            else:
                overall = "Protected"

        else:
            # Linux / other POSIX
            shadow = self.check_linux_shadow_files()
            ptrace = self.check_linux_ptrace_scope()
            cached = {
                "SSSD / PAM Cache Policy": self.check_linux_sssd_cache(),
                "Kerberos Ticket Cache": self._query_posix_klist(),
                "SSH Agent Keys": self._query_ssh_agent_keys(),
            }
            dumpers = self._check_dumper_processes()

            checks = {
                "Cached Credentials": cached,
                "Credential Store Protection": shadow,
                "Process Memory Protection (ptrace_scope)": ptrace,
                "Credential Dumping Activity": (
                    f"Suspicious processes detected: {', '.join(dumpers)}"
                    if dumpers
                    else "None detected"
                ),
            }

            critical_fail = False
            for path, st in shadow.items():
                if st.startswith("Exposed"):
                    warnings.append(f"Credential file has weak permissions: {path} ({st}).")
                    critical_fail = True
            if ptrace.startswith("Unrestricted"):
                warnings.append("Yama ptrace_scope is unrestricted (Level 0).")
                critical_fail = True
            if dumpers:
                warnings.append(f"Credential dumping process detected: {', '.join(dumpers)}.")
                critical_fail = True

            if critical_fail:
                overall = "At Risk"
            elif ptrace == "Unknown" and all(v == "Unknown" for v in shadow.values()):
                overall = "Unknown"
            else:
                overall = "Protected"

        return {
            "platform": self.system,
            "hostname": hostname,
            "checks": checks,
            "summary": {
                "status": overall,
                "warnings": warnings,
            },
        }

    @classmethod
    def format_report(cls, results: dict) -> str:
        """Render Credential Integrity audit results as a clean plain-text report."""
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        try:
            "–".encode(encoding)
            sep = "–" * 50
        except (UnicodeEncodeError, LookupError):
            sep = "-" * 50

        checks = results.get("checks") if isinstance(results, dict) else {}
        if not isinstance(checks, dict):
            return ""

        lines: list[str] = []
        keys = list(checks.keys())
        for idx, section in enumerate(keys):
            val = checks[section]
            lines.append(f"{section}:")
            if isinstance(val, dict):
                for sub_k, sub_v in val.items():
                    if isinstance(sub_v, list):
                        joined = ", ".join(str(x) for x in sub_v)
                        lines.append(f"  {sub_k}: [!] {joined}")
                    else:
                        sv_str = str(sub_v if sub_v is not None else "Unavailable")
                        flagged = (
                            "INSECURE" in sv_str
                            or sv_str.startswith(("Accessible", "Exposed"))
                            or "not found" in sv_str.lower()
                            and sub_k == "Path"
                        )
                        prefix = "[!] " if flagged else ""
                        lines.append(f"  {sub_k}: {prefix}{sv_str}")
            else:
                v_str = str(val if val is not None else "Unknown")
                flagged = v_str.startswith(
                    ("Disabled", "Invalid", "Unrestricted", "Suspicious", "Accessible", "Exposed")
                ) or v_str == "lsass.exe not found"
                prefix = "[!] " if flagged else ""
                lines.append(f"  {prefix}{v_str}")
            if idx < len(keys) - 1:
                lines.append(sep)

        summary = results.get("summary") if isinstance(results, dict) else None
        if isinstance(summary, dict):
            lines.append(sep)
            lines.append(f"Overall Status: {summary.get('status', 'Unknown')}")
            for warn in summary.get("warnings") or []:
                lines.append(f"  [!] {warn}")

        return "\n".join(lines)


CredentialIntegrity = CredentialIntegrityAudit
