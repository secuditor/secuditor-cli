# Secuditor CLI – Copyright (c) 2026 Menahem Levinski

"""Shared internal utilities for subprocess, PowerShell, and registry access."""

import json
import os
import shutil
import subprocess
import sys
from typing import Any

_IS_WINDOWS = sys.platform == "win32"

_WINDOWS_BUILTIN_COMMANDS = {
    "advapi32.dll",
    "arp",
    "arp.exe",
    "bthprops.cpl",
    "cmdkey",
    "cmdkey.exe",
    "crypt32.dll",
    "dsregcmd",
    "dsregcmd.exe",
    "ipconfig",
    "ipconfig.exe",
    "iphlpapi.dll",
    "kernel32.dll",
    "klist",
    "klist.exe",
    "lsass.exe",
    "manage-bde",
    "manage-bde.exe",
    "net",
    "net.exe",
    "netapi32.dll",
    "netsh",
    "netsh.exe",
    "ping",
    "ping.exe",
    "powershell",
    "powershell.exe",
    "route",
    "route.exe",
    "sc",
    "sc.exe",
    "schtasks",
    "schtasks.exe",
    "secedit",
    "secedit.exe",
    "shell32.dll",
    "vaultcmd",
    "vaultcmd.exe",
    "version.dll",
    "w32tm",
    "w32tm.exe",
    "wevtutil",
    "wevtutil.exe",
    "winhttp.dll",
    "wintrust.dll",
    "wlanapi.dll",
    "wtsapi32.dll",
}

if _IS_WINDOWS:
    _CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        _STARTUPINFO = subprocess.STARTUPINFO()
        _STARTUPINFO.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        _STARTUPINFO.wShowWindow = subprocess.SW_HIDE
    except Exception:
        _STARTUPINFO = None
else:
    _CREATE_NO_WINDOW = 0
    _STARTUPINFO = None


def _system_exe(name: str) -> str:
    """Resolve Windows built-in tools from System32 to prevent PATH/CWD hijacking."""
    if not _IS_WINDOWS or not name or os.path.isabs(name):
        return name

    lower_name = name.lower()
    if lower_name not in _WINDOWS_BUILTIN_COMMANDS:
        return name

    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    sys32 = os.path.join(sysroot, "System32")

    if lower_name in ("powershell", "powershell.exe"):
        ps_path = os.path.join(
            sys32, "WindowsPowerShell", "v1.0", "powershell.exe"
        )
        if os.path.isfile(ps_path):
            return ps_path

    base = os.path.basename(name)
    candidates = [name] if "." in base else [f"{name}.exe", f"{name}.cmd"]
    for directory in (sys32, os.path.join(sys32, "wbem")):
        for candidate_name in candidates:
            candidate = os.path.join(directory, candidate_name)
            if os.path.isfile(candidate):
                return candidate

    if base.lower().endswith((".dll", ".cpl")):
        raise FileNotFoundError(f"System library not found in System32: {name}")

    return shutil.which(name) or name


def _sanitize_path_env(raw_path: str | None) -> str:
    """Remove empty and relative directory entries (such as '.') from PATH."""
    if not raw_path:
        return "" if _IS_WINDOWS else "/usr/sbin:/usr/bin:/sbin:/bin"
    safe_parts = [
        part
        for part in raw_path.split(os.pathsep)
        if part and part != "." and os.path.isabs(part)
    ]
    if not safe_parts and not _IS_WINDOWS:
        return "/usr/sbin:/usr/bin:/sbin:/bin"
    return os.pathsep.join(safe_parts)


def _safe_subproc_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a subprocess environment hardened against CWD/relative PATH lookup."""
    env = dict(os.environ)
    if _IS_WINDOWS:
        env.setdefault("NoDefaultCurrentDirectoryInExePath", "1")
    if "PATH" in env or not _IS_WINDOWS:
        sanitized = _sanitize_path_env(env.get("PATH"))
        if not _IS_WINDOWS:
            parts = [p for p in sanitized.split(os.pathsep) if p]
            for sbin_dir in ("/usr/sbin", "/sbin"):
                if sbin_dir not in parts:
                    parts.append(sbin_dir)
            sanitized = os.pathsep.join(parts)
        env["PATH"] = sanitized
    if extra_env:
        env.update(extra_env)
    return env


def _windows_subproc_kwargs() -> dict[str, Any]:
    """Return Windows-only kwargs to hide child console windows."""
    if not _IS_WINDOWS:
        return {}
    kwargs: dict[str, Any] = {"creationflags": _CREATE_NO_WINDOW}
    if _STARTUPINFO is not None:
        kwargs["startupinfo"] = _STARTUPINFO
    return kwargs


def run_command_result(
    args: list[str],
    timeout: float = 8.0,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, str, str] | None:
    """Run a command safely without a shell and return (returncode, stdout, stderr)."""
    if not args:
        return None

    resolved_args = [_system_exe(str(args[0])), *args[1:]]
    try:
        result = subprocess.run(
            resolved_args,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            shell=False,
            env=_safe_subproc_env(extra_env=extra_env),
            **_windows_subproc_kwargs(),
        )
        return result.returncode, result.stdout, result.stderr
    except (OSError, subprocess.SubprocessError):
        return None


def run_command(
    args: list[str],
    timeout: float = 8.0,
    strip: bool = True,
    extra_env: dict[str, str] | None = None,
) -> str | None:
    """Run a command without a shell and return stdout on success, else None."""
    result = run_command_result(args, timeout=timeout, extra_env=extra_env)
    if result is None:
        return None
    returncode, stdout, _ = result
    if returncode == 0:
        return stdout.strip() if strip else stdout
    return None


def find_powershell() -> str | None:
    """Return the path to a PowerShell executable if available."""
    if _IS_WINDOWS:
        resolved = _system_exe("powershell.exe")
        if os.path.isabs(resolved) and os.path.isfile(resolved):
            return resolved
    return shutil.which("powershell") or shutil.which("pwsh")


def run_powershell(
    command: str,
    timeout: float = 8.0,
    parse_json: bool = True,
    stop_on_error: bool = False,
    extra_env: dict[str, str] | None = None,
) -> Any:
    """Run a PowerShell command non-interactively and optionally parse JSON."""
    executable = find_powershell()
    if not executable:
        return None

    script = (
        f"$ErrorActionPreference = 'Stop'; {command}"
        if stop_on_error
        else command
    )

    output = run_command(
        [
            executable,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
        timeout=timeout,
        extra_env=extra_env,
    )

    if not output:
        return None

    if not parse_json:
        return output

    try:
        return json.loads(output)
    except (json.JSONDecodeError, TypeError):
        return None


def read_registry_value(root_name: str, path: str, name: str) -> Any:
    """Read a Windows registry value from HKLM or HKCU using the 64-bit view."""
    try:
        import winreg

        roots = {
            "HKLM": winreg.HKEY_LOCAL_MACHINE,
            "HKCU": winreg.HKEY_CURRENT_USER,
        }
        root = roots[root_name]
        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)

        with winreg.OpenKey(root, path, 0, access) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return value
    except (OSError, ImportError, KeyError):
        return None


def is_domain_controller() -> bool:
    """Return True if the host OS is a Windows Active Directory Domain Controller."""
    if not _IS_WINDOWS:
        return False
    product_type = read_registry_value(
        "HKLM",
        r"SYSTEM\CurrentControlSet\Control\ProductOptions",
        "ProductType",
    )
    if isinstance(product_type, str) and product_type.strip():
        return product_type.strip().casefold() == "lanmannt"
    return False


def is_windows_server() -> bool:
    """Return True if the host OS is a Windows Server edition (ServerNT or LanmanNT)."""
    if not _IS_WINDOWS:
        return False
    product_type = read_registry_value(
        "HKLM",
        r"SYSTEM\CurrentControlSet\Control\ProductOptions",
        "ProductType",
    )
    if isinstance(product_type, str) and product_type.strip():
        return product_type.strip().casefold() in ("servernt", "lanmannt")
    product_name = read_registry_value(
        "HKLM",
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "ProductName",
    )
    return isinstance(product_name, str) and "server" in product_name.casefold()


def is_server_core() -> bool:
    """Return True if the host OS is Windows Server Core (no desktop Shell.Application)."""
    if not _IS_WINDOWS:
        return False
    install_type = read_registry_value(
        "HKLM",
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "InstallationType",
    )
    return (
        isinstance(install_type, str)
        and install_type.strip().casefold() == "server core"
    )


def ds_get_dc_name(domain_name: str | None = None) -> str | None:
    """Locate a domain controller via netapi32!DsGetDcNameW (+ LOGONSERVER fallback)."""
    if not _IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class _DOMAIN_CONTROLLER_INFOW(ctypes.Structure):
            _fields_ = [
                ("DomainControllerName", wintypes.LPWSTR),
                ("DomainControllerAddress", wintypes.LPWSTR),
                ("DomainControllerAddressType", wintypes.ULONG),
                ("DomainGuid", ctypes.c_ubyte * 16),
                ("DomainName", wintypes.LPWSTR),
                ("DnsForestName", wintypes.LPWSTR),
                ("Flags", wintypes.ULONG),
                ("DcSiteName", wintypes.LPWSTR),
                ("ClientSiteName", wintypes.LPWSTR),
            ]

        netapi32 = ctypes.WinDLL(_system_exe("netapi32.dll"))
        netapi32.DsGetDcNameW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            wintypes.ULONG,
            ctypes.POINTER(ctypes.POINTER(_DOMAIN_CONTROLLER_INFOW)),
        ]
        netapi32.DsGetDcNameW.restype = wintypes.DWORD
        netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        netapi32.NetApiBufferFree.restype = wintypes.DWORD

        p_info = ctypes.POINTER(_DOMAIN_CONTROLLER_INFOW)()
        # 0x00000010 = DS_DIRECTORY_SERVICE_REQUIRED (prefers AD DNS DC; retry with 0)
        for flags in (0x00000010, 0):
            rc = netapi32.DsGetDcNameW(
                None,
                domain_name or None,
                None,
                None,
                flags,
                ctypes.byref(p_info),
            )
            if rc == 0 and p_info:
                try:
                    dc_name = p_info.contents.DomainControllerName
                    if dc_name:
                        return dc_name.strip()
                finally:
                    netapi32.NetApiBufferFree(p_info)
                    p_info = ctypes.POINTER(_DOMAIN_CONTROLLER_INFOW)()
            elif p_info:
                netapi32.NetApiBufferFree(p_info)
                p_info = ctypes.POINTER(_DOMAIN_CONTROLLER_INFOW)()
    except Exception:
        pass

    # Fallback: LOGONSERVER environment variable when querying the primary/current user domain
    try:
        logon_srv = os.environ.get("LOGONSERVER", "").strip()
        comp_name = os.environ.get("COMPUTERNAME", "").strip()
        user_dom = os.environ.get("USERDOMAIN", "").strip()
        if (
            logon_srv.startswith("\\\\")
            and len(logon_srv) > 2
            and (
                not domain_name
                or (user_dom and domain_name.casefold() == user_dom.casefold())
            )
            and (
                is_domain_controller()
                or not comp_name
                or logon_srv[2:].casefold() != comp_name.casefold()
            )
        ):
            return logon_srv
    except Exception:
        pass
    return None


def is_admin() -> bool:
    """Return True when the current process runs with administrative/root privileges."""
    if _IS_WINDOWS:
        try:
            import ctypes
            from ctypes import wintypes

            shell32 = ctypes.WinDLL(_system_exe("shell32.dll"))
            shell32.IsUserAnAdmin.argtypes = []
            shell32.IsUserAnAdmin.restype = wintypes.BOOL
            return bool(shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    except Exception:
        return False


def is_shadow_admin_profile() -> bool:
    """
    Read-only detection of Windows 11 26H Administrator Protection / isolated elevated profile.
    Returns True when the current process is elevated and either:
      1. TypeOfAdminApprovalMode == 2 (shadow-admin isolation), or
      2. Active interactive console user differs from the current elevated process user.
    """
    if not _IS_WINDOWS:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        if not is_admin():
            return False

        # Signal 1: Windows 11 26H Administrator Protection policy
        mode_val = read_registry_value(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "TypeOfAdminApprovalMode",
        )
        try:
            if mode_val is not None and int(mode_val) == 2:
                return True
        except (ValueError, TypeError):
            pass

        # Signal 2: Active console session username differs from elevated process username.
        # Guard against multi-session Windows Server RDP/WinRM false positives by requiring
        # the current process to actually belong to the active console session.
        kernel32 = ctypes.WinDLL(_system_exe("kernel32.dll"))
        kernel32.WTSGetActiveConsoleSessionId.argtypes = []
        kernel32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
        kernel32.GetCurrentProcessId.argtypes = []
        kernel32.GetCurrentProcessId.restype = wintypes.DWORD
        kernel32.ProcessIdToSessionId.argtypes = [
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.ProcessIdToSessionId.restype = wintypes.BOOL

        wtsapi32 = ctypes.WinDLL(_system_exe("wtsapi32.dll"))
        wtsapi32.WTSQuerySessionInformationW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.POINTER(wintypes.LPWSTR),
            ctypes.POINTER(wintypes.DWORD),
        ]
        wtsapi32.WTSQuerySessionInformationW.restype = wintypes.BOOL
        wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
        wtsapi32.WTSFreeMemory.restype = None

        session_id = kernel32.WTSGetActiveConsoleSessionId()
        proc_session_id = wintypes.DWORD(0xFFFFFFFF)
        same_console_session = bool(
            session_id != 0xFFFFFFFF
            and kernel32.ProcessIdToSessionId(
                kernel32.GetCurrentProcessId(), ctypes.byref(proc_session_id)
            )
            and proc_session_id.value == session_id
        )
        if same_console_session:
            buf = wintypes.LPWSTR()
            bytes_ret = wintypes.DWORD(0)
            WTS_USER_NAME = 5
            if wtsapi32.WTSQuerySessionInformationW(
                None,
                session_id,
                WTS_USER_NAME,
                ctypes.byref(buf),
                ctypes.byref(bytes_ret),
            ):
                try:
                    console_user = (buf.value or "").strip()
                finally:
                    if buf:
                        wtsapi32.WTSFreeMemory(buf)
                proc_user = (os.environ.get("USERNAME") or "").strip()
                if (
                    console_user
                    and proc_user
                    and console_user.casefold() != proc_user.casefold()
                ):
                    return True
    except Exception:
        pass
    return False


_OFFLINE_REVOCATION_CODES = (0x800B010E, 0x80092012, 0x80092013)


def verify_authenticode_native(file_path: str) -> dict[str, Any]:
    """
    Verify Embedded Authenticode, Windows CatRoot catalog, or MSIX CodeIntegrity.cat
    via native wintrust.dll + crypt32.dll (zero PowerShell subprocesses, CLM-safe).
    """
    sig_info: dict[str, Any] = {
        "status": "Unknown",
        "status_code": None,
        "method": "None",
        "signer": "",
        "issuer": "",
        "revocation_offline": False,
    }
    if not _IS_WINDOWS:
        sig_info["status"] = "Unsupported"
        return sig_info
    if not file_path or not os.path.isfile(file_path):
        return sig_info

    try:
        import ctypes
        from ctypes import wintypes

        class _GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class _FILETIME(ctypes.Structure):
            _fields_ = [
                ("dwLowDateTime", wintypes.DWORD),
                ("dwHighDateTime", wintypes.DWORD),
            ]

        class _WINTRUST_FILE_INFO(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("pcwszFilePath", wintypes.LPCWSTR),
                ("hFile", wintypes.HANDLE),
                ("pgKnownSubject", ctypes.c_void_p),
            ]

        class _WINTRUST_CATALOG_INFO(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("dwCatalogVersion", wintypes.DWORD),
                ("pcwszCatalogFilePath", wintypes.LPCWSTR),
                ("pcwszMemberTag", wintypes.LPCWSTR),
                ("pcwszMemberFilePath", wintypes.LPCWSTR),
                ("hMemberFile", wintypes.HANDLE),
                ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
                ("cbCalculatedFileHash", wintypes.DWORD),
                ("pcCatalogContext", ctypes.c_void_p),
                ("hCatAdmin", wintypes.HANDLE),
            ]

        class _WTD_UNION(ctypes.Union):
            _fields_ = [
                ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
                ("pCatalog", ctypes.POINTER(_WINTRUST_CATALOG_INFO)),
            ]

        class _WINTRUST_DATA(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p),
                ("dwUIChoice", wintypes.DWORD),
                ("fdwRevocationChecks", wintypes.DWORD),
                ("dwUnionChoice", wintypes.DWORD),
                ("u", _WTD_UNION),
                ("dwStateAction", wintypes.DWORD),
                ("hWVTStateData", wintypes.HANDLE),
                ("pwszURLReference", wintypes.LPCWSTR),
                ("dwProvFlags", wintypes.DWORD),
                ("dwUIContext", wintypes.DWORD),
                ("pSignatureSettings", ctypes.c_void_p),
            ]

        class _CATALOG_INFO(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("wszCatalogFile", ctypes.c_wchar * 260),
            ]

        class _CRYPT_PROVIDER_CERT(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("pCert", ctypes.c_void_p),
            ]

        class _CRYPT_PROVIDER_SGNR(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("sftVerifyAsOf", _FILETIME),
                ("csCertChain", wintypes.DWORD),
                ("pasCertChain", ctypes.c_void_p),
                ("dwSignerType", wintypes.DWORD),
                ("psSigner", ctypes.c_void_p),
                ("dwError", wintypes.DWORD),
                ("csCounterSigners", wintypes.DWORD),
                ("pasCounterSigners", ctypes.c_void_p),
                ("pChainContext", ctypes.c_void_p),
            ]

        action_guid = _GUID(
            0x00AAC56B,
            0xCD44,
            0x11D0,
            (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
        )

        wintrust = ctypes.WinDLL(_system_exe("wintrust.dll"), use_last_error=True)
        crypt32 = ctypes.WinDLL(_system_exe("crypt32.dll"), use_last_error=True)
        kernel32 = ctypes.WinDLL(_system_exe("kernel32.dll"), use_last_error=True)

        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        wintrust.WinVerifyTrust.argtypes = [
            wintypes.HWND,
            ctypes.POINTER(_GUID),
            ctypes.c_void_p,
        ]
        wintrust.WinVerifyTrust.restype = ctypes.c_long
        wintrust.WTHelperProvDataFromStateData.argtypes = [wintypes.HANDLE]
        wintrust.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
        wintrust.WTHelperGetProvSignerFromChain.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        wintrust.WTHelperGetProvSignerFromChain.restype = ctypes.POINTER(
            _CRYPT_PROVIDER_SGNR
        )
        wintrust.WTHelperGetProvCertFromChain.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        wintrust.WTHelperGetProvCertFromChain.restype = ctypes.POINTER(
            _CRYPT_PROVIDER_CERT
        )
        wintrust.CryptCATAdminAcquireContext2.argtypes = [
            ctypes.POINTER(wintypes.HANDLE),
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        wintrust.CryptCATAdminAcquireContext2.restype = wintypes.BOOL
        wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        wintrust.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL
        wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        wintrust.CryptCATAdminEnumCatalogFromHash.restype = wintypes.HANDLE
        wintrust.CryptCATCatalogInfoFromContext.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_CATALOG_INFO),
            wintypes.DWORD,
        ]
        wintrust.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL
        wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            wintypes.DWORD,
        ]
        wintrust.CryptCATAdminReleaseCatalogContext.restype = wintypes.BOOL
        wintrust.CryptCATAdminReleaseContext.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
        ]
        wintrust.CryptCATAdminReleaseContext.restype = wintypes.BOOL

        crypt32.CertGetNameStringW.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        crypt32.CertGetNameStringW.restype = wintypes.DWORD

        def _extract_signer(h_state) -> dict[str, str]:
            out: dict[str, str] = {}
            if not h_state:
                return out
            try:
                prov_data = wintrust.WTHelperProvDataFromStateData(h_state)
                if not prov_data:
                    return out
                sgnr_p = wintrust.WTHelperGetProvSignerFromChain(
                    prov_data, 0, False, 0
                )
                if not sgnr_p:
                    return out
                cert_p = wintrust.WTHelperGetProvCertFromChain(sgnr_p, 0)
                if not cert_p or not cert_p.contents.pCert:
                    return out
                p_cert = cert_p.contents.pCert
                subj_buf = ctypes.create_unicode_buffer(256)
                crypt32.CertGetNameStringW(p_cert, 4, 0, None, subj_buf, 256)
                iss_buf = ctypes.create_unicode_buffer(256)
                crypt32.CertGetNameStringW(p_cert, 4, 1, None, iss_buf, 256)
                out["signer"] = subj_buf.value
                out["issuer"] = iss_buf.value
            except Exception:
                pass
            return out

        def _status_from_code(code_u32: int) -> str:
            if code_u32 == 0:
                return "Valid"
            if code_u32 in (0x800B0100, 0x800B0003):
                return "NotSigned"
            if code_u32 == 0x80096010:
                return "HashMismatch"
            if code_u32 in (
                0x800B0004,  # TRUST_E_SUBJECT_NOT_TRUSTED
                0x800B0109,
                0x800B010A,
                0x800B010B,  # TRUST_E_EXPLICIT_DISTRUST
                0x800B010C,
                0x800B0111,
                0x800B0101,
                0x80092026,  # CRYPT_E_SECURITY_SETTINGS
            ):
                return "NotTrusted"
            return "Unknown"

        def _apply(
            code_u32: int,
            method: str,
            details: dict[str, str],
            rev_off: bool = False,
        ) -> None:
            sig_info["status"] = _status_from_code(code_u32)
            sig_info["status_code"] = code_u32
            sig_info["method"] = (
                method if code_u32 not in (0x800B0100, 0x800B0003) else "None"
            )
            sig_info["revocation_offline"] = bool(rev_off)
            sig_info.update(details)

        def _run_embedded(revoke_checks: int):
            wtd = _WINTRUST_DATA()
            wtd.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
            wtd.dwUIChoice = 2  # WTD_UI_NONE
            wtd.fdwRevocationChecks = revoke_checks
            wtd.dwUnionChoice = 1  # WTD_CHOICE_FILE
            wtd.u.pFile = ctypes.pointer(fi)
            wtd.dwStateAction = 1  # WTD_STATEACTION_VERIFY
            wtd.dwProvFlags = 0x00001000  # WTD_CACHE_ONLY_URL_RETRIEVAL
            try:
                code = (
                    wintrust.WinVerifyTrust(
                        None, ctypes.byref(action_guid), ctypes.byref(wtd)
                    )
                    & 0xFFFFFFFF
                )
                det = _extract_signer(wtd.hWVTStateData)
            finally:
                wtd.dwStateAction = 2  # WTD_STATEACTION_CLOSE
                wintrust.WinVerifyTrust(
                    None, ctypes.byref(action_guid), ctypes.byref(wtd)
                )
            return code, det

        # 1. Embedded Authenticode check
        fi = _WINTRUST_FILE_INFO()
        fi.cbStruct = ctypes.sizeof(_WINTRUST_FILE_INFO)
        fi.pcwszFilePath = file_path

        res_u32, details = _run_embedded(1)  # WTD_REVOKE_WHOLECHAIN
        rev_offline = False
        if res_u32 in _OFFLINE_REVOCATION_CODES:
            retry_u32, retry_details = _run_embedded(0)  # WTD_REVOKE_NONE
            if retry_u32 == 0:
                res_u32, details, rev_offline = (
                    retry_u32,
                    retry_details or details,
                    True,
                )

        if res_u32 not in (0x800B0100, 0x800B0003):
            _apply(res_u32, "Embedded Authenticode", details, rev_offline)
            return sig_info

        # 2. Catalog verification fallback (Windows CatRoot + MSIX CodeIntegrity.cat)
        invalid_handle = wintypes.HANDLE(-1).value
        h_file = kernel32.CreateFileW(
            file_path, 0x80000000, 0x00000007, None, 3, 0, None
        )
        if not h_file or h_file == invalid_handle:
            _apply(res_u32, "None", {})
            return sig_info

        h_cat_admin = wintypes.HANDLE()
        try:
            if not wintrust.CryptCATAdminAcquireContext2(
                ctypes.byref(h_cat_admin), None, "SHA256", None, 0
            ):
                _apply(res_u32, "None", {})
                return sig_info

            hash_len = wintypes.DWORD(0)
            wintrust.CryptCATAdminCalcHashFromFileHandle2(
                h_cat_admin, h_file, ctypes.byref(hash_len), None, 0
            )
            if hash_len.value == 0 or hash_len.value > 128:
                _apply(res_u32, "None", {})
                return sig_info

            hash_buf = (ctypes.c_ubyte * hash_len.value)()
            if not wintrust.CryptCATAdminCalcHashFromFileHandle2(
                h_cat_admin, h_file, ctypes.byref(hash_len), hash_buf, 0
            ):
                _apply(res_u32, "None", {})
                return sig_info

            member_tag = "".join(f"{b:02X}" for b in hash_buf)

            def _verify_cat(cat_file_path: str, method_label: str) -> bool:
                wci = _WINTRUST_CATALOG_INFO()
                wci.cbStruct = ctypes.sizeof(_WINTRUST_CATALOG_INFO)
                wci.pcwszCatalogFilePath = cat_file_path
                wci.pcwszMemberTag = member_tag
                wci.pcwszMemberFilePath = file_path
                wci.hMemberFile = h_file
                wci.pbCalculatedFileHash = hash_buf
                wci.cbCalculatedFileHash = hash_len.value
                wci.hCatAdmin = h_cat_admin

                def _run_cat(revoke_checks: int):
                    wtd_c = _WINTRUST_DATA()
                    wtd_c.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
                    wtd_c.dwUIChoice = 2
                    wtd_c.fdwRevocationChecks = revoke_checks
                    wtd_c.dwUnionChoice = 2  # WTD_CHOICE_CATALOG
                    wtd_c.u.pCatalog = ctypes.pointer(wci)
                    wtd_c.dwStateAction = 1
                    wtd_c.dwProvFlags = 0x00001000
                    try:
                        code = (
                            wintrust.WinVerifyTrust(
                                None,
                                ctypes.byref(action_guid),
                                ctypes.byref(wtd_c),
                            )
                            & 0xFFFFFFFF
                        )
                        det = _extract_signer(wtd_c.hWVTStateData)
                    finally:
                        wtd_c.dwStateAction = 2
                        wintrust.WinVerifyTrust(
                            None,
                            ctypes.byref(action_guid),
                            ctypes.byref(wtd_c),
                        )
                    return code, det

                c_res, c_det = _run_cat(1)
                c_rev_off = False
                if c_res in _OFFLINE_REVOCATION_CODES:
                    r_res, r_det = _run_cat(0)
                    if r_res == 0:
                        c_res, c_det, c_rev_off = r_res, r_det or c_det, True

                if c_res != 0x800B0100:
                    _apply(c_res, method_label, c_det, c_rev_off)
                    return True
                return False

            # 2a. System CatRoot catalog lookup
            h_cat_info = wintrust.CryptCATAdminEnumCatalogFromHash(
                h_cat_admin, hash_buf, hash_len.value, 0, None
            )
            if h_cat_info:
                try:
                    ci_struct = _CATALOG_INFO()
                    ci_struct.cbStruct = ctypes.sizeof(_CATALOG_INFO)
                    if wintrust.CryptCATCatalogInfoFromContext(
                        h_cat_info, ctypes.byref(ci_struct), 0
                    ):
                        if _verify_cat(
                            ci_struct.wszCatalogFile,
                            "Windows System Catalog (CatRoot)",
                        ):
                            return sig_info
                finally:
                    wintrust.CryptCATAdminReleaseCatalogContext(
                        h_cat_admin, h_cat_info, 0
                    )

            # 2b. MSIX package catalog lookup (%ProgramFiles%\WindowsApps\<Pkg>)
            real_exe = os.path.realpath(file_path)
            pf = (
                os.environ.get("ProgramW6432")
                or os.environ.get("ProgramFiles")
                or r"C:\Program Files"
            )
            winapps_root = os.path.realpath(os.path.join(pf, "WindowsApps"))
            if os.path.normcase(real_exe).startswith(
                os.path.normcase(winapps_root) + os.sep
            ):
                rel = os.path.relpath(real_exe, winapps_root)
                parts = rel.split(os.sep)
                if len(parts) >= 2 and parts[0] and parts[0] not in (".", ".."):
                    pkg_root = os.path.join(winapps_root, parts[0])
                    cat_path = os.path.join(
                        pkg_root, "AppxMetadata", "CodeIntegrity.cat"
                    )
                    if os.path.isfile(cat_path):
                        real_cat = os.path.realpath(cat_path)
                        if os.path.normcase(real_cat).startswith(
                            os.path.normcase(pkg_root) + os.sep
                        ):
                            if _verify_cat(
                                real_cat,
                                "MSIX Package Catalog (CodeIntegrity.cat)",
                            ):
                                return sig_info

            _apply(res_u32, "None", {})
            return sig_info
        finally:
            if h_cat_admin.value:
                wintrust.CryptCATAdminReleaseContext(h_cat_admin, 0)
            kernel32.CloseHandle(h_file)
    except Exception:
        return sig_info
