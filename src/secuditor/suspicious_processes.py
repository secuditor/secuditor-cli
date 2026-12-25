# Secuditor CLI – Copyright (c) 2026 Menahem Levinski

"""Cross-platform behavioral audit for suspicious running processes."""

import base64
import glob
import html
import ipaddress
import math
import os
import platform
import plistlib
import re
import shutil
import sys
import time
import xml.etree.ElementTree as ET

import psutil

from ._utils import (
    _system_exe,
    is_server_core,
    run_command_result,
    verify_authenticode_native,
)

__all__ = ["SuspiciousProcesses", "SuspiciousProcessesAudit", "RISK_THRESHOLD"]

RISK_THRESHOLD = 60


class SuspiciousProcessesAudit:
    """Scan running processes for cross-platform suspicious behavioral indicators."""

    _SUSPICIOUS_REMOTE_PORTS = frozenset({
        23, 69, 79, 113, 512, 513, 514, 515, 540, 543, 544, 548, 623,
        1080, 1099, 1337, 2222, 3128, 4444, 4445, 5555, 5900, 6666, 6667,
        7777, 8888, 9001, 9050, 9051, 9999, 12345, 14444, 27374, 31337, 50050,
    })

    _WINDOWS_CMD_PATTERNS = (
        "-enc", "-encodedcommand", "frombase64string", "invoke-expression",
        "iex", "invoke-command", "add-type", "-executionpolicy bypass",
        "-nop", "-noprofile", "--hidden", "-hidden", "-windowstyle hidden",
        "-w hidden", "-silent", "-noexit", "mshta", "certutil", "bitsadmin",
        "regsvr32", "rundll32", "wmic", "installutil", "cmd /c",
        "powershell -command", "start-process", "downloadfile",
        "downloadstring", "invoke-webrequest", "curl", "wget", "-w 1",
        "iwr", "irm", "-ep bypass", "-exec bypass", "-win hidden",
        "-window hidden", "amsiutils", "comsvcs.dll", "minidump", "procdump",
        "reg save", "reg export", "vssadmin delete", "wbadmin delete",
        "bcdedit /set", "wevtutil cl", "certreq", "pcalua", "odbcconf",
        "forfiles", "scrobj.dll", "invoke-restmethod", "start-bitstransfer",
        "webclient",
        "set-executionpolicy", "msbuild", "cmstp", "regasm", "regsvcs",
        "cscript", "wscript",
    )

    _POSIX_CMD_PATTERNS = (
        "/dev/tcp/", "/dev/udp/", "base64 -d", "base64 --decode",
        "nc -e", "ncat -e", "bash -i", "sh -i", "mkfifo",
        "chmod +x /tmp", "chmod 777 /tmp", "curl -fs", "wget -q",
        "osascript -e", "python -c", "python3 -c", "perl -e",
    )

    _WINDOWS_SUSPICIOUS_PARENTS = {
        "powershell.exe": (
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
            "onenote.exe", "mspub.exe", "visio.exe",
            "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "wmiprvse.exe",
        ),
        "pwsh.exe": (
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
            "onenote.exe", "mspub.exe", "visio.exe",
            "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "wmiprvse.exe",
        ),
        "cmd.exe": (
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
            "onenote.exe", "mspub.exe", "visio.exe",
            "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "wmiprvse.exe",
        ),
        "rundll32.exe": (
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
            "onenote.exe", "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "wmiprvse.exe",
        ),
        "regsvr32.exe": (
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
            "onenote.exe", "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "wmiprvse.exe",
        ),
        "mshta.exe": (
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
            "onenote.exe", "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "wmiprvse.exe",
        ),
        "wscript.exe": (
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
            "onenote.exe", "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "wmiprvse.exe",
        ),
        "cscript.exe": (
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
            "onenote.exe", "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "wmiprvse.exe",
        ),
        "certutil.exe": (
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
            "onenote.exe", "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "wmiprvse.exe",
        ),
        "bitsadmin.exe": (
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
            "onenote.exe", "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "wmiprvse.exe",
        ),
        "curl.exe": (
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
            "onenote.exe", "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "wmiprvse.exe",
        ),
    }

    _MICROSOFT_SIGNERS = frozenset({
        "microsoft corporation",
        "microsoft windows",
        "microsoft windows publisher",
        "microsoft windows component publisher",
    })
    _USER_WRITABLE_PATH_MARKERS = (
        "\\users\\",
        "\\temp\\",
        "\\appdata\\",
        "\\programdata\\",
        "\\public\\",
        "\\perflogs\\",
    )
    _BENIGN_PE_RENAMES = frozenset({
        ("pwsh.exe", "powershell.exe"),
        ("openconsole.exe", "conhost.exe"),
        ("pythonw.exe", "python.exe"),
        ("py.exe", "python.exe"),
    })
    _SIDELOAD_TARGET_DLLS = frozenset({
        "version.dll", "winmm.dll", "dbghelp.dll", "dbgcore.dll",
        "wtsapi32.dll", "cryptsp.dll", "msimg32.dll", "profapi.dll",
        "userenv.dll", "netapi32.dll", "dwmapi.dll", "uxtheme.dll",
        "propsys.dll", "secur32.dll", "urlmon.dll", "winhttp.dll",
        "wininet.dll", "vcruntime140.dll", "vcruntime140_1.dll",
        "msvcp140.dll", "dwrite.dll", "dxgi.dll", "d3d11.dll",
        "cryptbase.dll", "ntmarta.dll", "shcore.dll", "iphlpapi.dll",
        "wsock32.dll", "edputil.dll", "textshaping.dll",
    })
    _KERNEL_MINIMAL_NAMES = frozenset({
        "system",
        "system idle process",
        "registry",
        "memcompression",
        "memory compression",
        "secure system",
        "vmmem",
        "vmmemwsl",
    })
    _PS_ENCODED_RE = re.compile(
        r"(?i)(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|"
        r"encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)"
        r"(?:\s+|:)[\"']?([A-Za-z0-9+/=]{20,})[\"']?"
    )
    _CARET_SPLIT_RE = re.compile(r"[A-Za-z]\^(?=[A-Za-z])")
    _BACKTICK_SPLIT_RE = re.compile(r"[A-Za-z]`(?=[A-Za-z])")

    _win_token_apis = None
    _se_debug_luid = None
    _win_k32_apis = None
    _win_ver_apis = None

    _POSIX_SUSPICIOUS_PARENTS = {
        "sh": ("nginx", "apache2", "httpd", "php-fpm", "caddy", "postgres", "mysqld", "mariadbd"),
        "bash": ("nginx", "apache2", "httpd", "php-fpm", "caddy", "postgres", "mysqld", "mariadbd"),
        "dash": ("nginx", "apache2", "httpd", "php-fpm", "caddy", "postgres", "mysqld", "mariadbd"),
        "zsh": ("nginx", "apache2", "httpd", "php-fpm", "caddy"),
        "curl": ("nginx", "apache2", "httpd", "php-fpm", "mysqld"),
        "wget": ("nginx", "apache2", "httpd", "php-fpm", "mysqld"),
        "nc": ("nginx", "apache2", "httpd", "php-fpm", "postgres", "mysqld"),
        "ncat": ("nginx", "apache2", "httpd", "php-fpm", "postgres", "mysqld"),
    }

    _WINDOWS_CORE_PARENT_RULES = {
        "svchost.exe": frozenset({"services.exe"}),
        "services.exe": frozenset({"wininit.exe"}),
        "lsass.exe": frozenset({"wininit.exe"}),
        "lsaiso.exe": frozenset({"wininit.exe"}),
        "spoolsv.exe": frozenset({"services.exe"}),
        "smss.exe": frozenset({"system", "smss.exe"}),
        "taskhostw.exe": frozenset({"svchost.exe"}),
    }

    _WINDOWS_SYSTEM_PREFIXES = (
        r"C:\Windows\explorer.exe",
        r"C:\Windows\System32",
        r"C:\Windows\SysWOW64",
        r"C:\Windows\SysArm32",
        r"C:\Windows\SystemApps",
        r"C:\Windows\WinSxS",
        r"C:\Windows\servicing",
        r"C:\Windows\UUS",
        r"C:\Windows\Microsoft.NET",
        r"C:\ProgramData\Microsoft\Windows Defender\Platform",
        r"C:\Program Files\Windows Defender",
    )

    _WINDOWS_APP_PREFIXES = (
        r"C:\Program Files",
        r"C:\Program Files (x86)",
    )

    _POSIX_SYSTEM_PREFIXES = (
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/libexec",
        "/usr/lib",
        "/lib",
        "/System/Library",
        "/System/Applications",
        "/System/Volumes/Preboot/Cryptexes",
    )

    _POSIX_APP_PREFIXES = (
        "/Applications",
        "/opt",
        "/usr/local/bin",
        "/snap",
        "/flatpak",
        "/var/lib/flatpak",
    )

    _WINDOWS_SUSPICIOUS_LOCATIONS = (
        "\\appdata\\roaming\\",
        "\\temp\\",
        "\\downloads\\",
        "\\desktop\\",
        "\\documents\\",
        "\\public\\",
        "\\programdata\\",
        "\\recycler\\",
        "\\$recycle.bin\\",
        "\\perflogs\\",
        "\\appdata\\local\\microsoft\\windows\\inetcache\\",
        "\\appdata\\local\\microsoft\\windows\\iedownloads\\",
        "\\appdata\\local\\packages\\",
        "\\windows\\tracing\\",
        "\\windows\\debug\\",
        "\\windows\\fonts\\",
        "\\windows\\help\\",
        "\\windows\\tasks\\",
    )

    _POSIX_SUSPICIOUS_LOCATIONS = (
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/downloads/",
        "/desktop/",
    )

    _WINDOWS_KNOWN_SYSTEM = frozenset({
        "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "svchost.exe",
        "lsass.exe", "lsaiso.exe", "winlogon.exe", "dwm.exe", "conhost.exe",
        "spoolsv.exe", "wmiprvse.exe", "wmiapsrv.exe", "ntoskrnl.exe",
        "mstsc.exe", "explorer.exe", "sihost.exe", "shellexperiencehost.exe",
        "startmenuexperiencehost.exe", "runtimebroker.exe",
        "backgroundtaskhost.exe", "taskhostw.exe", "ctfmon.exe",
        "textinputhost.exe", "fontdrvhost.exe", "dllhost.exe",
        "logonui.exe", "searchhost.exe",
        "searchindexer.exe", "searchfilterhost.exe", "searchprotocolhost.exe",
        "securityhealthservice.exe", "securityhealthsystray.exe",
        "smartscreen.exe", "unsecapp.exe", "wudfhost.exe", "dashost.exe",
        "dfsrs.exe", "dfssvc.exe", "dns.exe", "dnscache.exe", "kdcsvc.exe",
        "netlogon.exe", "ntds.exe", "adws.exe", "dsa.exe", "frs.exe",
        "dfsrdiag.exe", "aggregatorhost.exe", "rdpclip.exe", "tiworker.exe",
        "trustedinstaller.exe", "taskmgr.exe", "shellhost.exe",
        "presentationfontcache.exe", "audiodg.exe",
        "applicationframehost.exe", "useroobebroker.exe", "comppkgsrv.exe",
        "mousocoreworker.exe", "ngciso.exe", "sppsvc.exe", "wlms.exe",
        "msmpeng.exe", "mpdefendercoreservice.exe", "nissrv.exe",
        "vmwp.exe", "vmms.exe", "sudo.exe", "sshd.exe", "w3wp.exe",
    })

    _POSIX_KNOWN_SYSTEM = frozenset({
        "systemd", "init", "sshd", "cron", "crond", "rsyslogd", "syslogd",
        "dbus-daemon", "udevd", "systemd-udevd", "systemd-journald",
        "systemd-logind", "launchd", "logd", "configd", "mdnsresponder",
    })

    _LEGIT_NETWORK_APPS = frozenset({
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
        "vivaldi.exe", "teams.exe", "discord.exe", "slack.exe", "zoom.exe",
        "telegram.exe", "whatsapp.exe", "onedrive.exe", "dropbox.exe",
        "googledrivefs.exe", "msedgewebview2.exe", "outlook.exe",
        "thunderbird.exe", "spotify.exe", "steam.exe", "signal.exe",
        "skype.exe", "webex.exe", "ms-teams.exe", "devenv.exe",
        "searchapp.exe", "crossdeviceresume.exe", "crossdeviceservice.exe",
        "microsoftstartfeedprovider.exe", "phoneexperiencehost.exe",
        "widgetservice.exe", "widgetboard.exe", "widgets.exe",
        "wslservice.exe", "sshd.exe", "w3wp.exe", "sqlservr.exe",
        "vmwp.exe", "msmpeng.exe", "mpdefendercoreservice.exe",
        # POSIX equivalents
        "chrome", "chromium", "firefox", "brave", "safari", "slack",
        "discord", "zoom", "telegram-desktop", "spotify", "code",
    })

    _WINDOWS_LOLBINS = frozenset({
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe", "wmic.exe",
        "schtasks.exe", "reg.exe", "net.exe", "net1.exe", "sc.exe",
        "certutil.exe", "bitsadmin.exe", "curl.exe", "tar.exe", "msbuild.exe",
        "installutil.exe", "forfiles.exe", "at.exe", "regasm.exe",
        "regsvcs.exe", "cmstp.exe", "mavinject.exe", "certreq.exe", "msdt.exe",
        "hh.exe", "ieexec.exe", "pcalua.exe", "ftp.exe", "finger.exe",
        "esentutl.exe", "extrac32.exe", "expand.exe", "makecab.exe",
        "dfsvc.exe", "odbcconf.exe",
    })

    _POSIX_LOLBINS = frozenset({
        "curl", "wget", "nc", "ncat", "netcat", "socat", "osascript",
        "python", "python3", "perl", "ruby", "php", "base64", "openssl",
    })

    _WINDOWS_TYPOSQUAT_TARGETS = (
        "svchost", "lsass", "csrss", "services", "winlogon", "wininit",
        "explorer", "spoolsv", "taskhostw", "runtimebroker", "smartscreen",
    )

    _POSIX_TYPOSQUAT_TARGETS = (
        "systemd", "launchd", "sshd", "crond", "rsyslogd", "syslogd",
    )

    _TYPOSQUAT_EXCLUDE = frozenset({
        "sihost", "dllhost", "conhost", "dashost", "wudfhost",
        "shellhost", "searchhost", "fontdrvhost", "system",
    })

    _DOUBLE_EXT_RE = re.compile(
        r"\.(?:pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|mp[34]|zip|rar|7z|iso)"
        r"\.(?:exe|scr|com|pif|bat|cmd|vbs|js|hta|sh|py|command)$",
        re.IGNORECASE,
    )

    _MOTW_ZONE_RE = re.compile(r"(?im)^\s*ZoneId\s*=\s*([34])\b")
    _STARTUP_EXEC_EXTS = frozenset({
        ".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".scr", ".com", ".pif", ".hta",
    })
    _WINLOGON_DEFAULTS = frozenset({"explorer.exe", "explorer", "userinit.exe", "userinit"})
    _SPECIAL_SYSTEM_PIDS = frozenset({0, 4})

    def __init__(self, threshold=RISK_THRESHOLD, timeout=8.0, max_candidates=30):
        self.system = platform.system()
        self.threshold = threshold
        self.timeout = timeout
        self.max_candidates = max_candidates

    # --- Static utility helpers ---

    @staticmethod
    def _risk_tier(risk: int) -> str:
        if risk >= 90:
            return "High"
        if risk >= 60:
            return "Medium"
        if risk >= 30:
            return "Low"
        return "Very Low"

    @staticmethod
    def _strip_extension(name: str) -> str:
        if not name:
            return ""
        parts = name.split(".")
        return name.lower() if len(parts) == 1 else ".".join(parts[:-1]).lower()

    @staticmethod
    def is_private_ip(ip: str | None) -> bool:
        try:
            addr = ipaddress.ip_address(str(ip).split("%", 1)[0])
            return addr.is_private or addr.is_loopback or addr.is_link_local
        except ValueError:
            return True

    _CMD_URL_SECRET_RE = re.compile(
        r"(?i)([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@\"']+:)[^\s/\"']+(?=@[^\s/\"']+)"
    )

    _CMD_SECRET_RE = re.compile(
        r"(?i)"
        r"((?:--?|/)(?:password|passwd|pwd|pass|pw|token|api[-_]?key|secret|auth)(?:\s*[=:]\s*|\s+)"
        r"|(?:^|[\s;|&])(?:password|passwd|pwd|api[-_]?key|secret|access[-_]?token|auth[-_]?token)\s*=\s*"
        r"|authorization:\s*(?:bearer|basic|token)\s+"
        r"|(?:--user|-u)\s+[^\s:\"']+:"
        r")(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"
    )

    @classmethod
    def _format_cmdline_preview(cls, raw_cmdline: str, max_len: int = 140) -> str:
        """Return a single-line, credential-redacted, length-capped preview of a process cmdline."""
        if not raw_cmdline:
            return ""
        collapsed = re.sub(r"\s+", " ", str(raw_cmdline)).strip()
        if not collapsed:
            return ""
        sanitized = cls._CMD_URL_SECRET_RE.sub(r"\1[REDACTED]", collapsed)
        sanitized = cls._CMD_SECRET_RE.sub(r"\1[REDACTED]", sanitized)
        if len(sanitized) > max_len:
            return sanitized[: max_len - 3].rstrip() + "..."
        return sanitized

    @staticmethod
    def _compile_cmd_patterns(patterns):
        compiled = []
        for pat in patterns:
            parts = pat.lower().split()
            if pat.startswith("-"):
                token = re.escape(pat.lower())
                regex = re.compile(rf"(?:^|[\s\"'(/|&]){token}(?=$|[\s\"'=:;)\]|&])")
            elif len(parts) > 1:
                first = re.escape(parts[0])
                if not parts[0].endswith((".exe", ".dll")) and not parts[0].startswith(("-", "/")):
                    first += r"(?:\.exe)?"
                rest = r"\s+".join(re.escape(part) for part in parts[1:])
                regex = re.compile(
                    rf"(?:^|[\s\"'\\/(\[.:,;|&]){first}[\"']?\s+{rest}(?=$|[\s\"'();.,:\]|&])"
                )
            else:
                token = re.escape(parts[0])
                if not parts[0].endswith((".exe", ".dll")) and "/" not in parts[0]:
                    token += r"(?:\.exe)?"
                if parts[0].endswith("/"):
                    regex = re.compile(rf"(?:^|[\s\"'\\/(\[.:,;|&<>]){token}")
                else:
                    regex = re.compile(
                        rf"(?:^|[\s\"'\\/(\[.:,;|&]){token}(?=$|[\s\"'();.,:\]|&])"
                    )
            compiled.append((pat, regex))
        return compiled

    @staticmethod
    def _extract_exec_name(cmd_str: str) -> str:
        if not isinstance(cmd_str, str):
            return ""
        s = cmd_str.strip()
        if not s:
            return ""
        if s[0] in ('"', "'"):
            q = s[0]
            end_q = s.find(q, 1)
            token = s[1:end_q].strip() if end_q > 1 else s[1:].strip()
        else:
            first_tok = s.split(None, 1)[0]
            if first_tok.lower().endswith(
                (".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".scr", ".com")
            ):
                token = first_tok
            else:
                m = re.match(
                    r'^((?:[A-Za-z]:\\|\\\\|%[^%]+%\\|\\systemroot\\|system32\\)[^/"\'*?<>|\r\n]+?\.exe)(?=\s|$)',
                    s,
                    re.IGNORECASE,
                )
                token = m.group(1).strip() if m else first_tok
        return os.path.basename(token).lower() if token else ""

    @staticmethod
    def _is_unc_path(path) -> bool:
        """Return True if path points to a network share (UNC/SMB/WebDAV) rather than a local drive."""
        if not isinstance(path, str) or not path.startswith("\\\\"):
            return False
        low = path.lower()
        if low.startswith("\\\\?\\unc\\"):
            return True
        if low.startswith(("\\\\?\\", "\\\\.\\")):
            return False
        return True

    @staticmethod
    def _extract_exec_path(cmd_str: str) -> str:
        """Extract normalized executable path from a service/command ImagePath string."""
        if not isinstance(cmd_str, str):
            return ""
        s = cmd_str.strip()
        if not s:
            return ""
        if s[0] in ('"', "'"):
            q = s[0]
            end_q = s.find(q, 1)
            token = s[1:end_q].strip() if end_q > 1 else s[1:].strip()
        else:
            first_tok = s.split(None, 1)[0]
            if first_tok.lower().endswith(
                (".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".scr", ".com")
            ):
                token = first_tok
            else:
                m = re.match(
                    r'^((?:[A-Za-z]:\\|\\\\|%[^%]+%\\|\\systemroot\\|system32\\)[^/"\'*?<>|\r\n]+?\.exe)(?=\s|$)',
                    s,
                    re.IGNORECASE,
                )
                token = m.group(1).strip() if m else first_tok
        if not token:
            return ""
        low = token.lower()
        win_root = os.environ.get("SystemRoot") or r"C:\Windows"
        if low.startswith("\\systemroot\\"):
            token = os.path.join(win_root, token[len("\\systemroot\\"):])
        elif low.startswith("\\??\\"):
            token = token[4:]
        elif low.startswith("system32\\"):
            token = os.path.join(win_root, token)
        token = os.path.expandvars(token)
        try:
            return os.path.normcase(os.path.normpath(token))
        except Exception:
            return os.path.normcase(token)

    @staticmethod
    def _levenshtein_distance(a: str, b: str) -> int:
        if a == b:
            return 0
        if abs(len(a) - len(b)) > 2:
            return 3
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            curr = [i] + [0] * len(b)
            row_min = i
            for j, cb in enumerate(b, 1):
                cost = 0 if ca == cb else 1
                val = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
                curr[j] = val
                if val < row_min:
                    row_min = val
            if row_min > 2:
                return 3
            prev = curr
        return prev[-1]

    def _find_typosquat_target(self, stem: str) -> str | None:
        if not stem or stem in self._TYPOSQUAT_EXCLUDE:
            return None
        targets = (
            self._WINDOWS_TYPOSQUAT_TARGETS
            if self.system == "Windows"
            else self._POSIX_TYPOSQUAT_TARGETS
        )
        suffix = ".exe" if self.system == "Windows" else ""
        for target in targets:
            max_dist = 1 if len(target) <= 6 else 2
            dist = self._levenshtein_distance(stem, target)
            if 1 <= dist <= max_dist:
                return f"{target}{suffix}"
        return None

    def _resolve_prefixes(self, prefixes):
        if self.system != "Windows":
            return [p.replace("\\", "/").rstrip("/") for p in prefixes]

        sysroot = os.environ.get("SystemRoot") or r"C:\Windows"
        pf = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files"
        pf86 = os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)"
        prog_data = os.environ.get("ProgramData") or r"C:\ProgramData"
        resolved = []
        for p in prefixes:
            pl = p.lower()
            if pl == "c:\\windows" or pl.startswith("c:\\windows\\"):
                p = sysroot + p[len("C:\\Windows"):]
            elif pl == "c:\\program files (x86)" or pl.startswith("c:\\program files (x86)\\"):
                p = pf86 + p[len("C:\\Program Files (x86)"):]
            elif pl == "c:\\program files" or pl.startswith("c:\\program files\\"):
                p = pf + p[len("C:\\Program Files"):]
            elif pl == "c:\\programdata" or pl.startswith("c:\\programdata\\"):
                p = prog_data + p[len("C:\\ProgramData"):]
            resolved.append(os.path.normcase(os.path.abspath(p)))
        return resolved

    def _path_matches_prefixes(self, normalized_path: str | None, prefixes) -> bool:
        if not normalized_path:
            return False
        if self.system != "Windows":
            p_norm = normalized_path.replace("\\", "/").rstrip("/")
            return any(
                p_norm == pref or p_norm.startswith(pref + "/")
                for pref in prefixes
            )
        for pref in prefixes:
            if normalized_path == pref:
                return True
            if pref.endswith(".exe"):
                continue
            try:
                if os.path.commonpath([normalized_path, pref]) == pref:
                    return True
            except ValueError:
                continue
        return False

    # --- Persistence preloaders (zero pywin32) ---

    def _preload_windows_persistence(self):
        run_execs: dict[str, list[str]] = {}
        runonce_execs = set()
        winlogon_execs = set()
        startup_execs = set()
        ifeo_execs = set()

        try:
            import winreg
        except ImportError:
            return run_execs, runonce_execs, winlogon_execs, startup_execs, ifeo_execs

        wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0)
        wow32 = getattr(winreg, "KEY_WOW64_32KEY", 0)

        def _enum_run_keys(hive_label, hive, subkey, access):
            try:
                with winreg.OpenKey(hive, subkey, 0, access) as key:
                    idx = 0
                    while True:
                        try:
                            val_name, val, _ = winreg.EnumValue(key, idx)
                            idx += 1
                            if isinstance(val, str):
                                exe = self._extract_exec_name(val)
                                if exe:
                                    label = (
                                        f"{hive_label}\\...\\Run\\{val_name}"
                                        if val_name
                                        else f"{hive_label}\\...\\Run"
                                    )
                                    bucket = run_execs.setdefault(exe, [])
                                    if label not in bucket:
                                        bucket.append(label)
                        except OSError:
                            break
            except OSError:
                pass

        def _enum_reg_values(hive, subkey, access, dest):
            try:
                with winreg.OpenKey(hive, subkey, 0, access) as key:
                    idx = 0
                    while True:
                        try:
                            _, val, _ = winreg.EnumValue(key, idx)
                            idx += 1
                            if isinstance(val, str):
                                exe = self._extract_exec_name(val)
                                if exe:
                                    dest.add(exe)
                        except OSError:
                            break
            except OSError:
                pass

        run_subkey = r"Software\Microsoft\Windows\CurrentVersion\Run"
        _enum_run_keys("HKCU", winreg.HKEY_CURRENT_USER, run_subkey, winreg.KEY_READ)
        _enum_run_keys("HKLM", winreg.HKEY_LOCAL_MACHINE, run_subkey, winreg.KEY_READ | wow64)
        _enum_run_keys("HKLM32", winreg.HKEY_LOCAL_MACHINE, run_subkey, winreg.KEY_READ | wow32)

        runonce_subkey = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
        _enum_reg_values(winreg.HKEY_CURRENT_USER, runonce_subkey, winreg.KEY_READ, runonce_execs)
        _enum_reg_values(winreg.HKEY_LOCAL_MACHINE, runonce_subkey, winreg.KEY_READ | wow64, runonce_execs)
        _enum_reg_values(winreg.HKEY_LOCAL_MACHINE, runonce_subkey, winreg.KEY_READ | wow32, runonce_execs)

        # Winlogon Shell / Userinit (Server Core uses cmd.exe as default Shell)
        on_server_core = is_server_core()
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                0,
                winreg.KEY_READ | wow64,
            ) as key:
                for vname in ("Shell", "Userinit"):
                    try:
                        val, _ = winreg.QueryValueEx(key, vname)
                        if isinstance(val, str):
                            allowed_defaults = (
                                self._WINLOGON_DEFAULTS | {"cmd.exe", "cmd"}
                                if (on_server_core and vname == "Shell")
                                else self._WINLOGON_DEFAULTS
                            )
                            for part in val.split(","):
                                exe = self._extract_exec_name(part)
                                if exe and exe not in allowed_defaults:
                                    winlogon_execs.add(exe)
                    except OSError:
                        continue
        except OSError:
            pass

        # IFEO Debugger
        ifeo_root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        for access in (winreg.KEY_READ | wow64, winreg.KEY_READ | wow32):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ifeo_root, 0, access) as root:
                    idx = 0
                    while True:
                        try:
                            sub = winreg.EnumKey(root, idx)
                            idx += 1
                        except OSError:
                            break
                        if sub.lower() == "yourimagefilenameherewithoutanyextension":
                            continue
                        try:
                            with winreg.OpenKey(root, sub, 0, access) as sk:
                                val, _ = winreg.QueryValueEx(sk, "Debugger")
                                if isinstance(val, str) and val.strip():
                                    exe = self._extract_exec_name(val)
                                    if exe:
                                        ifeo_execs.add(exe)
                        except OSError:
                            continue
            except OSError:
                continue

        # Startup folder direct executables (no COM .lnk parsing)
        for env_var, rel in (
            ("APPDATA", r"Microsoft\Windows\Start Menu\Programs\Startup"),
            ("ProgramData", r"Microsoft\Windows\Start Menu\Programs\StartUp"),
        ):
            base = os.environ.get(env_var)
            if not base:
                continue
            sdir = os.path.join(base, rel)
            if not os.path.isdir(sdir):
                continue
            try:
                for entry in os.listdir(sdir):
                    full = os.path.join(sdir, entry)
                    if os.path.isfile(full) and os.path.splitext(entry)[1].lower() in self._STARTUP_EXEC_EXTS:
                        startup_execs.add(entry.lower())
            except OSError:
                continue

        return run_execs, runonce_execs, winlogon_execs, startup_execs, ifeo_execs

    def _preload_windows_scheduled_tasks(self) -> dict[str, list[str]]:
        """Map scheduled-task executable names to their Task Scheduler URIs."""
        scheduled_execs: dict[str, list[str]] = {}
        res = run_command_result(
            ["schtasks.exe", "/query", "/xml", "ONE"],
            timeout=self.timeout,
        )
        if res is None or res[0] != 0 or not res[1]:
            return scheduled_execs
        xml_text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", res[1])
        try:
            root = ET.fromstring(xml_text)
            for task_elem in root.iter():
                if task_elem.tag.rsplit("}", 1)[-1] != "Task":
                    continue
                task_uri = ""
                for sub in task_elem.iter():
                    if sub.tag.rsplit("}", 1)[-1] == "URI" and sub.text and sub.text.strip():
                        task_uri = sub.text.strip()
                        break
                for sub in task_elem.iter():
                    if sub.tag.rsplit("}", 1)[-1] == "Command" and sub.text:
                        exe_name = self._extract_exec_name(sub.text)
                        if exe_name:
                            bucket = scheduled_execs.setdefault(exe_name, [])
                            if task_uri and task_uri not in bucket:
                                bucket.append(task_uri)
        except ET.ParseError:
            for task_m in re.finditer(
                r"<Task\b[^>]*>(.*?)</Task>",
                xml_text,
                re.IGNORECASE | re.DOTALL,
            ):
                block = task_m.group(1)
                uri_m = re.search(r"<URI\b[^>]*>(.*?)</URI>", block, re.IGNORECASE | re.DOTALL)
                task_uri = html.unescape(uri_m.group(1)).strip() if uri_m else ""
                for match in re.finditer(
                    r"<Command\b[^>]*>(.*?)</Command>",
                    block,
                    re.IGNORECASE | re.DOTALL,
                ):
                    exe_name = self._extract_exec_name(html.unescape(match.group(1)))
                    if exe_name:
                        bucket = scheduled_execs.setdefault(exe_name, [])
                        if task_uri and task_uri not in bucket:
                            bucket.append(task_uri)
        return scheduled_execs

    def _preload_posix_persistence(self):
        """Read-only persistence discovery for Linux (cron/autostart/systemd) and macOS (LaunchAgents)."""
        persisted = set()
        home = os.path.expanduser("~")

        if self.system == "Linux":
            # /etc/crontab and /etc/cron.d/*
            cron_files = ["/etc/crontab"] + glob.glob("/etc/cron.d/*")
            for cpath in cron_files:
                try:
                    with open(cpath, encoding="utf-8", errors="replace") as f:
                        for line in f:
                            line = line.split("#", 1)[0].strip()
                            parts = line.split()
                            if parts and parts[0].startswith("@") and len(parts) >= 3:
                                exe = self._extract_exec_name(" ".join(parts[2:]))
                                if exe:
                                    persisted.add(exe)
                            elif len(parts) >= 7:
                                exe = self._extract_exec_name(" ".join(parts[6:]))
                                if exe:
                                    persisted.add(exe)
                except OSError:
                    continue

            # System & user systemd services + desktop autostart
            systemd_targets = [("/etc/systemd/system/*.service", "execstart=")]
            if home and home != "~":
                systemd_targets.extend([
                    (os.path.join(home, ".config/autostart/*.desktop"), "exec="),
                    (os.path.join(home, ".config/systemd/user/*.service"), "execstart="),
                ])
            for pattern, key_prefix in systemd_targets:
                for fpath in glob.glob(pattern):
                    try:
                        with open(fpath, encoding="utf-8", errors="replace") as f:
                            for line in f:
                                if line.strip().lower().startswith(key_prefix):
                                    exe = self._extract_exec_name(line.split("=", 1)[1])
                                    if exe:
                                        persisted.add(exe)
                    except OSError:
                        continue

        elif self.system == "Darwin":
            plist_dirs = [
                "/Library/LaunchAgents",
                "/Library/LaunchDaemons",
            ]
            if home and home != "~":
                plist_dirs.append(os.path.join(home, "Library/LaunchAgents"))

            for pdir in plist_dirs:
                if not os.path.isdir(pdir):
                    continue
                for fpath in glob.glob(os.path.join(pdir, "*.plist")):
                    try:
                        with open(fpath, "rb") as f:
                            data = plistlib.load(f)
                        if not isinstance(data, dict):
                            continue
                        prog = data.get("Program")
                        if isinstance(prog, str):
                            exe = self._extract_exec_name(prog)
                            if exe:
                                persisted.add(exe)
                        args = data.get("ProgramArguments")
                        if isinstance(args, list) and args and isinstance(args[0], str):
                            exe = self._extract_exec_name(args[0])
                            if exe:
                                persisted.add(exe)
                    except Exception:
                        continue

        return persisted

    # --- OS-specific file / token / signature / v2.5.0 behavioral helpers ---

    @classmethod
    def _get_win_k32_apis(cls):
        """Return cached System32-pinned kernel32 file/memory APIs."""
        if cls._win_k32_apis is None:
            import ctypes
            from ctypes import wintypes

            k32 = ctypes.WinDLL(_system_exe("kernel32.dll"), use_last_error=True)
            get_attrs = k32.GetFileAttributesW
            get_attrs.argtypes = [wintypes.LPCWSTR]
            get_attrs.restype = wintypes.DWORD

            get_drive = k32.GetDriveTypeW
            get_drive.argtypes = [wintypes.LPCWSTR]
            get_drive.restype = wintypes.UINT

            cls._win_k32_apis = (k32, get_attrs, get_drive)
        return cls._win_k32_apis

    @classmethod
    def _get_win_ver_apis(cls):
        """Return cached System32-pinned version.dll APIs (pure ctypes, zero pywin32)."""
        if cls._win_ver_apis is None:
            import ctypes
            from ctypes import wintypes

            ver = ctypes.WinDLL(_system_exe("version.dll"), use_last_error=True)
            get_size = ver.GetFileVersionInfoSizeW
            get_size.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
            get_size.restype = wintypes.DWORD

            get_info = ver.GetFileVersionInfoW
            get_info.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
            get_info.restype = wintypes.BOOL

            query_val = ver.VerQueryValueW
            query_val.argtypes = [
                ctypes.c_void_p,
                wintypes.LPCWSTR,
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(wintypes.UINT),
            ]
            query_val.restype = wintypes.BOOL

            cls._win_ver_apis = (get_size, get_info, query_val)
        return cls._win_ver_apis

    @classmethod
    def _get_pe_original_names(cls, path: str, cache: dict) -> tuple[str, ...]:
        """Read PE VersionInfo OriginalFilename/InternalName via pure ctypes version.dll."""
        key = os.path.normcase(path)
        if key in cache:
            return cache[key]
        names: list[str] = []
        if os.name == "nt" and path and os.path.isfile(path):
            try:
                import ctypes
                from ctypes import wintypes

                get_size, get_info, query_val = cls._get_win_ver_apis()
                dummy = wintypes.DWORD(0)
                size = int(get_size(path, ctypes.byref(dummy)))
                if 0 < size <= 4_194_304:
                    buf = ctypes.create_string_buffer(size)
                    if get_info(path, 0, size, buf):
                        lang_pairs = []
                        val_ptr = ctypes.c_void_p()
                        val_len = wintypes.UINT(0)
                        if (
                            query_val(
                                buf,
                                r"\VarFileInfo\Translation",
                                ctypes.byref(val_ptr),
                                ctypes.byref(val_len),
                            )
                            and val_ptr.value
                            and val_len.value >= 4
                        ):
                            raw_t = ctypes.string_at(val_ptr.value, min(int(val_len.value), 16))
                            for off in range(0, len(raw_t) - 3, 4):
                                lang = int.from_bytes(raw_t[off:off + 2], "little")
                                cp = int.from_bytes(raw_t[off + 2:off + 4], "little")
                                pair = (lang, cp)
                                if pair not in lang_pairs:
                                    lang_pairs.append(pair)
                        for fallback_pair in ((0x0409, 0x04B0), (0x0409, 0x04E4)):
                            if fallback_pair not in lang_pairs:
                                lang_pairs.append(fallback_pair)

                        seen_names = set()
                        for lang, cp in lang_pairs:
                            for field in ("OriginalFilename", "InternalName"):
                                vp = ctypes.c_void_p()
                                vl = wintypes.UINT(0)
                                sub = rf"\StringFileInfo\{lang:04X}{cp:04X}\{field}"
                                if query_val(buf, sub, ctypes.byref(vp), ctypes.byref(vl)) and vp.value and vl.value > 0:
                                    val = ctypes.wstring_at(vp.value)
                                    cleaned = os.path.basename(val.strip()).lower()
                                    if not cleaned:
                                        continue
                                    if cleaned.endswith(".exe.mui"):
                                        cleaned = cleaned[:-4]
                                    if cleaned.endswith((".dll", ".mui", ".sys")):
                                        continue
                                    if not cleaned.endswith(".exe"):
                                        cleaned += ".exe"
                                    if cleaned not in seen_names:
                                        seen_names.add(cleaned)
                                        names.append(cleaned)
            except Exception:
                names = []
        cache[key] = tuple(names)
        return cache[key]

    @classmethod
    def _get_win_token_apis(cls):
        """Return cached private System32-pinned Win32 token APIs for read-only inspection."""
        if cls._win_token_apis is None:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL(_system_exe("kernel32.dll"), use_last_error=True)
            advapi32 = ctypes.WinDLL(_system_exe("advapi32.dll"), use_last_error=True)

            open_proc = kernel32.OpenProcess
            open_proc.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            open_proc.restype = wintypes.HANDLE

            close_handle = kernel32.CloseHandle
            close_handle.argtypes = [wintypes.HANDLE]
            close_handle.restype = wintypes.BOOL

            local_free = kernel32.LocalFree
            local_free.argtypes = [wintypes.HLOCAL]
            local_free.restype = wintypes.HLOCAL

            pid_to_session = kernel32.ProcessIdToSessionId
            pid_to_session.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
            pid_to_session.restype = wintypes.BOOL

            open_tok = advapi32.OpenProcessToken
            open_tok.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
            open_tok.restype = wintypes.BOOL

            get_tok_info = advapi32.GetTokenInformation
            get_tok_info.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
            ]
            get_tok_info.restype = wintypes.BOOL

            sid_to_str = advapi32.ConvertSidToStringSidW
            sid_to_str.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
            sid_to_str.restype = wintypes.BOOL

            class _LUID(ctypes.Structure):
                _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

            lookup_priv = advapi32.LookupPrivilegeValueW
            lookup_priv.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(_LUID)]
            lookup_priv.restype = wintypes.BOOL

            dbg_luid = _LUID()
            if lookup_priv(None, "SeDebugPrivilege", ctypes.byref(dbg_luid)):
                cls._se_debug_luid = (int(dbg_luid.LowPart), int(dbg_luid.HighPart))
            else:
                cls._se_debug_luid = None

            cls._win_token_apis = (
                open_proc,
                close_handle,
                local_free,
                open_tok,
                get_tok_info,
                sid_to_str,
                pid_to_session,
            )
        return cls._win_token_apis

    @classmethod
    def _get_process_session_id(cls, pid: int) -> int | None:
        if os.name != "nt":
            return None
        try:
            import ctypes
            from ctypes import wintypes

            _, _, _, _, _, _, pid_to_session = cls._get_win_token_apis()
            sess = wintypes.DWORD(0)
            if pid_to_session(int(pid), ctypes.byref(sess)):
                return int(sess.value)
        except Exception:
            pass
        return None

    @classmethod
    def _inspect_process_token(cls, pid: int) -> tuple[bool | None, bool]:
        """Read-only token check returning (is_system_sid_or_None, has_se_debug_enabled)."""
        if os.name != "nt":
            return None, False
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        TOKEN_QUERY = 0x0008
        TOKEN_USER = 1
        TOKEN_PRIVILEGES = 3
        SE_PRIVILEGE_ENABLED = 0x00000002

        is_system = None
        has_se_debug = False
        try:
            import ctypes
            from ctypes import wintypes

            open_proc, close_handle, local_free, open_tok, get_tok_info, sid_to_str, _ = cls._get_win_token_apis()
            h_proc = open_proc(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not h_proc:
                return None, False
            try:
                h_tok = wintypes.HANDLE()
                if not open_tok(h_proc, TOKEN_QUERY, ctypes.byref(h_tok)):
                    return None, False
                try:
                    needed = wintypes.DWORD(0)
                    get_tok_info(h_tok, TOKEN_USER, None, 0, ctypes.byref(needed))
                    if needed.value > 0:
                        buf = ctypes.create_string_buffer(needed.value)
                        if get_tok_info(h_tok, TOKEN_USER, buf, needed.value, ctypes.byref(needed)):
                            sid_ptr = ctypes.c_void_p.from_buffer(buf).value
                            if sid_ptr:
                                str_ptr = wintypes.LPWSTR()
                                if sid_to_str(sid_ptr, ctypes.byref(str_ptr)) and str_ptr.value:
                                    try:
                                        is_system = str_ptr.value == "S-1-5-18"
                                    finally:
                                        local_free(str_ptr)

                    if cls._se_debug_luid is not None:
                        dbg_low, dbg_high = cls._se_debug_luid
                        needed_p = wintypes.DWORD(0)
                        get_tok_info(h_tok, TOKEN_PRIVILEGES, None, 0, ctypes.byref(needed_p))
                        if needed_p.value >= 4:
                            pbuf = ctypes.create_string_buffer(needed_p.value)
                            if get_tok_info(h_tok, TOKEN_PRIVILEGES, pbuf, needed_p.value, ctypes.byref(needed_p)):
                                raw_p = pbuf.raw
                                count = int.from_bytes(raw_p[0:4], "little", signed=False)
                                max_items = min(count, (len(raw_p) - 4) // 12)
                                for idx in range(max_items):
                                    off = 4 + idx * 12
                                    low_p = int.from_bytes(raw_p[off:off + 4], "little", signed=False)
                                    high_p = int.from_bytes(raw_p[off + 4:off + 8], "little", signed=True)
                                    attrs = int.from_bytes(raw_p[off + 8:off + 12], "little", signed=False)
                                    if low_p == dbg_low and high_p == dbg_high and (attrs & SE_PRIVILEGE_ENABLED):
                                        has_se_debug = True
                                        break
                finally:
                    close_handle(h_tok)
            finally:
                close_handle(h_proc)
        except Exception:
            return None, False
        return is_system, has_se_debug

    @classmethod
    def _is_verified_kernel_minimal(cls, proc, pname: str, path: str | None, raw_cmdline: str) -> bool:
        """Verify built-in Windows kernel minimal/pico processes using 7 layered checks."""
        if path or raw_cmdline:
            return False
        if proc.pid in cls._SPECIAL_SYSTEM_PIDS:
            return True
        if proc.info.get("ppid") != 4:
            return False
        if pname and pname not in cls._KERNEL_MINIMAL_NAMES:
            return False
        sess_id = cls._get_process_session_id(proc.pid)
        if sess_id is not None and sess_id != 0:
            return False
        is_sys, _ = cls._inspect_process_token(proc.pid)
        if is_sys is False:
            return False
        try:
            for mod in proc.memory_maps():
                mpath = getattr(mod, "path", None)
                if isinstance(mpath, str) and mpath.lower().endswith(".dll"):
                    return False
        except Exception:
            pass
        return True

    def _preload_windows_service_persistence(self):
        """Preload Win32 services from registry and Event ID 7045 (24h)."""
        reg_by_path: dict[str, list[str]] = {}
        reg_by_name: dict[str, list[str]] = {}
        recent_by_path: dict[str, list[str]] = {}
        recent_by_name: dict[str, list[str]] = {}

        try:
            import winreg

            access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services",
                0,
                access,
            ) as root_key:
                i = 0
                while True:
                    try:
                        svc_name = winreg.EnumKey(root_key, i)
                        i += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root_key, svc_name, 0, access) as sk:
                            svc_type, _ = winreg.QueryValueEx(sk, "Type")
                            if not isinstance(svc_type, int) or not (svc_type & 0x30):
                                continue
                            img_path, _ = winreg.QueryValueEx(sk, "ImagePath")
                            if not isinstance(img_path, str) or not img_path.strip():
                                continue
                            norm_exe = self._extract_exec_path(img_path)
                            exe_name = self._extract_exec_name(img_path)
                            if norm_exe:
                                reg_by_path.setdefault(norm_exe, []).append(svc_name)
                            if exe_name and exe_name != "svchost.exe":
                                reg_by_name.setdefault(exe_name, []).append(svc_name)
                    except OSError:
                        continue
        except (ImportError, OSError):
            pass

        try:
            res = run_command_result(
                [
                    "wevtutil.exe",
                    "qe",
                    "System",
                    "/q:*[System[(EventID=7045) and TimeCreated[timediff(@SystemTime) <= 86400000]]]",
                    "/f:xml",
                    "/rd:true",
                    "/c:200",
                ],
                timeout=min(self.timeout, 10.0),
            )
            if res is not None and res[0] == 0 and res[1] and res[1].strip():
                try:
                    root_xml = ET.fromstring(f"<Events>{res[1]}</Events>")
                    for ev in root_xml.findall(".//{*}Event"):
                        svc_name = ""
                        img_path = ""
                        for data_el in ev.findall(".//{*}EventData/{*}Data"):
                            dname = (data_el.attrib.get("Name") or "").strip()
                            dval = (data_el.text or "").strip()
                            if dname == "ServiceName":
                                svc_name = dval
                            elif dname == "ImagePath":
                                img_path = dval
                        if img_path:
                            norm_exe = self._extract_exec_path(img_path)
                            exe_name = self._extract_exec_name(img_path)
                            label = svc_name or exe_name or "Unknown"
                            if norm_exe:
                                recent_by_path.setdefault(norm_exe, []).append(label)
                            if exe_name and exe_name != "svchost.exe":
                                recent_by_name.setdefault(exe_name, []).append(label)
                except ET.ParseError:
                    pass
        except Exception:
            pass

        return reg_by_path, reg_by_name, recent_by_path, recent_by_name

    @staticmethod
    def _preload_windows_defender_exclusions():
        """Read-only preload of Windows Defender Path/Process exclusions."""
        excluded_paths = set()
        excluded_procs = set()
        try:
            import winreg

            access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
            for reg_path, kind in (
                (r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", "path"),
                (r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes", "proc"),
                (r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths", "path"),
                (r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes", "proc"),
            ):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path, 0, access) as key:
                        i = 0
                        while True:
                            try:
                                val_name, _, _ = winreg.EnumValue(key, i)
                                i += 1
                            except OSError:
                                break
                            if not isinstance(val_name, str) or not val_name.strip():
                                continue
                            cleaned = os.path.expandvars(val_name.strip())
                            if kind == "path":
                                if "*" in cleaned or "?" in cleaned:
                                    continue
                                try:
                                    norm_p = os.path.normcase(os.path.normpath(cleaned))
                                except Exception:
                                    continue
                                parts = [p for p in norm_p.replace("/", "\\").split("\\") if p]
                                if len(parts) < 3:
                                    continue
                                excluded_paths.add(norm_p)
                            else:
                                base = os.path.basename(cleaned).lower()
                                if base and "*" not in base and "?" not in base:
                                    excluded_procs.add(base)
                except OSError:
                    continue
        except ImportError:
            pass
        return excluded_paths, excluded_procs

    @classmethod
    def _dir_has_sideload_target(cls, proc_path: str | None, dir_cache: dict) -> bool:
        if not proc_path:
            return False
        try:
            proc_dir = os.path.normcase(os.path.dirname(os.path.abspath(proc_path)))
        except OSError:
            return False
        if not proc_dir:
            return False
        if proc_dir in dir_cache:
            return dir_cache[proc_dir]
        found = False
        try:
            with os.scandir(proc_dir) as entries:
                for entry in entries:
                    if entry.name.lower() in cls._SIDELOAD_TARGET_DLLS:
                        found = True
                        break
        except OSError:
            found = False
        dir_cache[proc_dir] = found
        return found

    @classmethod
    def _find_sideloaded_dlls(cls, proc, proc_path: str, dll_sig_cache: dict) -> list[str]:
        """Detect unsigned/invalidly-signed System32-named DLLs loaded from a signed process's own folder."""
        flagged = []
        try:
            proc_dir = os.path.normcase(os.path.dirname(os.path.abspath(proc_path)))
            if not proc_dir:
                return flagged
            seen_dlls = set()
            for mod in proc.memory_maps():
                mpath = getattr(mod, "path", None)
                if not mpath:
                    continue
                m_base = os.path.basename(mpath).lower()
                if m_base not in cls._SIDELOAD_TARGET_DLLS:
                    continue
                m_norm = os.path.normcase(os.path.abspath(mpath))
                if m_norm in seen_dlls:
                    continue
                seen_dlls.add(m_norm)
                if os.path.normcase(os.path.dirname(m_norm)) != proc_dir:
                    continue
                path_key = os.path.normcase(os.path.realpath(mpath))
                if path_key in dll_sig_cache:
                    dll_sig = dll_sig_cache[path_key]
                else:
                    try:
                        sig_info = verify_authenticode_native(mpath)
                        dll_sig = sig_info.get("status") or "Unknown"
                    except Exception:
                        dll_sig = "Unknown"
                    dll_sig_cache[path_key] = dll_sig
                if dll_sig in ("NotSigned", "HashMismatch", "NotTrusted"):
                    flagged.append(m_base)
        except Exception:
            pass
        return flagged

    @classmethod
    def _inspect_cmdline_obfuscation(cls, raw_cmdline: str, is_shell_or_lolbin: bool, compiled_cmd_patterns):
        """Decode PowerShell -EncodedCommand payloads and detect cmd/PS escape obfuscation."""
        decoded_hits = []
        has_escape_obf = False
        if not raw_cmdline:
            return decoded_hits, has_escape_obf

        m = cls._PS_ENCODED_RE.search(raw_cmdline)
        if m:
            b64_token = m.group(1)[:8192]
            pad = (-len(b64_token)) % 4
            try:
                raw_bytes = base64.b64decode(b64_token + ("=" * pad), validate=True)
                candidates = []
                looks_utf16le = (
                    len(raw_bytes) >= 2
                    and len(raw_bytes) % 2 == 0
                    and raw_bytes[1::2].count(0) >= max(1, len(raw_bytes) // 4)
                )
                decode_order = ("utf-16le", "utf-8") if looks_utf16le else ("utf-8", "utf-16le")
                for enc in decode_order:
                    if enc == "utf-16le" and (len(raw_bytes) < 2 or len(raw_bytes) % 2 != 0):
                        continue
                    try:
                        cand = raw_bytes.decode(enc, errors="strict")
                        printable = sum(1 for ch in cand if ch.isprintable() or ch in "\r\n\t")
                        if cand and (printable / len(cand)) >= 0.85:
                            candidates.append(cand)
                            if enc == decode_order[0]:
                                break
                    except UnicodeDecodeError:
                        continue
                if candidates:
                    dec_low = candidates[0].lower()
                    decoded_hits = [
                        pat for pat, regex in compiled_cmd_patterns if regex.search(dec_low)
                    ]
            except Exception:
                pass

        if is_shell_or_lolbin and len(raw_cmdline) >= 25:
            if (
                len(cls._CARET_SPLIT_RE.findall(raw_cmdline)) >= 3
                or len(cls._BACKTICK_SPLIT_RE.findall(raw_cmdline)) >= 3
            ):
                has_escape_obf = True

        return decoded_hits, has_escape_obf

    @classmethod
    def _check_private_exec_memory(cls, pid: int, system_name: str) -> list[str]:
        """Read-only scan for private executable memory regions (Windows VirtualQueryEx / Linux /proc/maps)."""
        if system_name == "Linux":
            hits = []
            try:
                with open(f"/proc/{int(pid)}/maps", encoding="utf-8", errors="replace") as f:
                    for idx, line in enumerate(f):
                        if idx >= 4096:
                            break
                        parts = line.split()
                        if len(parts) == 5 and "rwxp" in parts[1]:
                            hits.append(f"Anonymous RWX region: {parts[0]}")
                            if len(hits) >= 5:
                                break
            except OSError:
                pass
            return hits

        if system_name != "Windows" or os.name != "nt":
            return []

        try:
            import ctypes
            from ctypes import wintypes

            PROCESS_QUERY_INFORMATION = 0x0400
            MEM_COMMIT = 0x1000
            MEM_PRIVATE = 0x20000
            PAGE_GUARD = 0x100
            PAGE_PROTECTION_MASK = 0xFF
            exec_prots = {0x10, 0x20, 0x40, 0x80}

            is_64bit = ctypes.sizeof(ctypes.c_void_p) == 8

            class _MBI(ctypes.Structure):
                _fields_ = (
                    [
                        ("BaseAddress", ctypes.c_void_p),
                        ("AllocationBase", ctypes.c_void_p),
                        ("AllocationProtect", wintypes.DWORD),
                    ]
                    + ([("PartitionId", wintypes.WORD)] if is_64bit else [])
                    + [
                        ("RegionSize", ctypes.c_size_t),
                        ("State", wintypes.DWORD),
                        ("Protect", wintypes.DWORD),
                        ("Type", wintypes.DWORD),
                    ]
                )

            k32, _, _ = cls._get_win_k32_apis()
            open_proc = k32.OpenProcess
            open_proc.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            open_proc.restype = wintypes.HANDLE
            vq_ex = k32.VirtualQueryEx
            vq_ex.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(_MBI), ctypes.c_size_t]
            vq_ex.restype = ctypes.c_size_t
            close_handle = k32.CloseHandle
            close_handle.argtypes = [wintypes.HANDLE]
            close_handle.restype = wintypes.BOOL

            handle = open_proc(PROCESS_QUERY_INFORMATION, False, int(pid))
            if not handle:
                return []

            findings = []
            address = 0
            try:
                for _ in range(4096):
                    mbi = _MBI()
                    if not vq_ex(handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                        break
                    prot = mbi.Protect & PAGE_PROTECTION_MASK
                    if (
                        mbi.State == MEM_COMMIT
                        and mbi.Type == MEM_PRIVATE
                        and prot in exec_prots
                        and not (mbi.Protect & PAGE_GUARD)
                    ):
                        findings.append(f"0x{address:X} ({mbi.RegionSize}B)")
                        if len(findings) >= 5:
                            break
                    if not mbi.RegionSize:
                        break
                    nxt = address + mbi.RegionSize
                    if nxt <= address:
                        break
                    address = nxt
            finally:
                close_handle(handle)
            return findings
        except Exception:
            return []

    @classmethod
    def _windows_file_attrs_and_drive(cls, path: str, drive_cache: dict):
        """Return (is_hidden_or_system, is_removable, drive_letter, is_cloud_placeholder)."""
        hidden_or_sys = False
        is_removable = False
        drive_letter = ""
        is_cloud = False

        try:
            _, get_attrs, get_drive = cls._get_win_k32_apis()
            attrs = int(get_attrs(path))
            if attrs != 0xFFFFFFFF:
                hidden_or_sys = bool(attrs & (0x2 | 0x4))
                is_cloud = bool(attrs & (0x1000 | 0x00040000 | 0x00400000))

            drive, _ = os.path.splitdrive(path)
            if len(drive) == 2 and drive[1] == ":":
                drive_letter = drive.upper()
                if drive_letter not in drive_cache:
                    drive_cache[drive_letter] = int(get_drive(drive_letter + "\\")) == 2
                is_removable = drive_cache[drive_letter]
        except (ImportError, AttributeError, OSError):
            pass

        return hidden_or_sys, is_removable, drive_letter, is_cloud

    @staticmethod
    def _windows_motw_zone(path: str) -> str | None:
        try:
            with open(f"{path}:Zone.Identifier", encoding="utf-8", errors="ignore") as f:
                content = f.read(4096)
            m = SuspiciousProcessesAudit._MOTW_ZONE_RE.search(content)
            return m.group(1) if m else None
        except OSError:
            return None

    @staticmethod
    def _macos_has_quarantine(path: str) -> bool:
        """Check whether a macOS binary carries com.apple.quarantine extended attribute."""
        getxattr = getattr(os, "getxattr", None)
        if callable(getxattr):
            try:
                return bool(getxattr(path, "com.apple.quarantine"))
            except OSError:
                return False
        if shutil.which("xattr"):
            res = run_command_result(
                ["xattr", "-p", "com.apple.quarantine", path],
                timeout=2.0,
            )
            if res is not None and res[0] == 0 and bool((res[1] or "").strip()):
                return True
        return False

    def _is_process_elevated(self, proc) -> bool | None:
        if self.system == "Windows":
            try:
                import ctypes
                from ctypes import wintypes

                PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
                TOKEN_QUERY = 0x0008
                TokenElevation = 20

                class TOKEN_ELEVATION(ctypes.Structure):
                    _fields_ = [("TokenIsElevated", wintypes.DWORD)]

                open_proc, close_handle, _, open_tok, get_tok_info, _, _ = self._get_win_token_apis()
                hproc = open_proc(PROCESS_QUERY_LIMITED_INFORMATION, False, proc.pid)
                if not hproc:
                    return None
                try:
                    htok = wintypes.HANDLE()
                    if not open_tok(hproc, TOKEN_QUERY, ctypes.byref(htok)):
                        return None
                    try:
                        elev = TOKEN_ELEVATION()
                        ret_len = wintypes.DWORD(0)
                        if get_tok_info(
                            htok, TokenElevation, ctypes.byref(elev), ctypes.sizeof(elev), ctypes.byref(ret_len)
                        ):
                            return bool(elev.TokenIsElevated)
                    finally:
                        close_handle(htok)
                finally:
                    close_handle(hproc)
            except (ImportError, AttributeError, OSError):
                return None
            return None

        try:
            uids = proc.uids()
            return uids.effective == 0 if uids else None
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError, OSError):
            return None

    def _batch_verify_signatures(self, paths: list[str]) -> dict[str, tuple[str, str]]:
        """Verify signatures for candidate binaries in one batched call on Windows/macOS."""
        unique_paths = list(dict.fromkeys(p for p in paths if p))[: self.max_candidates]
        results: dict[str, tuple[str, str]] = {}
        if not unique_paths:
            return results

        if self.system == "Windows":
            for p in unique_paths:
                sig_info = verify_authenticode_native(p)
                results[os.path.normcase(p)] = (
                    str(sig_info.get("status") or "Unknown"),
                    str(sig_info.get("signer") or "").strip(),
                )
            return results

        if self.system == "Darwin" and shutil.which("codesign"):
            for p in unique_paths:
                res = run_command_result(["codesign", "--verify", "--strict", p], timeout=3.0)
                if res is None:
                    results[p] = ("Unknown", "")
                elif res[0] == 0:
                    results[p] = ("Valid", "")
                else:
                    results[p] = ("NotSigned", "")
            return results

        return results

    @staticmethod
    def _file_entropy(path: str) -> float | None:
        try:
            with open(path, "rb") as f:
                data = f.read(1024 * 1024)
            if not data:
                return None
            freq = [0] * 256
            for b in data:
                freq[b] += 1
            length = len(data)
            entropy = 0.0
            for count in freq:
                if count:
                    prob = count / length
                    entropy -= prob * math.log2(prob)
            return entropy
        except OSError:
            return None

    def _module_anomalies(self, proc, suspicious_locations) -> list[str]:
        flagged = []
        try:
            for mmap in proc.memory_maps():
                mpath = getattr(mmap, "path", "") or ""
                if not mpath:
                    continue
                low = os.path.normcase(mpath).lower()
                if not low.endswith((".dll", ".so", ".dylib")):
                    continue
                if any(loc in low for loc in suspicious_locations):
                    name = os.path.basename(mpath)
                    if name not in flagged:
                        flagged.append(name)
                    if len(flagged) >= 3:
                        break
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError, OSError):
            pass
        return flagged

    # --- Main two-pass scanner ---

    def check_suspicious_processes(self):
        """Scan running processes using a fast two-pass cross-platform pipeline."""
        self_pid = os.getpid()
        limitations = []

        is_win = self.system == "Windows"
        cmd_patterns = self._compile_cmd_patterns(
            self._WINDOWS_CMD_PATTERNS if is_win else self._POSIX_CMD_PATTERNS
        )
        suspicious_parents = (
            self._WINDOWS_SUSPICIOUS_PARENTS if is_win else self._POSIX_SUSPICIOUS_PARENTS
        )
        system_prefixes = self._resolve_prefixes(
            self._WINDOWS_SYSTEM_PREFIXES if is_win else self._POSIX_SYSTEM_PREFIXES
        )
        app_prefixes = self._resolve_prefixes(
            self._WINDOWS_APP_PREFIXES if is_win else self._POSIX_APP_PREFIXES
        )
        suspicious_locations = (
            self._WINDOWS_SUSPICIOUS_LOCATIONS if is_win else self._POSIX_SUSPICIOUS_LOCATIONS
        )
        known_system = (
            self._WINDOWS_KNOWN_SYSTEM if is_win else self._POSIX_KNOWN_SYSTEM
        )
        lolbins = self._WINDOWS_LOLBINS if is_win else self._POSIX_LOLBINS

        # Network connections snapshot (single call)
        conns_by_pid: dict[int, list] = {}
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.pid is not None:
                    conns_by_pid.setdefault(c.pid, []).append(c)
        except (psutil.AccessDenied, PermissionError, OSError):
            limitations.append(
                "Network connection attribution was partially unavailable; "
                "elevated privileges may be required."
            )

        # Persistence preloading
        if is_win:
            run_execs, runonce_execs, winlogon_execs, startup_execs, ifeo_execs = (
                self._preload_windows_persistence()
            )
            scheduled_execs = self._preload_windows_scheduled_tasks()
            (
                svc_reg_path,
                svc_reg_name,
                svc_recent_path,
                svc_recent_name,
            ) = self._preload_windows_service_persistence()
            def_excl_paths, def_excl_procs = self._preload_windows_defender_exclusions()
            posix_persisted = set()
        else:
            run_execs = {}
            runonce_execs = winlogon_execs = startup_execs = ifeo_execs = set()
            scheduled_execs = {}
            svc_reg_path = svc_reg_name = svc_recent_path = svc_recent_name = {}
            def_excl_paths = def_excl_procs = set()
            posix_persisted = self._preload_posix_persistence()

        bare_lolbin_tokens = {self._strip_extension(lb) for lb in lolbins} | set(lolbins)
        scan_now = time.time()
        try:
            boot_grace = (scan_now - psutil.boot_time()) < 180
        except Exception:
            boot_grace = False

        drive_cache: dict[str, bool] = {}
        pe_name_cache: dict[str, tuple[str, ...]] = {}
        dir_sideload_cache: dict[str, bool] = {}
        dll_sig_cache: dict[str, str] = {}
        total_scanned = 0
        access_denied_count = 0
        candidates = []

        # --- Pass 1: Fast in-memory heuristics across all processes ---
        for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline"]):
            try:
                pid = proc.pid
                if pid == self_pid:
                    continue

                pname = (proc.info.get("name") or "").lower()
                if not pname:
                    continue
                pname_stem = self._strip_extension(pname)
                cmd_list = proc.info.get("cmdline") or []
                raw_cmdline = " ".join(cmd_list)
                cmdline = raw_cmdline.lower()
                args_cmdline = " ".join(cmd_list[1:]).lower() if len(cmd_list) > 1 else ""

                path = None
                deleted_binary = False
                try:
                    raw_exe = proc.exe()
                    if raw_exe:
                        if not is_win and raw_exe.endswith(" (deleted)"):
                            deleted_binary = True
                            path = raw_exe[: -len(" (deleted)")]
                        else:
                            path = raw_exe
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    access_denied_count += 1

                total_scanned += 1
                if is_win and self._is_verified_kernel_minimal(proc, pname, path, raw_cmdline):
                    continue

                norm_path = (
                    (os.path.normcase(os.path.abspath(path)) if is_win else path.replace("\\", "/"))
                    if path
                    else None
                )
                is_system_path = self._path_matches_prefixes(norm_path, system_prefixes)
                is_app_path = self._path_matches_prefixes(norm_path, app_prefixes)

                risk = 0
                reasons: list[str] = []
                p_conns = conns_by_pid.get(pid, [])

                # 1. System process impersonation
                if pname in known_system and path and not is_system_path:
                    risk += 20
                    reasons.append("Fake system process")

                # 2. Suspicious remote port
                for c in p_conns:
                    if c.status == psutil.CONN_ESTABLISHED and c.raddr:
                        if c.raddr.port in self._SUSPICIOUS_REMOTE_PORTS:
                            risk += 20
                            reasons.append(f"Suspicious remote port ({c.raddr.port})")
                            break

                # 3. Suspicious command-line patterns (match bare LOLBin names in args only)
                matched_cmds = []
                for pat, rx in cmd_patterns:
                    pat_low = pat.lower()
                    target_cmd = (
                        args_cmdline
                        if (" " not in pat_low and not pat_low.startswith("-") and pat_low in bare_lolbin_tokens)
                        else cmdline
                    )
                    if target_cmd and rx.search(target_cmd):
                        matched_cmds.append(pat)
                if matched_cmds:
                    risk += 20
                    cmd_preview = self._format_cmdline_preview(raw_cmdline)
                    pat_text = ", ".join(matched_cmds[:3])
                    reasons.append(
                        f"Suspicious cmdline ({pat_text}): {cmd_preview}"
                        if cmd_preview
                        else f"Suspicious cmdline ({pat_text})"
                    )

                # 3b. Base64 -EncodedCommand decoding & escape obfuscation (cross-platform)
                is_shell_or_lolbin = (
                    pname in lolbins
                    or pname_stem in ("powershell", "pwsh", "cmd", "bash", "sh", "zsh")
                )
                decoded_hits, has_escape_obf = self._inspect_cmdline_obfuscation(
                    raw_cmdline, is_shell_or_lolbin, cmd_patterns
                )
                if decoded_hits:
                    risk += 20
                    reasons.append(
                        f"Decoded Base64 cmdline ({', '.join(decoded_hits[:3])})"
                    )
                if has_escape_obf:
                    risk += 20
                    reasons.append("Obfuscated command line (escape characters)")

                # 4. Parent process anomalies
                parent_info = None
                try:
                    parent = proc.parent()
                    if parent:
                        parent_name = (parent.name() or "").lower()
                        if parent_name:
                            parent_pid = getattr(parent, "pid", None)
                            parent_info = (
                                f"{parent_name} [PID {parent_pid}]"
                                if parent_pid is not None
                                else parent_name
                            )
                        bad_parents = suspicious_parents.get(pname, ())
                        if (
                            parent_name in bad_parents
                            or self._strip_extension(parent_name) in bad_parents
                        ):
                            risk += 20
                            reasons.append(f"Odd parent: {parent_name}")

                        if is_win:
                            expected = self._WINDOWS_CORE_PARENT_RULES.get(pname)
                            if expected and parent_name and parent_name not in expected:
                                try:
                                    if parent.create_time() <= proc.create_time() + 1.0:
                                        risk += 20
                                        reasons.append(f"Unexpected system parent: {parent_name}")
                                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                                    pass
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    pass

                # 5. Persistence correlation
                if is_win:
                    if pname in scheduled_execs or pname_stem in scheduled_execs:
                        risk += 10
                        task_uris = (
                            (scheduled_execs.get(pname) or scheduled_execs.get(pname_stem) or [])
                            if isinstance(scheduled_execs, dict)
                            else []
                        )
                        if task_uris:
                            shown_tasks = ", ".join(task_uris[:2])
                            if len(task_uris) > 2:
                                shown_tasks += f", +{len(task_uris) - 2} more"
                            reasons.append(f"Found in scheduled tasks ({shown_tasks})")
                        else:
                            reasons.append("Found in scheduled tasks")
                    if pname in run_execs or pname_stem in run_execs:
                        risk += 10
                        run_labels = (
                            (run_execs.get(pname) or run_execs.get(pname_stem) or [])
                            if isinstance(run_execs, dict)
                            else []
                        )
                        if run_labels:
                            shown_runs = ", ".join(run_labels[:2])
                            if len(run_labels) > 2:
                                shown_runs += f", +{len(run_labels) - 2} more"
                            reasons.append(f"Found in registry Run keys ({shown_runs})")
                        else:
                            reasons.append("Found in registry Run keys")
                    startup_src = []
                    if pname in startup_execs or pname_stem in startup_execs:
                        startup_src.append("Startup")
                    if pname in runonce_execs or pname_stem in runonce_execs:
                        startup_src.append("RunOnce")
                    if pname in winlogon_execs or pname_stem in winlogon_execs:
                        startup_src.append("Winlogon")
                    if startup_src:
                        risk += 10
                        reasons.append(f"Found in startup persistence ({', '.join(startup_src)})")
                    matched_ifeo = bool(pname in ifeo_execs or pname_stem in ifeo_execs)
                else:
                    matched_ifeo = False
                    if posix_persisted and (pname in posix_persisted or pname_stem in posix_persisted):
                        risk += 10
                        reasons.append("Found in startup/scheduled persistence")

                # 6. Deleted / ghost executable on disk
                if deleted_binary:
                    risk += 30
                    reasons.append("Deleted executable on disk")
                elif (
                    path
                    and not is_system_path
                    and "\\windowsapps\\" not in (norm_path or "")
                ):
                    try:
                        os.stat(path)
                    except FileNotFoundError:
                        risk += 30
                        reasons.append("Deleted executable on disk")
                    except OSError:
                        pass

                # 7. Windows UNC / NTFS ADS / removable / hidden / MOTW, or macOS quarantine
                is_cloud = False
                if path:
                    if is_win:
                        if self._is_unc_path(path):
                            risk += 20
                            reasons.append("Executed from network share (UNC/WebDAV)")
                        stripped = path[4:] if path.startswith("\\\\?\\") else path
                        if len(stripped) > 2 and ":" in stripped[2:]:
                            risk += 30
                            reasons.append("Executed from NTFS Alternate Data Stream")
                        if not is_system_path:
                            hid, rem, drv, is_cloud = self._windows_file_attrs_and_drive(
                                path, drive_cache
                            )
                            if rem:
                                risk += 10
                                reasons.append(f"Executed from removable drive ({drv})")
                            if hid:
                                risk += 10
                                reasons.append("Hidden/system executable attribute")
                            zone_id = self._windows_motw_zone(path)
                            if zone_id in ("3", "4"):
                                risk += 20
                                reasons.append(
                                    f"Downloaded executable (Mark-of-the-Web, ZoneId={zone_id})"
                                )
                    elif self.system == "Darwin" and not is_system_path:
                        if self._macos_has_quarantine(path):
                            risk += 20
                            reasons.append("Downloaded executable (macOS quarantine)")

                # 7b. Windows PE OriginalFilename masquerading, Service/Defender & sideload pre-checks
                in_user_writable = False
                masqueraded_orig = None
                masqueraded_lolbin = False
                matched_svc_recent: list[str] = []
                matched_svc_reg: list[str] = []
                matched_def_excl = False
                has_sideload_candidate = False
                token_info = None
                if is_win and path:
                    path_low_cmp = (norm_path or path).lower()
                    in_user_writable = bool(
                        not is_system_path
                        and not is_app_path
                        and any(m in path_low_cmp for m in self._USER_WRITABLE_PATH_MARKERS)
                    )
                    if not is_system_path and not is_cloud:
                        for orig in self._get_pe_original_names(path, pe_name_cache):
                            if (
                                orig != pname
                                and orig in (known_system | lolbins)
                                and (pname, orig) not in self._BENIGN_PE_RENAMES
                            ):
                                masqueraded_orig = orig
                                if orig in lolbins:
                                    masqueraded_lolbin = True
                                    if not has_escape_obf:
                                        _, has_escape_obf = self._inspect_cmdline_obfuscation(
                                            raw_cmdline, True, cmd_patterns
                                        )
                                        if has_escape_obf:
                                            risk += 20
                                            reasons.append("Obfuscated command line (escape characters)")
                                break
                        has_sideload_candidate = self._dir_has_sideload_target(
                            path, dir_sideload_cache
                        )
                    if norm_path:
                        matched_svc_recent = list(svc_recent_path.get(norm_path) or [])
                        if not matched_svc_recent and in_user_writable:
                            matched_svc_recent = list(svc_recent_name.get(pname) or [])
                        if not matched_svc_recent:
                            matched_svc_reg = list(svc_reg_path.get(norm_path) or [])
                            if not matched_svc_reg and in_user_writable:
                                matched_svc_reg = list(svc_reg_name.get(pname) or [])
                        if pname in def_excl_procs or any(
                            norm_path == ep or norm_path.startswith(ep + "\\")
                            for ep in def_excl_paths
                        ):
                            matched_def_excl = True
                    if in_user_writable:
                        token_info = self._inspect_process_token(pid)
                        if token_info[0] is True:
                            risk += 30
                            reasons.append("SYSTEM process running from user-writable path")

                # 8. Suspicious executable path
                in_suspicious_loc = False
                if path and not is_system_path:
                    path_cmp = (norm_path or path).lower()
                    matched_loc = next(
                        (loc for loc in suspicious_locations if loc in path_cmp),
                        None,
                    )
                    if matched_loc:
                        in_suspicious_loc = True
                        risk += 10
                        reasons.append(
                            f"Executable in suspicious location ({matched_loc})"
                        )

                # 9. Typosquatting / double extension
                if not is_system_path and pname not in known_system:
                    if self._DOUBLE_EXT_RE.search(pname):
                        risk += 30
                        reasons.append("Masqueraded double extension")
                    else:
                        typo = self._find_typosquat_target(pname_stem)
                        if typo:
                            risk += 30
                            reasons.append(f"System process typosquatting (similar to {typo})")

                # 10. Child fan-out
                try:
                    children = proc.children()
                    if len(children) > 3:
                        risk += 10
                        child_counts: dict[str, int] = {}
                        for ch in children:
                            try:
                                cname = (ch.name() or "").lower()
                            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                                cname = ""
                            if cname:
                                child_counts[cname] = child_counts.get(cname, 0) + 1
                        if child_counts:
                            ranked = sorted(
                                child_counts.items(), key=lambda x: (-x[1], x[0])
                            )
                            parts = [
                                f"{n} x{c}" if c > 1 else n for n, c in ranked[:3]
                            ]
                            if len(ranked) > 3:
                                parts.append(f"+{len(ranked) - 3} more")
                            reasons.append(
                                f"Multiple child processes ({len(children)}: {', '.join(parts)})"
                            )
                        else:
                            reasons.append(f"Multiple child processes ({len(children)})")
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    pass

                # 11. Network listener & traffic heuristics
                wildcard_ports = sorted({
                    c.laddr.port
                    for c in p_conns
                    if c.status == psutil.CONN_LISTEN
                    and c.laddr
                    and c.laddr.ip in ("0.0.0.0", "::")
                })
                if wildcard_ports and not is_system_path:
                    risk += 10
                    reasons.append(
                        f"Wildcard network listener ({', '.join(str(p) for p in wildcard_ports[:5])})"
                    )

                listen_ports = {
                    c.laddr.port
                    for c in p_conns
                    if c.status == psutil.CONN_LISTEN and c.laddr
                }
                ext_conns = [
                    c
                    for c in p_conns
                    if c.raddr and not self.is_private_ip(c.raddr.ip)
                ]
                ext_peers = {
                    c.raddr.ip
                    for c in ext_conns
                    if c.status == psutil.CONN_ESTABLISHED
                }
                incoming = any(
                    c.status == psutil.CONN_ESTABLISHED
                    and c.laddr
                    and c.raddr
                    and not self.is_private_ip(c.raddr.ip)
                    and c.laddr.port in listen_ports
                    for c in p_conns
                )
                outgoing = any(
                    c.status == psutil.CONN_ESTABLISHED
                    and not (c.laddr and c.laddr.port in listen_ports)
                    for c in ext_conns
                )

                is_allowlisted_net = pname in self._LEGIT_NETWORK_APPS and is_app_path
                has_traffic = False
                if not is_system_path and not is_allowlisted_net:
                    if incoming and outgoing:
                        risk += 20
                        reasons.append("Inbound + outbound communications")
                        has_traffic = True
                    elif incoming:
                        risk += 10
                        reasons.append("Inbound traffic detected")
                        has_traffic = True
                    elif outgoing:
                        risk += 10
                        reasons.append("Outbound traffic detected")
                        has_traffic = True

                    if len(listen_ports) > 3:
                        risk += 10
                        reasons.append(f"Multiple listening ports ({len(listen_ports)})")
                    if len(ext_peers) >= 10:
                        risk += 10
                        reasons.append(f"{len(ext_peers)} external peers")
                    if len(ext_conns) > 3:
                        risk += 10
                        reasons.append(f"{len(ext_conns)} active external connections")

                # 12. LOLBin correlation (including PE-masqueraded LOLBins)
                if pname in lolbins or masqueraded_lolbin:
                    if not has_traffic and (incoming or outgoing):
                        if incoming and outgoing:
                            risk += 20
                            reasons.append("Inbound + outbound communications")
                        elif incoming:
                            risk += 10
                            reasons.append("Inbound traffic detected")
                        else:
                            risk += 10
                            reasons.append("Outbound traffic detected")
                        has_traffic = True
                    if matched_cmds or decoded_hits or has_escape_obf or has_traffic:
                        lolbin_triggers = []
                        if matched_cmds:
                            lolbin_triggers.append(
                                f"cmdline [{', '.join(matched_cmds[:2])}]"
                            )
                        if decoded_hits:
                            lolbin_triggers.append(
                                f"base64 [{', '.join(decoded_hits[:2])}]"
                            )
                        if has_escape_obf:
                            lolbin_triggers.append("obfuscated cmdline")
                        if "Inbound + outbound communications" in reasons:
                            lolbin_triggers.append("inbound + outbound traffic")
                        elif "Inbound traffic detected" in reasons:
                            lolbin_triggers.append("inbound traffic")
                        elif "Outbound traffic detected" in reasons:
                            lolbin_triggers.append("outbound traffic")
                        lolbin_label = (
                            f"{pname} (masqueraded {masqueraded_orig})"
                            if masqueraded_lolbin and masqueraded_orig
                            else pname
                        )
                        lolbin_parts = [lolbin_label]
                        if lolbin_triggers:
                            lolbin_parts.append(
                                f"trigger: {' + '.join(lolbin_triggers)}"
                            )
                        if parent_info:
                            lolbin_parts.append(f"parent: {parent_info}")
                        risk += 20
                        reasons.append(
                            f"Potential LOLBin execution ({'; '.join(lolbin_parts)})"
                        )

                # Keep candidate for Pass 2 if preliminary score or Pass-2 indicators can cross threshold
                promote_pass2 = (
                    risk >= 20
                    or matched_ifeo
                    or bool(masqueraded_orig)
                    or has_sideload_candidate
                    or bool(matched_svc_recent)
                    or (matched_def_excl and risk >= 10)
                )
                if promote_pass2:
                    candidates.append({
                        "proc": proc,
                        "pid": pid,
                        "name": pname,
                        "path": path,
                        "is_system_path": is_system_path,
                        "is_app_path": is_app_path,
                        "in_suspicious_loc": in_suspicious_loc,
                        "in_user_writable": in_user_writable,
                        "is_cloud": is_cloud,
                        "matched_ifeo": matched_ifeo,
                        "masqueraded_orig": masqueraded_orig,
                        "matched_svc_recent": matched_svc_recent,
                        "matched_svc_reg": matched_svc_reg,
                        "matched_def_excl": matched_def_excl,
                        "has_sideload_candidate": has_sideload_candidate,
                        "token_info": token_info,
                        "risk": risk,
                        "reasons": reasons,
                    })

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # --- Pass 2: Candidate-only enrichment (batched signing, modules, entropy, elevation, v2.5.0 checks) ---
        candidates.sort(key=lambda c: -c["risk"])
        sig_paths = [
            c["path"]
            for c in candidates
            if c["path"] and not (c["name"] in known_system and c["is_system_path"] and not is_win)
        ]
        sig_map = self._batch_verify_signatures(sig_paths)

        flagged = []
        for cand in candidates:
            proc = cand["proc"]
            pid = cand["pid"]
            pname = cand["name"]
            path = cand["path"]
            is_system_path = cand["is_system_path"]
            is_app_path = cand["is_app_path"]
            risk = cand["risk"]
            reasons = list(cand["reasons"])

            sig_status = "Not Applicable"
            signer = ""
            if path and (is_win or self.system == "Darwin"):
                key = os.path.normcase(path) if is_win else path
                sig_status, signer = sig_map.get(key, ("Unknown", ""))

                if sig_status == "Valid":
                    risk -= 10
                    reasons.append("Valid digital signature")
                elif sig_status in ("NotSigned", "HashMismatch", "NotTrusted"):
                    risk += 20
                    reasons.append("Invalid digital signature")
                elif sig_status == "Unknown":
                    risk += 10
                    reasons.append("Unknown signature status")

            is_ms_signed = (
                is_win
                and sig_status == "Valid"
                and signer.strip().lower() in self._MICROSOFT_SIGNERS
            )
            is_verified_sys_or_app = sig_status == "Valid" and (is_system_path or is_app_path)

            if is_win:
                if cand["matched_ifeo"] and not (is_ms_signed or (sig_status == "Valid" and is_system_path)):
                    risk += 30
                    reasons.append("Found in IFEO Debugger persistence")
                if cand["masqueraded_orig"] and not (is_ms_signed and is_system_path):
                    risk += 30
                    reasons.append(f"Masqueraded binary (PE OriginalFilename: {cand['masqueraded_orig']})")

                tok_info = cand["token_info"]
                if tok_info is None:
                    tok_info = self._inspect_process_token(pid)
                _is_sys_sid, has_se_debug = tok_info
                if has_se_debug and not is_verified_sys_or_app:
                    risk += 20
                    reasons.append("SeDebugPrivilege enabled")

                if cand["matched_svc_recent"] and not is_verified_sys_or_app:
                    risk += 20
                    svc_lbl = ", ".join(dict.fromkeys(cand["matched_svc_recent"][:2]))
                    reasons.append(f"Recently installed service persistence ({svc_lbl})")
                elif cand["matched_svc_reg"] and not is_verified_sys_or_app:
                    risk += 10
                    svc_lbl = ", ".join(dict.fromkeys(cand["matched_svc_reg"][:2]))
                    reasons.append(f"Found in Windows service persistence ({svc_lbl})")

                if cand["matched_def_excl"] and not is_verified_sys_or_app:
                    risk += 20
                    reasons.append("Matched Windows Defender exclusion")

                if (
                    sig_status == "Valid"
                    and path
                    and not is_system_path
                    and cand["has_sideload_candidate"]
                ):
                    sideloaded = self._find_sideloaded_dlls(proc, path, dll_sig_cache)
                    if sideloaded:
                        risk += 30
                        reasons.append(
                            f"Potential DLL sideloading ({', '.join(sideloaded[:3])})"
                        )

            elevated = self._is_process_elevated(proc)
            if elevated is True:
                if not is_win and cand["in_suspicious_loc"]:
                    risk += 20
                    reasons.append("Root process running from suspicious location")
                else:
                    reasons.append("Elevated process")

            # Candidate-only loaded module, uptime, size, entropy & private exec memory checks
            if sig_status != "Valid":
                if not boot_grace:
                    try:
                        ct = proc.create_time()
                        uptime = scan_now - ct
                        if 0 <= uptime < 120:
                            risk += 10
                            reasons.append(
                                f"Recently spawned process (uptime: {int(uptime)}s)"
                            )
                    except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError, OSError):
                        pass

                mod_anomalies = self._module_anomalies(proc, suspicious_locations)
                if mod_anomalies:
                    risk += 10
                    reasons.append(f"Module anomalies ({', '.join(mod_anomalies)})")

                if path and not is_system_path and not cand["is_cloud"]:
                    try:
                        if os.path.isfile(path):
                            exe_size = os.path.getsize(path)
                            if exe_size < 50_000:
                                risk += 10
                                reasons.append(
                                    f"Suspiciously small executable ({exe_size / 1024:.1f} KB)"
                                )
                    except OSError:
                        pass

                    ent = self._file_entropy(path)
                    if ent is not None and ent >= 7.5:
                        risk += 10
                        reasons.append(f"High entropy ({ent:.2f})")

                inj_hits = self._check_private_exec_memory(pid, self.system)
                if inj_hits:
                    risk += 10
                    reasons.append(f"Private executable memory detected ({len(inj_hits)} region(s))")

            # Native OS system process risk reduction (never discount abused LOLBins)
            if is_win and pid in self._SPECIAL_SYSTEM_PIDS:
                risk = max(risk - 20, 0)
                reasons.append("Special system process")
            elif pname in known_system and pname not in lolbins and is_system_path:
                if not is_win or is_ms_signed:
                    risk = max(risk - 20, 0)
                    reasons.append("Verified system process")

            risk = max(risk, 0)
            if risk >= self.threshold:
                flagged.append({
                    "name": pname,
                    "pid": pid,
                    "risk": risk,
                    "risk_tier": self._risk_tier(risk),
                    "path": path or "Unknown",
                    "elevated": elevated,
                    "signature": sig_status,
                    "reasons": reasons,
                })

        # Deduplicate by process name keeping highest risk
        unique: dict[str, dict] = {}
        for item in flagged:
            key = item["name"]
            if key not in unique or item["risk"] > unique[key]["risk"]:
                unique[key] = item

        ordered = sorted(unique.values(), key=lambda x: (-x["risk"], x["name"]))

        if access_denied_count > 0:
            limitations.append(
                f"Executable path could not be read for {access_denied_count} "
                "protected or other-user processes without elevated privileges."
            )

        tier_counts = {"High": 0, "Medium": 0, "Low": 0, "Very Low": 0}
        for item in ordered:
            tier_counts[item["risk_tier"]] = tier_counts.get(item["risk_tier"], 0) + 1

        return {
            "platform": self.system,
            "hostname": platform.node(),
            "threshold": self.threshold,
            "summary": {
                "scanned_processes": total_scanned,
                "flagged_count": len(ordered),
                "high": tier_counts["High"],
                "medium": tier_counts["Medium"],
                "low": tier_counts["Low"],
                "very_low": tier_counts["Very Low"],
            },
            "findings": ordered,
            "limitations": limitations,
        }

    @classmethod
    def format_report(cls, report: dict) -> str:
        """Format suspicious process findings as Option 3 compact tree cards."""
        findings = report.get("findings") if isinstance(report, dict) else []
        if not findings:
            return "No suspicious activity detected"

        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        try:
            "–├─└─•".encode(encoding)
            sep_ch, branch_mid, branch_end, bullet = "–", "├─", "└─", "•"
        except (UnicodeEncodeError, LookupError):
            sep_ch, branch_mid, branch_end, bullet = "-", "|-", "\\-", "*"

        tier_order = ("High", "Medium", "Low", "Very Low")
        tier_counts = {t: 0 for t in tier_order}
        for item in findings:
            t = item.get("risk_tier") or cls._risk_tier(int(item.get("risk") or 0))
            tier_counts[t] = tier_counts.get(t, 0) + 1

        summary_parts = [f"{t}: {tier_counts[t]}" for t in tier_order if tier_counts[t] > 0]
        header = f"Suspicious Processes Detected: {len(findings)}"
        if summary_parts:
            header += f"  ({' | '.join(summary_parts)})"

        sep = sep_ch * 50
        lines = [header, sep]

        for idx, item in enumerate(findings):
            tier = item.get("risk_tier") or cls._risk_tier(int(item.get("risk") or 0))
            risk = item.get("risk", 0)
            name = item.get("name", "unknown")
            pid = item.get("pid", "N/A")
            path = item.get("path") or "Unknown"
            reasons = item.get("reasons") or []

            lines.append(f"[ {tier} | Risk {risk} ] {name} (PID: {pid})")
            lines.append(f"  {branch_mid} Path: {path}")
            lines.append(f"  {branch_end} Findings:")
            if reasons:
                for reason in reasons:
                    lines.append(f"       {bullet} {reason}")
            else:
                lines.append(f"       {bullet} None")

            if idx != len(findings) - 1:
                lines.append(sep)

        return "\n".join(lines)

    def audit(self):
        """Run the suspicious processes audit and return a structured report."""
        return self.check_suspicious_processes()


SuspiciousProcesses = SuspiciousProcessesAudit

if __name__ == "__main__":
    import json

    print(json.dumps(
        SuspiciousProcessesAudit().audit(),
        indent=2,
        ensure_ascii=False,
    ))
