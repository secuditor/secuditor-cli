# Secuditor CLI – Copyright (c) 2026 Menahem Levinski

"""Command-line interface for Secuditor CLI."""

import argparse
from collections.abc import Sequence
import contextlib
from importlib import import_module
import io
import json
import math
import os
import re
import sys
import threading
import time

from . import __license__, __version__
from .html_report import build_html_report
from .summary_report import build_summary_report, format_summary_report

_AUDIT_SPECS = {
    "com": (".system_settings", "SystemSettings", "System Settings Audit"),
    "end": (".endpoint_security", "SecurityAudit", "Endpoint Security Audit"),
    "rem": (".remote_access", "RemoteAccessSettings", "Remote Access Settings Audit"),
    "smb": (".shared_folders", "SharedFolders", "Shared Folders Audit"),
    "pth": (".sensitive_paths", "SensitivePaths", "Sensitive Paths Audit"),
    "prc": (".suspicious_processes", "SuspiciousProcesses", "Suspicious Processes Audit"),
    "net": (".network_settings", "NetworkSettings", "Network Settings Audit"),
    "dgm": (".gateway_discovery", "GatewayDiscovery", "Gateway Discovery Audit"),
    "app": (".installed_apps", "InstalledApps", "Installed Applications Audit"),
    "dsa": (".domain_settings", "DomainAudit", "Domain Settings Audit"),
    "pwd": (".password_policy", "PasswordPolicy", "Password Policy Audit"),
    "crd": (".credential_integrity", "CredentialIntegrity", "Credential Integrity Audit"),
    "prx": (".suspicious_proxy", "SuspiciousProxy", "Suspicious Proxy Audit"),
    "ssl": (".ssl_interception", "SSLInterception", "SSL Interception Audit"),
}

_ALL_ORDER = ("com", "end", "rem", "smb", "pth", "prc", "net", "dgm", "app", "dsa", "pwd", "crd", "prx", "ssl")

_VERSION_BANNER = (
    "\u2591\u2588\u2580\u2580\u2591\u2588\u2580\u2580\u2591\u2588\u2580\u2580\u2591\u2588\u2591\u2588\u2591\u2588\u2580\u2584\u2591\u2580\u2588\u2580\u2591\u2580\u2588\u2580\u2591\u2588\u2580\u2588\u2591\u2588\u2580\u2584\u2591\u2591\u2591\u2588\u2580\u2580\u2591\u2588\u2591\u2591\u2591\u2580\u2588\u2580\n"
    "\u2591\u2580\u2580\u2588\u2591\u2588\u2580\u2580\u2591\u2588\u2591\u2591\u2591\u2588\u2591\u2588\u2591\u2588\u2591\u2588\u2591\u2591\u2588\u2591\u2591\u2591\u2588\u2591\u2591\u2588\u2591\u2588\u2591\u2588\u2580\u2584\u2591\u2591\u2591\u2588\u2591\u2591\u2591\u2588\u2591\u2591\u2591\u2591\u2588\u2591\n"
    "\u2591\u2580\u2580\u2580\u2591\u2580\u2580\u2580\u2591\u2580\u2580\u2580\u2591\u2580\u2580\u2580\u2591\u2580\u2580\u2591\u2591\u2580\u2580\u2580\u2591\u2591\u2580\u2591\u2591\u2580\u2580\u2580\u2591\u2580\u2591\u2580\u2591\u2591\u2591\u2580\u2580\u2580\u2591\u2580\u2580\u2580\u2591\u2580\u2580\u2580"
)

_VERSION_BANNER_ASCII = (
    " ___  ___  ___ _   _ ___ ___ _____ ___  ___    ___ _    ___\n"
    "/ __|| __|/ __| | | |   \\_ _|_   _/ _ \\| _ \\  / __| |  |_ _|\n"
    "\\__ \\| _|| (__| |_| | |) | |  | || (_) |   / | (__| |__ | |\n"
    "|___/|___|\\___|\\___/|___/___| |_| \\___/|_|_\\  \\___|____|___|"
)


def _format_version_output() -> str:
    """Render the Secuditor CLI banner and version metadata, falling back to ASCII if stdout cannot encode Unicode blocks."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        _VERSION_BANNER.encode(encoding)
        banner = _VERSION_BANNER
    except (UnicodeEncodeError, LookupError):
        banner = _VERSION_BANNER_ASCII
    return (
        f"{banner}\n"
        f"Secuditor CLI {__version__}\n"
        f"License: {__license__}\n"
        "Website: https://secuditor.com/\n"
        "Source: https://github.com/secuditor/secuditor-cli\n"
    )


class _VersionAction(argparse.Action):
    """Print the Secuditor CLI ASCII banner and version, then exit."""

    def __call__(self, parser, namespace, values, option_string=None):
        parser._print_message(_format_version_output(), sys.stdout)
        parser.exit()


class FullAudit:
    """Run all Secuditor audit modules in the standard execution order."""

    def audit(self) -> dict:
        section_results = {}
        for key in _ALL_ORDER:
            module_name, class_name, _ = _AUDIT_SPECS[key]
            section_key = module_name.lstrip(".")
            try:
                module = import_module(module_name, package=__package__)
                audit_class = getattr(module, class_name)
                section_results[section_key] = audit_class().audit()
            except Exception as exc:
                section_results[section_key] = {"error": str(exc)}
        return section_results


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="secuditor",
        description="Cross-platform security diagnostics and auditing toolkit.",
        allow_abbrev=False,
    )

    parser.add_argument(
        "-v",
        "--version",
        action=_VersionAction,
        nargs=0,
        help="Show program's version number and exit",
    )

    fmt_group = parser.add_mutually_exclusive_group()
    fmt_group.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON",
    )
    fmt_group.add_argument(
        "--html",
        action="store_true",
        help="Output results as a self-contained offline HTML report",
    )

    parser.add_argument(
        "--theme",
        choices=("dark", "light"),
        default="dark",
        help="Color theme for --html output (default: dark)",
    )

    parser.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        help="Write output to a UTF-8 file instead of stdout",
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "-com",
        "--system",
        dest="audit",
        action="store_const",
        const="com",
        help="Audit system settings",
    )
    group.add_argument(
        "-end",
        "--endpoint",
        dest="audit",
        action="store_const",
        const="end",
        help="Audit endpoint security",
    )
    group.add_argument(
        "-rem",
        "--remote",
        dest="audit",
        action="store_const",
        const="rem",
        help="Audit remote access settings",
    )
    group.add_argument(
        "-smb",
        "--shares",
        dest="audit",
        action="store_const",
        const="smb",
        help="Audit shared folders and network exports",
    )
    group.add_argument(
        "-pth",
        "--paths",
        dest="audit",
        action="store_const",
        const="pth",
        help="Audit sensitive files and permission exposure",
    )
    group.add_argument(
        "-prc",
        "--processes",
        dest="audit",
        action="store_const",
        const="prc",
        help="Audit running processes for suspicious activity",
    )
    group.add_argument(
        "-net",
        "--network",
        dest="audit",
        action="store_const",
        const="net",
        help="Audit network settings",
    )
    group.add_argument(
        "-dgm",
        "--gateway",
        dest="audit",
        action="store_const",
        const="dgm",
        help="Audit default gateway and network edge exposure",
    )
    group.add_argument(
        "-app",
        "--apps",
        dest="audit",
        action="store_const",
        const="app",
        help="Audit installed applications",
    )
    group.add_argument(
        "-dsa",
        "--domain",
        dest="audit",
        action="store_const",
        const="dsa",
        help="Audit domain settings",
    )
    group.add_argument(
        "-pwd",
        "--password",
        dest="audit",
        action="store_const",
        const="pwd",
        help="Audit password policy",
    )
    group.add_argument(
        "-crd",
        "--credentials",
        dest="audit",
        action="store_const",
        const="crd",
        help="Audit credential integrity (SAM/shadow, LSASS/ptrace, Credential Guard, cached creds)",
    )
    group.add_argument(
        "-prx",
        "--proxy",
        dest="audit",
        action="store_const",
        const="prx",
        help="Audit proxy settings and local proxy listeners",
    )
    group.add_argument(
        "-ssl",
        "--intercep",
        dest="audit",
        action="store_const",
        const="ssl",
        help="Audit SSL/TLS interception",
    )
    group.add_argument(
        "-all",
        "--audit",
        dest="audit",
        action="store_const",
        const="all",
        help="Run all 14 security audits in sequence",
    )
    group.add_argument(
        "-wif",
        "--wifi",
        dest="audit",
        action="store_const",
        const="wif",
        help="Run standalone Wi-Fi Security Analyzer (use '-wif -h' for options; excluded from -all)",
    )
    group.add_argument(
        "-trf",
        "--traffic",
        dest="audit",
        action="store_const",
        const="trf",
        help="Run standalone Traffic Flow monitor (use '-trf -h' for options; excluded from -all)",
    )
    group.add_argument(
        "-lan",
        "--lan",
        dest="audit",
        action="store_const",
        const="lan",
        help="Run standalone LAN Discovery & Port Scanner (use '-lan -h' for options; excluded from -all)",
    )

    return parser


def build_wifi_parser() -> argparse.ArgumentParser:
    """Build the dedicated argument parser for standalone `secuditor -wif`."""
    parser = argparse.ArgumentParser(
        prog="secuditor -wif",
        description="Standalone read-only Wi-Fi Security Analyzer (excluded from -all).",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        help="Write output to a UTF-8 file instead of stdout",
    )
    parser.add_argument(
        "-scan",
        "--rescan",
        action="store_true",
        help="Trigger an active wireless radio rescan before reading networks",
    )

    view_group = parser.add_mutually_exclusive_group()
    view_group.add_argument(
        "-all",
        "--all",
        dest="view",
        action="store_const",
        const="all",
        help="Show full Wi-Fi security report (default)",
    )
    view_group.add_argument(
        "-sid",
        "--ssid",
        dest="view",
        action="store_const",
        const="ssid",
        help="Show only detected Wi-Fi SSIDs",
    )
    view_group.add_argument(
        "-cur",
        "--current",
        dest="view",
        action="store_const",
        const="current",
        help="Show only the active Wi-Fi connection",
    )
    view_group.add_argument(
        "-sec",
        "--security",
        dest="view",
        action="store_const",
        const="security",
        help="Show only security findings, warnings, and weak/insecure networks",
    )
    view_group.add_argument(
        "-ap",
        "--nearby",
        dest="view",
        action="store_const",
        const="nearby",
        help="Show only the nearby Access Points table",
    )
    parser.set_defaults(view="all")
    return parser


def build_traffic_parser() -> argparse.ArgumentParser:
    """Build the dedicated argument parser for standalone `secuditor -trf`."""
    parser = argparse.ArgumentParser(
        prog="secuditor -trf",
        description=(
            "Standalone hybrid network Traffic Flow monitor (excluded from -all). "
            "Supports port shorthands like '-80', '-443', or '-80,443'."
        ),
        allow_abbrev=False,
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output captured flows as JSON",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        help="Write output to a UTF-8 file instead of stdout",
    )
    parser.add_argument(
        "-all",
        "--all",
        dest="all_ports",
        action="store_true",
        help="Monitor all non-noise ports (default)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        action="append",
        metavar="PORTS",
        help="Filter to comma-separated port(s) 1-65535 (or use shorthand like -80, -443, -80,443)",
    )
    parser.add_argument(
        "-in",
        "--inbound",
        dest="directions",
        action="append_const",
        const="IN",
        help="Filter inbound traffic only",
    )
    parser.add_argument(
        "-out",
        "--outbound",
        dest="directions",
        action="append_const",
        const="OUT",
        help="Filter outbound Internet traffic only",
    )
    parser.add_argument(
        "-lan",
        "--lan",
        dest="directions",
        action="append_const",
        const="LAN",
        help="Filter local LAN traffic only",
    )
    parser.add_argument(
        "-tcp",
        "--tcp",
        dest="protocols",
        action="append_const",
        const="TCP",
        help="Filter TCP traffic only",
    )
    parser.add_argument(
        "-udp",
        "--udp",
        dest="protocols",
        action="append_const",
        const="UDP",
        help="Filter UDP traffic only",
    )
    parser.add_argument(
        "-proc",
        "--process",
        metavar="NAME",
        help="Filter flows by process name substring (e.g. chrome, powershell)",
    )
    parser.add_argument(
        "-t",
        "--time",
        dest="duration",
        type=float,
        default=10.0,
        metavar="SEC",
        help="Capture duration in seconds (default: 10; 0 = continuous until Enter or Ctrl+C)",
    )
    parser.add_argument(
        "-live",
        "--live",
        action="store_true",
        help="Stream live [FLOW] lines until Enter or Ctrl+C (shorthand for -t 0)",
    )
    return parser


def build_lan_parser() -> argparse.ArgumentParser:
    """Build the dedicated argument parser for standalone `secuditor -lan`."""
    parser = argparse.ArgumentParser(
        prog="secuditor -lan",
        description=(
            "Standalone active LAN Discovery & Port Scanner (excluded from -all). "
            "Run only on networks you own or are authorized to audit. "
            "Supports port shorthands like '-80', '-443', or '-22,80,443'."
        ),
        allow_abbrev=False,
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output discovered devices as JSON",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        help="Write output to a UTF-8 file instead of stdout",
    )
    parser.add_argument(
        "-all",
        "--all",
        dest="all_ports",
        action="store_true",
        help="Discover hosts and scan all common TCP/UDP ports (default)",
    )
    parser.add_argument(
        "-host",
        "--hosts-only",
        "--no-ports",
        dest="hosts_only",
        action="store_true",
        help="Discover live hosts only (skip per-host port scanning)",
    )
    parser.add_argument(
        "-sub",
        "--subnet",
        metavar="CIDR",
        help="Target IPv4 subnet CIDR to scan (e.g. 192.168.1.0/24; max 512 hosts)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        action="append",
        metavar="PORTS",
        help="Scan specific comma-separated port(s) 1-65535 (or use shorthand like -80, -22,80,443)",
    )
    parser.add_argument(
        "-tcp",
        "--tcp",
        dest="protocols",
        action="append_const",
        const="TCP",
        help="Scan TCP ports only",
    )
    parser.add_argument(
        "-udp",
        "--udp",
        dest="protocols",
        action="append_const",
        const="UDP",
        help="Scan UDP ports only",
    )
    return parser


_PORT_SHORTHAND_RE = re.compile(r"^-(\d+(?:,\d+)*)$")


def _normalize_port_shorthand_args(
    args: Sequence[str], value_flags: set[str]
) -> list[str]:
    """Convert numeric port shorthands like `-80` or `-80,443` into `--ports` arguments."""
    normalized: list[str] = []
    skip_next = False
    for tok in args:
        if skip_next:
            normalized.append(tok)
            skip_next = False
            continue
        if tok in value_flags:
            normalized.append(tok)
            skip_next = True
            continue
        m = _PORT_SHORTHAND_RE.match(tok)
        if m:
            normalized.extend(["--ports", m.group(1)])
        else:
            normalized.append(tok)
    return normalized


def _normalize_traffic_args(args: Sequence[str]) -> list[str]:
    """Convert numeric port shorthands like `-80` or `-80,443` into `--ports` arguments."""
    return _normalize_port_shorthand_args(
        args,
        {"-o", "--output", "-p", "--ports", "-proc", "--process", "-t", "--time"},
    )


def _normalize_lan_args(args: Sequence[str]) -> list[str]:
    """Convert numeric port shorthands like `-80` or `-22,80,443` into `--ports` arguments."""
    return _normalize_port_shorthand_args(
        args,
        {"-o", "--output", "-p", "--ports", "-sub", "--subnet"},
    )


def _parse_ports_list(raw_port_args: Sequence[str] | None) -> list[int] | None:
    if not raw_port_args:
        return None
    ports: set[int] = set()
    for chunk in raw_port_args:
        for item in str(chunk).split(","):
            item = item.strip()
            if not item:
                continue
            if not item.isdigit():
                raise ValueError(f"Invalid port value: {item}")
            port = int(item)
            if not (1 <= port <= 65535):
                raise ValueError(f"Port must be between 1 and 65535: {port}")
            ports.add(port)
    if not ports:
        raise ValueError("Port list cannot be empty.")
    return sorted(ports)


def _detect_standalone_tool(argv_list: list[str]) -> tuple[str | None, list[str]]:
    """Detect `-wif`/`--wifi`, `-trf`/`--traffic`, or `-lan`/`--lan` and return (tool_key, remaining_args)."""
    tool_map = {
        "-wif": "wif",
        "--wifi": "wif",
        "-trf": "trf",
        "--traffic": "trf",
        "-lan": "lan",
        "--lan": "lan",
    }
    value_flags = {"-o", "--output", "-proc", "--process", "-sub", "--subnet", "-p", "--ports", "-t", "--time"}
    skip_next = False
    found_idx = None
    found_tool = None
    for idx, tok in enumerate(argv_list):
        if skip_next:
            skip_next = False
            continue
        if tok in value_flags:
            skip_next = True
            continue
        if tok in tool_map:
            candidate = tool_map[tok]
            if found_tool is not None:
                # `-trf -lan` uses `-lan` as a traffic direction filter, not a second tool.
                if found_tool == "trf" and candidate == "lan":
                    continue
                if found_tool != candidate:
                    return None, argv_list
                continue
            found_tool = candidate
            found_idx = idx
    if found_tool is None or found_idx is None:
        return None, argv_list
    remaining = argv_list[:found_idx] + argv_list[found_idx + 1 :]
    return found_tool, remaining


_SECTION_DIVIDER_KEYS = {
    "Resources",
    "Disks",
    "hardware",
    "adapters",
    "applications",
    "errors",
    "notes",
    "checks",
    "Auto Screen Lock",
    "Core Isolation",
    "Kernel Hardening (ASLR)",
    "System Integrity Protection",
    "Encrypted File System",
    "Disk Encryption",
    "FileVault Disk Encryption",
    "affiliation",
    "laps",
    "ntlm_policy",
    "ntp",
    "users",
    "limitations",
    "settings",
    "lockout_threshold",
    "account_expiration",
    "global_policy",
    "fingerprint_sha256",
    "ssl_interception_detected",
    "analysis",
    "configuration",
    "listener",
    "SMB1",
    "SMB / Samba",
    "File Sharing (SMB)",
    "PKU2U Authentication",
    "Bluetooth",
    "shares",
    "summary",
    "findings",
    "gateway",
    "exposure",
    "connectivity",
}

_LABEL_REPLACEMENTS = {
    "os": "OS",
    "cpu": "CPU",
    "gpu": "GPU",
    "mhz": "MHz",
    "ram": "RAM",
    "gb": "GB",
    "pin": "PIN",
    "usb": "USB",
    "asr": "ASR",
    "uac": "UAC",
    "powershell": "PowerShell",
    "bitlocker": "BitLocker",
    "uefi": "UEFI",
    "autorun": "AutoRun",
    "ip": "IP",
    "mac": "MAC",
    "dns": "DNS",
    "dhcp": "DHCP",
    "wifi": "Wi-Fi",
    "laps": "LAPS",
    "ntlm": "NTLM",
    "ntlmv1": "NTLMv1",
    "lm": "LM",
    "sso": "SSO",
    "ntp": "NTP",
    "sid": "SID",
    "san": "SAN",
    "sha256": "SHA256",
    "tls": "TLS",
    "ssl": "SSL",
    "aslr": "ASLR",
    "filevault": "FileVault",
    "pac": "PAC",
    "wpad": "WPAD",
    "winhttp": "WinHTTP",
    "portproxy": "PortProxy",
    "winrm": "WinRM",
    "smb1": "SMB1",
    "smb2": "SMB2",
    "smb": "SMB",
    "ftp": "FTP",
    "tftp": "TFTP",
    "rpc": "RPC",
    "pku2u": "PKU2U",
    "dcom": "DCOM",
    "netbios": "NetBIOS",
    "upnphost": "UPnPHost",
    "ssh": "SSH",
    "xrdp": "XRDP",
    "vnc": "VNC",
    "nfs": "NFS",
    "cups": "CUPS",
    "ipv6": "IPv6",
    "cidr": "CIDR",
    "mtu": "MTU",
    "nat": "NAT",
    "vpn": "VPN",
    "acl": "ACL",
    "hkcu": "HKCU",
    "mitm": "MITM",
    "ca": "CA",
    "cas": "CAs",
}


def _format_label(key: str) -> str:
    """Format a report dictionary key for readable plain-text output."""
    raw = str(key)
    if ":\\" in raw or raw.startswith("/"):
        return raw

    words = raw.replace("_", " ").split()
    formatted = []
    for word in words:
        prefix = ""
        suffix = ""
        core = word
        while core and core[0] in "([":
            prefix += core[0]
            core = core[1:]
        while core and core[-1] in ")]":
            suffix = core[-1] + suffix
            core = core[:-1]

        low = core.lower()
        if low in _LABEL_REPLACEMENTS:
            formatted.append(f"{prefix}{_LABEL_REPLACEMENTS[low]}{suffix}")
        elif "-" in core:
            parts = core.split("-")
            fixed_parts = [
                _LABEL_REPLACEMENTS.get(p.lower(), p.capitalize())
                for p in parts
            ]
            formatted.append(f"{prefix}{'-'.join(fixed_parts)}{suffix}")
        else:
            formatted.append(f"{prefix}{core.capitalize()}{suffix}")
    return " ".join(formatted)


def _print_entry(
    key: str,
    item,
    indent: int,
    first_prefix: str | None = None,
) -> None:
    """Print a single dictionary key/value pair with proper indentation."""
    prefix = first_prefix if first_prefix is not None else (" " * indent)
    label = _format_label(key)

    if isinstance(item, dict):
        # Unwrap redundant single nested key matching parent (e.g. hardware -> Hardware).
        if len(item) == 1:
            only_key = next(iter(item))
            if str(only_key).lower() == str(key).lower() and isinstance(item[only_key], dict):
                item = item[only_key]
        print(f"{prefix}{label}:")
        _print_value(item, indent + 2, parent_key=str(key))
    elif isinstance(item, (list, tuple)):
        print(f"{prefix}{label}:")
        _print_value(item, indent + 2, parent_key=str(key))
    elif isinstance(item, str) and "\n" in item:
        print(f"{prefix}{label}:")
        line_prefix = " " * (indent + 2)
        for line in item.splitlines():
            print(f"{line_prefix}{line}")
    else:
        print(f"{prefix}{label}: {item}")


def _divider_char() -> str:
    """Return an en-dash if stdout supports it, otherwise ASCII hyphen."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        "–".encode(encoding)
        return "–"
    except (UnicodeEncodeError, LookupError):
        return "-"


def _print_value(value, indent: int = 0, parent_key: str | None = None) -> None:
    """Print nested dicts/lists in a readable plain-text layout."""
    prefix = " " * indent
    if isinstance(value, dict):
        if not value:
            print(f"{prefix}(none)")
            return
        for key, item in value.items():
            if key in _SECTION_DIVIDER_KEYS and indent in (0, 2):
                print(_divider_char() * 50)
            _print_entry(key, item, indent)
    elif isinstance(value, (list, tuple)):
        if not value:
            print(f"{prefix}(none)")
            return
        for idx, item in enumerate(value):
            if idx > 0 and parent_key in ("adapters", "shares"):
                print(_divider_char() * 50)
            if isinstance(item, dict):
                if not item:
                    print(f"{prefix}- (none)")
                    continue
                items = list(item.items())
                first_key, first_val = items[0]
                _print_entry(
                    first_key,
                    first_val,
                    indent + 2,
                    first_prefix=f"{prefix}- ",
                )
                for sub_key, sub_val in items[1:]:
                    _print_entry(sub_key, sub_val, indent + 2)
            elif isinstance(item, (list, tuple)):
                print(f"{prefix}-")
                _print_value(item, indent + 2, parent_key=parent_key)
            else:
                print(f"{prefix}- {item}")
    else:
        print(f"{prefix}{value}")


def print_results(
    title: str,
    results,
    as_json: bool = False,
    formatter=None,
) -> None:
    """Print audit results in text or JSON format."""
    if as_json:
        print(json.dumps(results, indent=2, default=str, ensure_ascii=False))
        return

    print(f"\nSecuditor {title}")
    print("=" * 50)
    if (
        callable(formatter)
        and isinstance(results, dict)
        and "error" not in results
    ):
        print(formatter(results))
    else:
        _print_value(results)


def _prepare_output_path(raw_path: str) -> str:
    """Validate and resolve a file output path before running an audit."""
    if not raw_path or not raw_path.strip():
        raise ValueError("Output path cannot be empty.")
    trailing_sep = raw_path.endswith(os.sep) or (
        bool(os.altsep) and raw_path.endswith(os.altsep)
    )
    resolved = os.path.abspath(os.path.expanduser(raw_path))
    if trailing_sep or os.path.isdir(resolved):
        raise IsADirectoryError(f"Output path is a directory: {resolved}")
    parent = os.path.dirname(resolved)
    if parent:
        os.makedirs(parent, exist_ok=True)
    return resolved


def _write_html_stdout(doc: str) -> None:
    """Write HTML to sys.stdout safely even on non-UTF-8 console encodings."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        doc.encode(encoding)
        print(doc, end="")
    except (UnicodeEncodeError, LookupError):
        safe_ascii = doc.encode("ascii", "xmlcharrefreplace").decode("ascii")
        print(safe_ascii, end="")


def _render_section_body(results, formatter=None) -> str:
    """Render a single audit section body as plain text for HTML embedding."""
    if (
        callable(formatter)
        and isinstance(results, dict)
        and "error" not in results
    ):
        return str(formatter(results)).strip("\n")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        _print_value(results)
    return buf.getvalue().strip("\n")


@contextlib.contextmanager
def _progress_dots(
    label: str,
    *,
    enabled: bool = True,
    interval: float = 0.5,
    max_dots: int = 120,
    clear_on_done: bool = False,
    stream=None,
):
    """Display animated working dots on stderr while an audit or export runs on an interactive TTY."""
    state = {"ok": True}
    target = sys.stderr if stream is None else stream
    is_tty = False
    if enabled and target is not None:
        try:
            is_tty = bool(target.isatty())
        except Exception:
            is_tty = False

    if not (enabled and is_tty):
        yield state
        return

    effective_max = min(max_dots, 60) if clear_on_done else max_dots
    stop_event = threading.Event()
    write_lock = threading.Lock()
    dot_count = [0]

    def _safe_write(text: str) -> None:
        with write_lock:
            try:
                target.write(text)
                target.flush()
            except Exception:
                pass

    _safe_write(f"{label}.")
    dot_count[0] = 1

    def _worker() -> None:
        while not stop_event.wait(interval):
            if dot_count[0] >= effective_max:
                break
            _safe_write(".")
            dot_count[0] += 1

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    interrupted = False
    try:
        yield state
    except KeyboardInterrupt:
        interrupted = True
        state["ok"] = False
        raise
    except Exception:
        state["ok"] = False
        raise
    finally:
        stop_event.set()
        thread.join(timeout=1.0)
        if clear_on_done:
            total_len = len(label) + dot_count[0]
            _safe_write("\r" + (" " * total_len) + "\r")
        elif interrupted:
            _safe_write("\n")
        elif not state["ok"]:
            _safe_write(" x\n")
        else:
            _safe_write("\n")


def _run_audit(args: argparse.Namespace, *, show_progress: bool = False) -> None:
    """Execute the selected audit and print results to sys.stdout."""
    if args.audit == "all":
        if args.json:
            if show_progress:
                collected = {}
                for key in _ALL_ORDER:
                    module_name, class_name, title = _AUDIT_SPECS[key]
                    section_key = module_name.lstrip(".")
                    with _progress_dots(f" -> {title}", enabled=True) as dot_state:
                        try:
                            module = import_module(module_name, package=__package__)
                            audit_class = getattr(module, class_name)
                            results = audit_class().audit()
                        except Exception as exc:
                            dot_state["ok"] = False
                            results = {"error": str(exc)}
                    collected[section_key] = results
            else:
                with _progress_dots("Working", enabled=True, clear_on_done=True):
                    collected = FullAudit().audit()
            print(
                json.dumps(
                    collected,
                    indent=2,
                    default=str,
                    ensure_ascii=False,
                )
            )
        elif args.html:
            collected = {}
            sections = []
            if show_progress:
                for key in _ALL_ORDER:
                    module_name, class_name, title = _AUDIT_SPECS[key]
                    section_key = module_name.lstrip(".")
                    formatter = None
                    with _progress_dots(f" -> {title}", enabled=True) as dot_state:
                        try:
                            module = import_module(module_name, package=__package__)
                            audit_class = getattr(module, class_name)
                            formatter = getattr(audit_class, "format_report", None)
                            results = audit_class().audit()
                        except Exception as exc:
                            dot_state["ok"] = False
                            results = {"error": str(exc)}
                    collected[section_key] = results
                    sections.append(
                        (
                            section_key,
                            title,
                            _render_section_body(results, formatter=formatter),
                            results,
                        )
                    )
            else:
                with _progress_dots("Working", enabled=True, clear_on_done=True):
                    for key in _ALL_ORDER:
                        module_name, class_name, title = _AUDIT_SPECS[key]
                        section_key = module_name.lstrip(".")
                        formatter = None
                        try:
                            module = import_module(module_name, package=__package__)
                            audit_class = getattr(module, class_name)
                            formatter = getattr(audit_class, "format_report", None)
                            results = audit_class().audit()
                        except Exception as exc:
                            results = {"error": str(exc)}
                        collected[section_key] = results
                        sections.append(
                            (
                                section_key,
                                title,
                                _render_section_body(results, formatter=formatter),
                                results,
                            )
                        )
            summary = build_summary_report(collected)
            _write_html_stdout(
                build_html_report(
                    sections,
                    summary=summary,
                    theme=getattr(args, "theme", "dark"),
                )
            )
        else:
            collected = {}
            for key in _ALL_ORDER:
                module_name, class_name, title = _AUDIT_SPECS[key]
                section_key = module_name.lstrip(".")
                formatter = None
                dot_label = f" -> {title}" if show_progress else "Working"
                with _progress_dots(
                    dot_label, enabled=True, clear_on_done=not show_progress
                ) as dot_state:
                    try:
                        module = import_module(module_name, package=__package__)
                        audit_class = getattr(module, class_name)
                        formatter = getattr(audit_class, "format_report", None)
                        results = audit_class().audit()
                    except Exception as exc:
                        dot_state["ok"] = False
                        results = {"error": str(exc)}
                collected[section_key] = results
                print_results(
                    title, results, as_json=False, formatter=formatter
                )
            print(format_summary_report(build_summary_report(collected)))
        return

    module_name, class_name, title = _AUDIT_SPECS[args.audit]
    dot_label = f" -> {title}" if show_progress else "Working"
    with _progress_dots(dot_label, enabled=True, clear_on_done=not show_progress):
        module = import_module(module_name, package=__package__)
        audit_class = getattr(module, class_name)
        formatter = getattr(audit_class, "format_report", None)
        results = audit_class().audit()
    if args.html:
        section_key = module_name.lstrip(".")
        sections = [
            (
                section_key,
                title,
                _render_section_body(results, formatter=formatter),
                results,
            )
        ]
        _write_html_stdout(
            build_html_report(
                sections,
                summary=None,
                theme=getattr(args, "theme", "dark"),
            )
        )
        return
    print_results(title, results, args.json, formatter=formatter)


def _run_wifi_tool(remaining_args: list[str]) -> int:
    """Parse and run standalone `secuditor -wif`."""
    parser = build_wifi_parser()
    args = parser.parse_args(remaining_args)

    def _exec(*, clear_progress: bool = False) -> None:
        with _progress_dots("Working", enabled=clear_progress, clear_on_done=True):
            module = import_module(".wifi_security", package=__package__)
            audit_class = getattr(module, "WifiSecurity")
            results = audit_class().audit(view=args.view, active_rescan=args.rescan)
        print_results(
            "Wi-Fi Security Analyzer",
            results,
            as_json=args.json,
            formatter=audit_class.format_report,
        )

    if args.output is not None:
        output_path = _prepare_output_path(args.output)
        buffer = io.StringIO()
        with _progress_dots("Working", enabled=True):
            with contextlib.redirect_stdout(buffer):
                _exec(clear_progress=False)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(buffer.getvalue())
        print(f"Report saved to: {output_path}")
    else:
        _exec(clear_progress=True)
    return 0


@contextlib.contextmanager
def _enter_to_stop(stop_event: threading.Event):
    """Set `stop_event` when the user presses Enter in an interactive terminal."""
    done_event = threading.Event()
    stdin = sys.stdin
    is_tty = False
    try:
        is_tty = bool(stdin is not None and stdin.isatty())
    except Exception:
        is_tty = False

    thread = None
    if is_tty:
        def _watcher() -> None:
            if sys.platform == "win32":
                try:
                    import msvcrt
                except ImportError:
                    return
                while not done_event.is_set() and not stop_event.is_set():
                    try:
                        if msvcrt.kbhit():
                            ch = msvcrt.getwch()
                            if ch in ("\x00", "\xe0"):
                                if msvcrt.kbhit():
                                    msvcrt.getwch()
                                continue
                            if ch in ("\r", "\n", "\x03"):
                                stop_event.set()
                                return
                    except Exception:
                        return
                    done_event.wait(0.05)
            else:
                import select

                while not done_event.is_set() and not stop_event.is_set():
                    try:
                        ready, _, _ = select.select([stdin], [], [], 0.1)
                        if ready:
                            stdin.readline()
                            stop_event.set()
                            return
                    except Exception:
                        return

        thread = threading.Thread(
            target=_watcher, daemon=True, name="SecuditorCLI-EnterWatcher"
        )
        thread.start()

    try:
        yield
    finally:
        done_event.set()
        if thread is not None:
            thread.join(timeout=0.3)


def _run_traffic_tool(remaining_args: list[str]) -> int:
    """Parse and run standalone `secuditor -trf`."""
    parser = build_traffic_parser()
    normalized = _normalize_traffic_args(remaining_args)
    args = parser.parse_args(normalized)

    if args.all_ports and args.ports:
        parser.error("cannot combine -all/--all with specific port filters")

    ports = _parse_ports_list(args.ports)
    duration = 0.0 if args.live else args.duration
    if not math.isfinite(duration) or duration < 0:
        raise ValueError("Duration must be a finite number >= 0 seconds.")

    module = import_module(".traffic_flow", package=__package__)
    audit_class = getattr(module, "TrafficFlow")
    runner = audit_class()
    stop_event = threading.Event()

    def _stream_live() -> None:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        try:
            "–→".encode(encoding)
            dash, arrow = "–", "→"
        except (UnicodeEncodeError, LookupError):
            dash, arrow = "-", "->"

        ports_disp = ", ".join(str(p) for p in ports) if ports else "All"
        dirs_disp = ", ".join(sorted(set(args.directions))) if args.directions else "All"
        protos_disp = ", ".join(sorted(set(args.protocols))) if args.protocols else "All"
        proc_disp = args.process or "All"
        dur_disp = (
            "live (Enter or Ctrl+C to stop)"
            if duration == 0
            else f"{duration:g}s (Enter or Ctrl+C to stop)"
        )

        print("\nSecuditor Traffic Flow Monitor")
        print("=" * 50)
        print(
            f"Filters: Ports={ports_disp} | Direction={dirs_disp} | "
            f"Protocol={protos_disp} | Process={proc_disp} | Window={dur_disp}"
        )
        print(dash * 60, flush=True)

        def _on_flow(flow: dict) -> None:
            print(audit_class.format_flow_line(flow, arrow=arrow), flush=True)

        try:
            with _enter_to_stop(stop_event):
                report = runner.audit(
                    ports=ports,
                    directions=args.directions,
                    protocols=args.protocols,
                    process=args.process,
                    duration=duration,
                    stop_event=stop_event,
                    on_flow=_on_flow,
                )
        except KeyboardInterrupt:
            stop_event.set()
            print("\nTraffic flow stopped.")
            return

        print(dash * 60)
        print(
            f"Mode: {report.get('mode')} | Captured {report.get('flow_count', 0)} "
            f"flow(s) in {report.get('elapsed_seconds', 0)}s"
        )
        for lim in report.get("limitations") or []:
            print(f"Note: {lim}")

    def _collect_with_interrupt() -> dict:
        captured: list[dict] = []
        start_wall = time.monotonic()
        try:
            with _enter_to_stop(stop_event):
                return runner.audit(
                    ports=ports,
                    directions=args.directions,
                    protocols=args.protocols,
                    process=args.process,
                    duration=duration,
                    stop_event=stop_event,
                    on_flow=captured.append,
                )
        except KeyboardInterrupt:
            stop_event.set()
            return {
                "platform": getattr(runner, "system", sys.platform),
                "mode": "Interrupted",
                "duration_seconds": duration,
                "elapsed_seconds": round(time.monotonic() - start_wall, 2),
                "filters": {
                    "ports": sorted(ports) if ports else "All",
                    "directions": sorted(set(args.directions)) if args.directions else "All",
                    "protocols": sorted(set(args.protocols)) if args.protocols else "All",
                    "process": args.process or "All",
                },
                "flow_count": len(captured),
                "flows": captured,
                "limitations": ["Capture stopped early by user (Ctrl+C)."],
            }

    if args.output is not None:
        output_path = _prepare_output_path(args.output)
        with _progress_dots("Working", enabled=True):
            results = _collect_with_interrupt()
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                print_results(
                    "Traffic Flow Monitor",
                    results,
                    as_json=args.json,
                    formatter=audit_class.format_report,
                )
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(buffer.getvalue())
        print(f"Report saved to: {output_path}")
    elif args.json:
        with _progress_dots("Working", enabled=True, clear_on_done=True):
            results = _collect_with_interrupt()
        print_results("Traffic Flow Monitor", results, as_json=True)
    else:
        _stream_live()
    return 0


def _run_lan_tool(remaining_args: list[str]) -> int:
    """Parse and run standalone `secuditor -lan`."""
    parser = build_lan_parser()
    normalized = _normalize_lan_args(remaining_args)
    args = parser.parse_args(normalized)

    if args.hosts_only and (args.ports or args.all_ports or args.protocols):
        parser.error("cannot combine -host/--hosts-only with port or protocol scan options")
    if args.all_ports and args.ports:
        parser.error("cannot combine -all/--all with specific port filters")

    ports = _parse_ports_list(args.ports)
    do_port_scan = not args.hosts_only
    protocols = list(dict.fromkeys(args.protocols)) if args.protocols else None

    module = import_module(".lan_scanner", package=__package__)
    audit_class = getattr(module, "LanScanner")
    scanner = audit_class()
    stop_event = threading.Event()

    def _stream_live() -> None:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        try:
            "–".encode(encoding)
            dash = "–"
        except (UnicodeEncodeError, LookupError):
            dash = "-"

        target = scanner.resolve_scan_target(explicit_subnet=args.subnet)
        print("\nSecuditor LAN Discovery & Port Scanner")
        print("=" * 50)
        print(f"Interface: {target['interface'] or 'N/A'}")
        print(f"Local MAC: {target['mac'] or 'N/A'}")
        print(f"Local Adapter IP: {target['local_ip'] or 'N/A'}")
        if target["gw_ips"]:
            print(f"Default Gateway(s): {', '.join(target['gw_ips'])}")
        if target["subnet"] is not None:
            print(f"Target Subnet: {target['subnet']}")
        mode_lbl = (
            f"Discovery + Port Scan ({'/'.join(protocols or ['TCP', 'UDP'])})"
            if do_port_scan
            else "Host Discovery Only (no port scan)"
        )
        print(f"Scan Mode: {mode_lbl} (Enter or Ctrl+C to stop)")
        for warn in target["warnings"]:
            print(f"[!] {warn}")

        if target["subnet"] is None and not target["extra_ips"]:
            return

        header_line, sep_line = audit_class.format_table_header(dash=dash)
        print("")
        print(sep_line)
        print(header_line)
        print(sep_line, flush=True)

        seen_ips: set[str] = set()

        def _on_device(dev: dict) -> None:
            ip = dev.get("ip")
            if ip in seen_ips:
                return
            seen_ips.add(ip)
            print(audit_class.format_device_row(dev), flush=True)

        try:
            with _enter_to_stop(stop_event):
                report = scanner.audit(
                    subnet=args.subnet,
                    do_port_scan=do_port_scan,
                    ports=ports,
                    protocols=protocols,
                    on_device=_on_device,
                    stop_event=stop_event,
                    resolved_target=target,
                )
        except KeyboardInterrupt:
            stop_event.set()
            print(sep_line)
            print("LAN scan stopped.")
            return

        if not seen_ips:
            print("No devices discovered.")
        print(sep_line)
        if report.get("stopped_early"):
            print("Scan stopped early by user.")
        print(
            f"Found {report.get('device_count', len(seen_ips))} device(s) "
            f"in {report.get('elapsed_seconds', 0)}s"
        )

    def _collect_with_interrupt() -> dict:
        try:
            with _enter_to_stop(stop_event):
                return scanner.audit(
                    subnet=args.subnet,
                    do_port_scan=do_port_scan,
                    ports=ports,
                    protocols=protocols,
                    stop_event=stop_event,
                )
        except KeyboardInterrupt:
            stop_event.set()
            return {
                "platform": getattr(scanner, "system", sys.platform),
                "stopped_early": True,
                "device_count": 0,
                "devices": [],
                "warnings": ["Scan stopped early by user (Ctrl+C)."],
            }

    if args.output is not None:
        output_path = _prepare_output_path(args.output)
        with _progress_dots("Working", enabled=True):
            results = _collect_with_interrupt()
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                print_results(
                    "LAN Discovery & Port Scanner",
                    results,
                    as_json=args.json,
                    formatter=audit_class.format_report,
                )
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(buffer.getvalue())
        print(f"Report saved to: {output_path}")
    elif args.json:
        with _progress_dots("Working", enabled=True, clear_on_done=True):
            results = _collect_with_interrupt()
        print_results("LAN Discovery & Port Scanner", results, as_json=True)
    else:
        _stream_live()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the selected audit or standalone tool command."""
    argv_list = list(sys.argv[1:] if argv is None else argv)

    try:
        tool_key, remaining = _detect_standalone_tool(argv_list)
        if tool_key == "wif":
            return _run_wifi_tool(remaining)
        if tool_key == "trf":
            return _run_traffic_tool(remaining)
        if tool_key == "lan":
            return _run_lan_tool(remaining)

        parser = build_parser()
        args = parser.parse_args(argv_list)

        if args.output is not None:
            output_path = _prepare_output_path(args.output)
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                _run_audit(args, show_progress=True)
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write(buffer.getvalue())
            print(f"Report saved to: {output_path}")
        else:
            _run_audit(args, show_progress=False)
        return 0

    except KeyboardInterrupt:
        print("\nAudit cancelled.", file=sys.stderr)
        return 130

    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
