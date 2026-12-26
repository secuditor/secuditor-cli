<a name="top"></a>

<div align="center" style="line-height: 0;">
  <a href="https://github.com/secuditor/secuditor-cli">
    <img src="img/Secuditor-logo-transparent2.png" alt="Secuditor Diagnostic Security Tool logo" width="200" height="200">
  </a>
</div>

<br>

<div align="center">
  <a href="#installation"><kbd>&nbsp;⬇ Installation&nbsp;</kbd></a>&nbsp;&nbsp;
  <a href="#cli-usage"><kbd>&nbsp;CLI Usage&nbsp;</kbd></a>&nbsp;&nbsp;
  <a href="#standalone-tools"><kbd>&nbsp;Standalone Tools&nbsp;</kbd></a>&nbsp;&nbsp;
  <a href="#python-library-usage"><kbd>&nbsp;Python API&nbsp;</kbd></a>&nbsp;&nbsp;
  <a href="#-project-structure"><kbd>&nbsp;Project Structure&nbsp;</kbd></a>&nbsp;&nbsp;
  <a href="#policies--docs"><kbd>&nbsp;Policies &amp; Docs&nbsp;</kbd></a>
</div>

---
<br>

# Secuditor CLI

An open-source, cross-platform Python library and CLI for security diagnostics, configuration auditing, and system inventory across Windows, Linux, and macOS, inspired by Secuditor Lite.

## Installation

Choose **one** installation method — do not install both the `pip` package and the `.deb` package on the same Linux system.

### PyPI (Windows, Linux, macOS)

Requires Python 3.10 or later:

```bash
pip install secuditor
```

### Debian / Kali Linux (`.deb`)

Download the latest `.deb` package and `SHA256SUMS` from [GitHub Releases](https://github.com/secuditor/secuditor-cli/releases/latest), then verify and install:

```bash
sha256sum -c SHA256SUMS
sudo apt install ./secuditor_*_all.deb
```

> **Note (`pip` vs. `.deb` conflict):** Use either `pip` **or** the `.deb` package, not both together. On Debian/Kali Linux, `pip` installs into `~/.local/` or `/usr/local/`, which take precedence over the `.deb` package's `/usr/bin/secuditor` and `/usr/lib/python3/dist-packages/` in `$PATH` and Python's import path — causing an older `pip` install to shadow the `.deb` version. Before switching methods, remove the previous installation (`pip uninstall secuditor` before installing `.deb`, or `sudo apt remove secuditor` before installing via `pip`) and run `hash -r`.

## CLI Usage

Run a single audit module or `-all` / `--audit` to run the full suite:

| Short&nbsp;Flag | Long&nbsp;Flag&nbsp;Alias | Description |
| --- | --- | --- |
| `-com` | `--system` | System specifications, firmware, memory, GPU, and connected hardware |
| `-end` | `--endpoint` | Endpoint security settings (Defender, firewall, BitLocker/LUKS/FileVault, UAC, MAC, etc.) |
| `-rem` | `--remote` | Remote access services, protocols (RDP, SSH, SMB, WinRM, DCOM), and Bluetooth exposure |
| `-smb` | `--shares` | Shared folders, network exports (SMB/Samba/NFS), and access permissions |
| `-pth` | `--paths` | Sensitive files, credential/key artifacts, and permission exposure scan |
| `-prc` | `--processes` | Running processes behavioral security scan with risk scoring |
| `-net` | `--network` | Network adapters, IPs, gateways, DNS, DHCP, and Wi-Fi |
| `-dgm` | `--gateway` | Default gateway discovery, management ports, NAT, and VPN |
| `-app` | `--apps` | Installed applications inventory |
| `-dsa` | `--domain` | Domain affiliation, users, LAPS, NTLM, and NTP |
| `-pwd` | `--password` | Password policy, lockout settings, and PIN/biometrics |
| `-crd` | `--credentials` | Credential integrity (SAM/shadow ACLs, LSASS/ptrace, Credential Guard, cached creds) |
| `-prx` | `--proxy` | System/environment proxy settings, PAC scripts, and local proxy listeners |
| `-ssl` | `--intercep` | SSL/TLS interception and certificate trust inspection |
| `-all` | `--audit` | Run all 14 audits in sequence |

### Options

| Option&nbsp;/&nbsp;Argument | Description |
| --- | --- |
| `--json` | Output results as structured JSON to stdout (or to the file given by `-o`) |
| `--html` | Output core audit results as a self-contained offline HTML report (supports Dark/Light toggle, search/filter, and print/PDF) |
| `--theme dark\|light` | Initial color theme for `--html` output *(default: `dark`; core checks only)* |
| `-o PATH` / `--output PATH` | Write plain-text, JSON, or HTML output to a UTF-8 file instead of stdout (creates missing parent directories) |
| `-v` / `--version` | Show the Secuditor CLI banner and installed version, then exit |
| `-h` / `--help` | Show CLI usage help, available audit flags, and options, then exit |

- Plain-text `secuditor -all` prints each audit section followed by a **Summary Report** table with Pass / Fail / N/A counts and MITRE ATT&CK references.
- JSON `secuditor -all --json` outputs a single JSON object containing all 14 audit module results keyed by module name.
- HTML `secuditor -all --html -o report.html` generates a self-contained, offline, XSS-safe HTML report with a KPI summary bar, filterable Summary Report table with jump links, collapsible module cards, Dark/Light theme toggle, and print/PDF styling (also works for individual core checks such as `secuditor -end --html -o endpoint.html`).

### Examples

```bash
secuditor -all
secuditor -all -o report.txt
secuditor -all --json
secuditor -all --json -o report.json
secuditor -all --html -o report.html
secuditor -all --html --theme light -o report.html

secuditor -smb
secuditor -end
secuditor -end --html -o endpoint.html
secuditor -prc

secuditor -v
secuditor --help
```

### HTML Report Example

<div align="center">
  <img src="img/secuditor-cli-html-report.png" alt="Secuditor CLI HTML Security Audit Report" />
</div>

## Standalone Tools

The following independent modules are included in `secuditor` for focused diagnostics and live monitoring. They are **not** executed during `secuditor -all` and have their own dedicated sub-flags (`secuditor -wif -h`, `secuditor -trf -h`, `secuditor -lan -h`). All support `--json` and `-o <PATH>`.

### Wi-Fi Security Analyzer (`-wif` / `--wifi`)

Read-only wireless security inspection across Windows (`wlanapi.dll`), Linux (`nmcli`/`iw`), and macOS (`system_profiler`) — parses WPA2/WPA3/OWE/PMF/TKIP/WEP encryption, detects Evil-Twin / downgrade anomalies, and never reads saved Wi-Fi passwords.

| Sub-Flag | Long&nbsp;Flag&nbsp;Alias | Description |
| --- | --- | --- |
| `-all` | `--all` | Full Wi-Fi audit: adapters, active connection, warnings, and nearby AP table *(default)* |
| `-sid` | `--ssid` | Show only detected Wi-Fi SSIDs (active and nearby) |
| `-cur` | `--current` | Show only the currently connected Wi-Fi link |
| `-sec` | `--security` | Show only security warnings, Evil-Twin alerts, and weak/insecure networks |
| `-ap` | `--nearby` | Show only the nearby Access Points table |
| `-scan` | `--rescan` | Modifier: trigger an active radio rescan before reading (combinable with any view) |

```bash
secuditor -wif -all -o report.txt
secuditor -wif -sid
secuditor -wif -sec --json -o wifi_risks.json
secuditor -wif -all -scan
```

### Traffic Flow Monitor (`-trf` / `--traffic`)

Read-only network flow monitor capturing connection metadata only (PID, process, protocol, IPs, ports, direction — never packet payloads). Uses real-time Windows Kernel ETW (`Microsoft-Windows-Kernel-Network`) when elevated and falls back automatically to cross-platform `psutil` polling.

| Sub-Flag | Long&nbsp;Flag&nbsp;Alias | Description |
| --- | --- | --- |
| `-all` | `--all` | Monitor all non-noise ports *(default, 10s capture window)* |
| `-80`, `-443`, `-80,443` | `-p`, `--ports` | Filter to specific port(s) (`1–65535`) using shorthand or `-p` |
| `-in` / `-out` / `-lan` | `--inbound` / `--outbound` / `--lan` | Filter by traffic direction |
| `-tcp` / `-udp` | `--tcp` / `--udp` | Filter by transport protocol |
| `-proc NAME` | `--process NAME` | Filter flows by process name substring (e.g. `chrome`, `python`) |
| `-t SEC` | `--time SEC` | Capture duration in seconds *(default: `10`; `0` = continuous until Ctrl+C)* |
| `-live` | `--live` | Stream live `[FLOW]` lines until Ctrl+C (shorthand for `-t 0`) |

```bash
secuditor -trf -all -o report.txt
secuditor -trf -80
secuditor -trf -443 -out -t 15
secuditor -trf -all -live
secuditor -trf -proc python --json -o py_traffic.json
```

### LAN Discovery & Port Scanner (`-lan` / `--lan`)

Cross-platform local-network host discovery and TCP/UDP port scanner across Windows, Linux, and macOS with offline OUI vendor resolution, ARP/neighbor harvesting, VPN/APIPA awareness, and automatic subnet clamping (max 512 hosts). **Active network scanner — run only on networks you own or are authorized to audit.**

| Sub-Flag | Long&nbsp;Flag&nbsp;Alias | Description |
| --- | --- | --- |
| `-all` | `--all` | Discover hosts and scan all common TCP/UDP ports *(default)* |
| `-host` | `--hosts-only` / `--no-ports` | Discover live hosts only (skip per-host port scanning) |
| `-sub CIDR` | `--subnet CIDR` | Target a specific IPv4 subnet (e.g. `192.168.1.0/24`; max 512 hosts) |
| `-80`, `-22,80,443` | `-p`, `--ports` | Scan specific port(s) (`1–65535`) using shorthand or `-p` |
| `-tcp` / `-udp` | `--tcp` / `--udp` | Restrict port scanning to TCP only or UDP only |

```bash
secuditor -lan
secuditor -lan -host
secuditor -lan -sub 192.168.1.0/24 -22,80,443 -tcp
secuditor -lan --json -o lan_devices.json
```

## Python Library Usage

Audit classes are lazily loaded from `secuditor` and expose an `.audit()` method returning a structured dictionary:

```python
from secuditor import (
    SystemSettings,
    SecurityAudit,
    RemoteAccessSettings,
    SharedFolders,
    SensitivePaths,
    SuspiciousProcesses,
    NetworkSettings,
    GatewayDiscovery,
    InstalledApps,
    DomainAudit,
    PasswordPolicy,
    CredentialIntegrity,
    SuspiciousProxy,
    SSLInterception,
    FullAudit,
    WifiSecurity,
    TrafficFlow,
    LanScanner,
)

report = DomainAudit().audit()
print(report["affiliation"])

full_report = FullAudit().audit()
print(list(full_report.keys()))

wifi_ssids = WifiSecurity().audit(view="ssid")
flows = TrafficFlow().audit(ports=[80, 443], duration=5)
lan_hosts = LanScanner().audit(do_port_scan=False)
```

## 📁 Project Structure

```text
secuditor-cli/                        # Main repository root
│
├── img/                              # Documentation screenshots & logo
│
├── src/
│   └── secuditor/                    # Cross-platform Python library & CLI package
│       ├── __init__.py               # Public lazy-loaded exports & package version
│       ├── _utils.py                 # Safe subprocess, registry & native Win32 helpers
│       ├── cli.py                    # CLI argument parser, FullAudit & output formatting
│       ├── html_report.py            # Self-contained offline HTML report builder (--html)
│       ├── summary_report.py         # Executive Summary Report builder & table formatter
│       ├── system_settings.py        # System specifications, firmware, memory & hardware
│       ├── endpoint_security.py      # AV/EDR, firewall, encryption, UAC, MAC & Secure Boot
│       ├── remote_access.py          # RDP, SSH, SMB, WinRM, DCOM, PKU2U & Bluetooth
│       ├── shared_folders.py         # SMB/Samba/NFS shares & access permissions
│       ├── sensitive_paths.py        # Sensitive files, ACL/POSIX exposure & SYSVOL scan
│       ├── suspicious_processes.py   # Behavioral process anomaly & LOLBin scanner
│       ├── network_settings.py       # Adapters, IPs, gateways, DNS, DHCP & Wi-Fi
│       ├── gateway_discovery.py      # Default gateway, management ports, NAT & VPN
│       ├── installed_apps.py         # Installed applications inventory
│       ├── domain_settings.py        # Domain/workgroup affiliation, users, LAPS & NTLM
│       ├── password_policy.py        # Password policy, lockout & PIN/biometrics
│       ├── credential_integrity.py   # Credential store ACLs, LSASS/ptrace & cached creds
│       ├── suspicious_proxy.py       # System/WinHTTP/env proxies, PAC & local listeners
│       ├── ssl_interception.py       # Two-stage TLS certificate & interception inspection
│       ├── wifi_security.py          # Standalone Wi-Fi Security Analyzer (-wif)
│       ├── traffic_flow.py           # Standalone hybrid ETW/psutil Traffic Flow monitor (-trf)
│       └── lan_scanner.py            # Standalone LAN Discovery & Port Scanner (-lan)
│
├── tests/                            # Offline mocked unit test suite
│   ├── test_audits.py                # Cross-platform audit & summary report tests
│   ├── test_cli.py                   # CLI flags, output & JSON/text formatting tests
│   └── test_imports.py               # Public API & version consistency tests
│
├── CHANGELOG.md                      # Release history
├── CONTRIBUTING.md                   # Contribution guidelines
├── LICENSE                           # MIT License
├── PRIVACY.md                        # Privacy policy
├── pyproject.toml                    # Package metadata, dependencies & build config
├── README.md                         # Project overview & usage guide
└── SECURITY.md                       # Security policy & vulnerability reporting
```

## Policies & Docs

### Notes

- All core audit modules (including `-all`), `-wif`, and `-trf` are strictly read-only and never modify system, registry, or policy configuration.
- Standalone `-lan` performs active local-network host/port probing and is excluded from `-all`; run it only on networks you own or are authorized to audit.
- Certain checks (such as `secedit` policy export, BitLocker, LAPS, ACLs, or protected process inspection on Windows, and root-owned configs, firewall rules, or PAM policies on Linux/macOS) may require elevated privileges and report `unknown` or `unavailable` otherwise.
- Supported on Windows, Linux, and macOS with Python 3.10+.

### Brand Notice

The Secuditor name, logos, and original branding elements are the property of Menahem Levinski and are not covered by the MIT License. 
Permission to use these branding elements in modified or redistributed versions of the software is not granted. 
This notice does not restrict the rights granted under the MIT License to use, modify, and redistribute the software itself.

### License

MIT License — see [LICENSE](https://github.com/secuditor/secuditor-cli/blob/main/LICENSE) for details.

### Documentation

- [Changelog](https://github.com/secuditor/secuditor-cli/blob/main/CHANGELOG.md)
- [Privacy Policy](https://github.com/secuditor/secuditor-cli/blob/main/PRIVACY.md)
- [Security Policy](https://github.com/secuditor/secuditor-cli/blob/main/SECURITY.md)

### Ethical Use

**Secuditor CLI** is intended solely for lawful and authorized use.
You must obtain explicit permission from the network owner before scanning, auditing, or testing any systems.
The author assumes no liability for misuse or for actions that violate applicable laws or organizational policies.
Use responsibly and in compliance with local laws and regulations.

### Info

Website: [secuditor.com](https://secuditor.com/)

---

<br>
<p align="center">
© 2026 Menahem Levinski. All rights reserved.
<a href="#top">🔝</a>
</p>
