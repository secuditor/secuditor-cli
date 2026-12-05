<a name="top"></a>

<div align="center" style="line-height: 0;">
  <a href="https://github.com/secuditor/secuditor-cli">
    <img src="img/Secuditor-logo-transparent2.png" alt="Secuditor Diagnostic Security Tool logo" width="200" height="200">
  </a>
</div>

<br>

# Secuditor CLI

An open-source, cross-platform Python library and CLI for security diagnostics, configuration auditing, and system inventory across Windows, Linux, and macOS, inspired by Secuditor Lite.

## Installation

Requires Python 3.10 or later:

```bash
pip install secuditor
```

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
| `-prx` | `--proxy` | System/environment proxy settings, PAC scripts, and local proxy listeners |
| `-ssl` | `--intercep` | SSL/TLS interception and certificate trust inspection |
| `-all` | `--audit` | Run all 13 audits in sequence |

### Options

| Option&nbsp;/&nbsp;Argument | Description |
| --- | --- |
| `--json` | Output results as structured JSON to stdout (or to the file given by `-o`) |
| `-o PATH` / `--output PATH` | Write plain-text or JSON output to a UTF-8 file instead of stdout (creates missing parent directories) |
| `--version` | Show the installed `secuditor` version and exit |
| `-h` / `--help` | Show CLI usage help, available audit flags, and options, then exit |

- Plain-text `secuditor -all` prints each audit section followed by a **Summary Report** table with Pass / Fail / N/A counts and MITRE ATT&CK references.
- JSON `secuditor -all --json` outputs a single JSON object containing all 13 audit module results keyed by module name.

### Examples

```bash
secuditor -all
secuditor -all -o report.txt
secuditor -all --json
secuditor -all --json -o report.json

secuditor -smb
secuditor -end
secuditor -prc

secuditor --version
secuditor --help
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
    SuspiciousProxy,
    SSLInterception,
    FullAudit,
)

report = DomainAudit().audit()
print(report["affiliation"])

full_report = FullAudit().audit()
print(list(full_report.keys()))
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
│       ├── suspicious_proxy.py       # System/WinHTTP/env proxies, PAC & local listeners
│       └── ssl_interception.py       # Two-stage TLS certificate & interception inspection
│
├── tests/                            # Offline mocked unit test suite
│   ├── test_audits.py                # Cross-platform audit & summary report tests
│   ├── test_cli.py                   # CLI flags, output & JSON/text formatting tests
│   └── test_imports.py               # Public API & version consistency tests
│
├── CONTRIBUTING.md                   # Contribution guidelines
├── LICENSE                           # MIT License
├── pyproject.toml                    # Package metadata, dependencies & build config
├── README.md                         # Project overview & usage guide
└── SECURITY.md                       # Security policy & vulnerability reporting
```

## Notes

- All checks are strictly read-only and do not modify system, registry, or policy configuration.
- Certain checks (such as `secedit` policy export, BitLocker, LAPS, ACLs, or protected process inspection on Windows, and root-owned configs, firewall rules, or PAM policies on Linux/macOS) may require elevated privileges and report `unknown` or `unavailable` otherwise.
- Supported on Windows, Linux, and macOS with Python 3.10+.

## License

MIT License — see [LICENSE](https://github.com/secuditor/secuditor-cli/blob/main/LICENSE) for details.

## Info

Website: [secuditor.com](https://secuditor.com/)

---

<br>
<p align="center">
© 2026 Menahem Levinski. All rights reserved.
<a href="#top">🔝</a>
</p>
