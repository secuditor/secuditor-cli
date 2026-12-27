# Changelog
All notable changes to **Secuditor CLI** are documented in this file.

---

## [1.3.4] – 2026-12-26 Latest
- Fixed `DomainSettingsAudit` falsely reporting `Winbind directory` on standalone Linux/Kali hosts where `libnss-winbind` is pre-installed in `/etc/nsswitch.conf` without an active `winbindd` runtime pipe
- Fixed `SensitivePathsAudit` flagging benign default Linux webroot HTML pages (`/var/www/html/index*.html`) and MariaDB metadata/engine files (`/var/lib/mysql/debian-*.flag`, `mariadb_upgrade_info`) as High Risk by scanning `/var/www/html`, `/var/lib/mysql`, and `/var/lib/postgresql/*/main` through bounded pattern-filtered directory scans
- Fixed `NetworkSettingsAudit` flagging standard Debian/Linux IPv6 multicast `/etc/hosts` entries (`ff02::1 ip6-allnodes`, `ff02::2 ip6-allrouters`, `ff02::3 ip6-allhosts`, `ff00::0 ip6-mcastprefix`, `fe00::0 ip6-localnet`) as custom redirects
- Fixed `EndpointSecurity` Linux `Auto Screen Lock` falsely reporting `GNOME screensaver lock` on XFCE (Kali default) and other non-GNOME desktops; added desktop-environment-aware checks for XFCE (`xfconf-query` / `xfce4-screensaver`), KDE Plasma (`kscreenlockerrc`), Cinnamon, MATE, and GNOME
- Fixed `SummaryReport` double-counting Linux `AppArmor` / `SELinux` under both `Endpoint Protection` and `Elevation Prompt`; Linux now reports `Endpoint Protection` (`None / No AV / EDR / N/A` when no AV/EDR daemon is running) separately from `Access Control (MAC)` (with matching HTML report section anchor)
- Fixed `SharedFoldersAudit` reporting inactive default `/etc/samba/smb.conf` shares (such as `[homes]`) on Linux hosts where Samba (`smbd`) is not running
- Removed the Windows Defender Credential Guard check from `CredentialIntegrityAudit` and `SummaryReport` (retaining LSASS validation, RunAsPPL, WDigest, SAM/SECURITY hive ACLs, and cached credential auditing)
- Fixed `EndpointSecurity` on Windows 11 24H2–26H2: `Application Control` now verifies `Win32_DeviceGuard.UsermodeCodeIntegrityPolicyEnforcementStatus` (distinguishing `Enforced`, `Audit Only`, and `User-Mode Off` inbox/kernel `.cip` policies), and `PowerShell Hardening` verifies the PowerShell v2 GAC assembly before flagging `PSv2: Installed`

---

## [1.3.3] – 2026-12-26
- Added native Debian / Kali Linux Python packaging (`debian/` with `dh-python`/`pybuild`, `man/secuditor.1`, `MANIFEST.in`, `.gitattributes`) and automated Kali Rolling `.deb` build, Lintian, install smoke-test, and PyPI integrity GitHub Actions workflow
- Added auto-clearing `Working....` progress dots on interactive TTY `stderr` for direct single-check, `-all`, `-wif`, and standalone `--json` runs without polluting `stdout` or piped output
- Updated `System Restore` passing status in `SummaryReport` from `Operates` to `Enforced`
- Hardened offline unit test portability on Linux and Debian `pybuild` environments across Python 3.12–3.15 (104 tests)

---

## [1.3.2] – 2026-12-25
- Added self-contained, offline, XSS-safe HTML report export (`--html` and `--theme dark|light`) for `-all` and all 14 core audit checks via `html_report.py`, featuring a KPI breakdown bar, filterable Summary Report table with section jump links, collapsible audit cards, alert highlighting, live Dark/Light toggle, strict offline CSP, and print/PDF styling
- Fixed `SummaryReport` omitting `SSL/TLS Interception` rows when `Suspicious` or `Unknown` verdicts also include an `"error"` field (such as TLS proxy handshake failures or HKCU MITM root escalation)
- Fixed HTML alert detection for `credential_integrity` (`summary.status`), eliminated false `Alert Detected` badges on clean `shared_folders` (`Exposed Count: 0`), fixed word-boundary matching in HTML negation guards, and added ASCII entity fallback when printing `--html` to non-UTF-8 stdout
- Fixed `SuspiciousProxy` credential redaction when a schemeless password contains `=`, preserved distinct lowercase/uppercase POSIX proxy env vars, and hardened loopback listener verification for non-root macOS (`restricted`) and mixed signed/unowned loopback endpoints
- Added `-v` / `--version` shortcut displaying the Secuditor CLI block-art banner (with automatic ASCII fallback on non-UTF-8 terminals) and version/license/links metadata
- Added TTY-safe progress working dots on `stderr` during `-o` file exports (Lite-style per-module ` -> <Audit>...` for core exports, simple `Working....` animation for standalone `-wif`/`-trf`/`-lan` exports)
- Removed unused CSS rules/variables from `html_report.py` and expanded offline unit test coverage to 104 tests

---

## [1.3.1] – 2026-12-25
- Upgraded `SSLInterception` with Windows HKCU Root CA MITM store auditing (`T1553.004`), multi-target default TLS probing (`www.google.com`, `www.microsoft.com`, `www.cloudflare.com`), fail-closed TLS error handling on configured proxies, tightened proxy parsing/host validation, and anomaly checks for self-signed certificates, `>398`-day lifetimes, deprecated TLS versions (`SSLv2`–`TLSv1.1`), weak cipher suites, and weak keys
- Upgraded `SuspiciousProxy` with unregistered tunnel/Tor/SOCKS listener scanning (`ligolo-ng`, `bore`, `rathole`, Tor/SOCKS ports), authority-scoped plaintext credential redaction and high-risk flagging, Win10/11 WPAD blob parsing, `bypass_list` reporting, direct `winreg` PortProxy lookup, multi-scope non-shadowing env proxy collection, `access_denied` handling for SYSTEM/root listeners, and all-listener legitimacy verification
- Hardened `EndpointSecurity` firewall weak-rule analysis (wildcard `App=*`/`any`, Public `All Ports` & `rpc-epmap`, `DoNotAllowExceptions`, GPO `AllowLocalPolicyMerge`), Windows Defender exclusions (`%windir%`, `%systemroot%`, `%programdata%`, `%public%`, wildcard extensions/processes), and multi-app Office macro policy auditing (`Word`, `Excel`, `PowerPoint`, `Access` across Office `16.0` & `15.0`)
- Hardened `SensitivePaths` with `WRITE_DAC`/`WRITE_OWNER` ACL risk bits and full-file chunked streaming PEM scanning (with 16 MB fail-closed cap), upgraded `SuspiciousProcesses` command-line URL/secret redaction, and upgraded `CredentialIntegrity`/`SharedFolders` Windows DACL evaluation with per-SID deny bitmask tracking
- Added fail-closed System32 `.dll`/`.cpl` resolution in `_utils.py`, shutdown-safe ETW handle snapshotting in `TrafficFlow`, strict IP validation in `GatewayDiscovery`, tightened missing-service detection in `RemoteAccessSettings`, cloud-backed account (`Entra ID` / Microsoft Account) Password Policy evaluation in `SummaryReport`, and `HKCU`/`MITM`/`CA` label formatting in CLI output
- Expanded offline unit test coverage from 91 to 97 tests

---

## [1.3.0] – 2026-12-15
- Added cross-platform `CredentialIntegrity` (`-crd` / `--credentials`) as part of `-all`, covering Windows SAM/SECURITY hive DACLs, Credential Guard, WDigest, LSASS signature & `RunAsPPL`, cached credentials, Linux `/etc/shadow` & `ptrace_scope`, and macOS `dslocal`, Keychain auto-lock, & SIP
- Added `Credential Guard` and `Credential Integrity` rows with MITRE ATT&CK mappings to the executive Summary Report
- Added standalone cross-platform `LanScanner` (`-lan` / `--lan`, excluded from `-all`) with host discovery, TCP/UDP port scanning, port shorthands (`-80`, `-22,80,443`), offline OUI vendor resolution, VPN/APIPA awareness, and subnet clamping
- Added cross-platform compatibility fixes across Windows 10/11, Windows Server 2016–2025, Linux, and modern macOS (non-root macOS `netstat` fallback, `sysadminctl` screen lock, `pwpolicy` XML parsing, `security verify-cert` Keychain fallback, `xattr` quarantine check, symlinked `.app` bundles, Linux SELinux/SSSD/`pam_pwhistory`/`pam_tally2`/POSIX `sbin` PATH, and Windows Server RDP shadow-admin guard)
- Added `PRIVACY.md` documenting local-only data processing and explicit third-party network checks
- Expanded offline unit test coverage to 91 tests

---

## [1.2.2] – 2026-12-14
- Synced parallel audit modules with Secuditor Lite v2.5.0 security detections and hardening
- Added Windows Defender protection status & broad exclusion checks, PowerShell hardening, Application Control, and firewall weak-rule detection to `EndpointSecurity`
- Added `hosts` file tampering detection to `NetworkSettings`
- Upgraded `SuspiciousProcesses` with PE `OriginalFilename` masquerading, token/privilege anomalies, DLL sideloading, PowerShell Base64/obfuscation inspection, and Defender exclusion/service persistence checks
- Improved `SSLInterception`, `SuspiciousProxy`, `SensitivePaths`, `SharedFolders`, `GatewayDiscovery`, `WifiSecurity`, `TrafficFlow`, and `SummaryReport` accuracy

---

## [1.2.1] – 2026-12-10
- Fixed bugs and removed dead code across all core audit modules, standalone tools, and CLI helpers
- Added ASCII divider fallback for non-UTF-8 terminals, standalone tool conflict validation, and safe interrupt handling in `TrafficFlow`
- Expanded mocked regression tests across Windows, Linux, and macOS code paths

---

## [1.2.0] – 2026-12-05
- Added standalone `WifiSecurity` analyzer (`-wif` / `--wifi`, excluded from `-all`) with Windows `wlanapi.dll`, Linux `nmcli`/`iw`, and macOS `system_profiler` backends, RSN/WPA3/PMF parsing, Evil-Twin detection, and dedicated view sub-flags (`-all`, `-sid`, `-cur`, `-sec`, `-ap`, `-scan`)
- Added standalone `TrafficFlow` monitor (`-trf` / `--traffic`, excluded from `-all`) using Windows Kernel ETW when elevated with cross-platform `psutil` fallback, port shorthands (`-80`, `-80,443`), direction/protocol/process filters, live streaming, and Enter/Ctrl+C stop
- Added full `--json` and `-o` / `--output` file export support for standalone tools

---

## [1.1.1] – 2026-12-05
- Added native offline Win32 Authenticode, CatRoot, and MSIX signature verification to `_utils.py` (zero `pywin32`, zero PowerShell overhead)
- Added Windows 11 26H Administrator Protection (shadow-admin) detection and Windows Server Core / Domain Controller awareness across modules
- Hardened subprocess execution with System32 binary path pinning and sanitized `PATH` environment handling
- Updated `README.md` with project logo and full repository structure overview

---

## [1.1.0] – 2026-11-28
- Improved non-root Linux/Kali fallback detection for Host-based Firewall, UEFI Secure Boot (`efivars`, `mokutil`, `bootctl`), Domain Settings (`/etc/nsswitch.conf`), and Password Policy (`pam_unix`, `faillock`)
- Updated Summary Report evaluation to eliminate unnecessary `N/A` results on standard Linux installations

---

## [1.0.0] – 2026-11-27
- Added `SensitivePaths` (`-pth` / `--paths`) for cross-platform sensitive file, credential/key artifact, and ACL/POSIX exposure auditing with temp `.db` noise filtering
- Added `SuspiciousProcesses` (`-prc` / `--processes`) for cross-platform behavioral process anomaly scanning and risk scoring
- Added the executive **Summary Report** table with Pass / Fail / N/A counts and MITRE ATT&CK references at the end of plain-text `secuditor -all` runs
- Added `-o` / `--output <PATH>` to write plain-text or JSON reports to UTF-8 files
- Standardized CLI aliases to `-all` / `--audit` and `-ssl` / `--intercep`

---

## [0.9.0] – 2026-11-24
- Added `GatewayDiscovery` (`-dgm` / `--gateway`) for default gateway discovery, offline OUI vendor fingerprinting, management port checks, NAT, and VPN detection
- Added `SharedFolders` (`-smb` / `--shares`) for Windows SMB/NTFS DACLs, Linux Samba/NFS exports, and macOS `sharing -l` share exposure auditing

---

## [0.8.0] – 2026-11-24
- Added `RemoteAccessSettings` (`-rem` / `--remote`) covering RDP, SSH, SMB, WinRM, DCOM, PowerShell Remoting, Print Spooler, FTP/TFTP, and Bluetooth exposure
- Added `SuspiciousProxy` (`-prx` / `--proxy`) for WinINet/WinHTTP/GNOME/macOS proxy settings, PAC scripts, and local listener verification
- Expanded `DomainAudit`, `PasswordPolicy` (lockout & PIN/biometrics), `EndpointSecurity`, `SSLInterception`, and `SystemSettings`

---

## [0.7.0] – 2026-11-21
- Added `-all` full-suite execution (`FullAudit`) running all audit modules in sequence
- Renamed the System Settings short flag from `-sys` to `-com`
- Improved CLI plain-text report formatting, section dividers, and CLI test coverage

---

## [0.6.0] – 2026-11-21
- Added `SecurityAudit` / `EndpointSecurity` (`-end` / `--endpoint`) for cross-platform AV/EDR, firewall, disk encryption, UAC/MAC/Gatekeeper, and Secure Boot checks
- Added `SSLInterception` (`-ssl`) for two-stage OS trust store vs. public WebPKI (`certifi` / `cryptography`) TLS certificate inspection
- Improved `DomainAudit`, `NetworkSettings`, `PasswordPolicy`, `SystemSettings`, and `_utils.py`

---

## [0.5.0] – 2026-11-21
- Rewrote and hardened core cross-platform audit modules (`DomainAudit`, `InstalledApps`, `NetworkSettings`, `PasswordPolicy`, `SystemSettings`) and shared safe-subprocess utilities (`_utils.py`)
- Added `CONTRIBUTING.md`, `SECURITY.md`, and offline mocked unit tests in `tests/test_audits.py`
