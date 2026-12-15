import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from secuditor.cli import build_parser, main, print_results


class TestCLI(unittest.TestCase):
    def test_cli_accepts_audit_flags(self):
        cases = [
            ("-dsa", "dsa"),
            ("-end", "end"),
            ("-rem", "rem"),
            ("-smb", "smb"),
            ("-pth", "pth"),
            ("-prc", "prc"),
            ("-net", "net"),
            ("-dgm", "dgm"),
            ("-app", "app"),
            ("-pwd", "pwd"),
            ("-crd", "crd"),
            ("-prx", "prx"),
            ("-ssl", "ssl"),
            ("-com", "com"),
            ("-all", "all"),
            ("--domain", "dsa"),
            ("--endpoint", "end"),
            ("--remote", "rem"),
            ("--shares", "smb"),
            ("--paths", "pth"),
            ("--processes", "prc"),
            ("--network", "net"),
            ("--gateway", "dgm"),
            ("--apps", "app"),
            ("--password", "pwd"),
            ("--credentials", "crd"),
            ("--proxy", "prx"),
            ("--intercep", "ssl"),
            ("--system", "com"),
            ("--audit", "all"),
        ]
        parser = build_parser()
        for flag, expected in cases:
            with self.subTest(flag=flag):
                args = parser.parse_args([flag])
                self.assertEqual(args.audit, expected)
                self.assertFalse(args.json)

    def test_json_option(self):
        args = build_parser().parse_args(["-net", "--json"])
        self.assertEqual(args.audit, "net")
        self.assertTrue(args.json)
        self.assertIsNone(args.output)

    def test_output_option(self):
        parser = build_parser()
        args_short = parser.parse_args(["-all", "--json", "-o", "audit.json"])
        self.assertEqual(args_short.audit, "all")
        self.assertTrue(args_short.json)
        self.assertEqual(args_short.output, "audit.json")

        args_long = parser.parse_args(["-end", "--output", "reports/end.txt"])
        self.assertEqual(args_long.audit, "end")
        self.assertFalse(args_long.json)
        self.assertEqual(args_long.output, "reports/end.txt")

    def test_requires_exactly_one_audit_flag(self):
        parser = build_parser()
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parser.parse_args([])
            with self.assertRaises(SystemExit):
                parser.parse_args(["-dsa", "-net"])
            with self.assertRaises(SystemExit):
                parser.parse_args(["-pas"])
            with self.assertRaises(SystemExit):
                parser.parse_args(["-sys"])
            with self.assertRaises(SystemExit):
                parser.parse_args(["-d"])

    def test_main_invokes_audit_and_prints_json(self):
        class FakeAudit:
            def audit(self):
                return {"platform": "TestOS", "ok": True}

        stdout = io.StringIO()
        with patch("secuditor.cli.import_module") as mock_import:
            mock_import.return_value.DomainAudit = FakeAudit
            with contextlib.redirect_stdout(stdout):
                exit_code = main(["-dsa", "--json"])

        self.assertEqual(exit_code, 0)
        self.assertEqual(
            json.loads(stdout.getvalue()),
            {"platform": "TestOS", "ok": True},
        )

    def test_main_all_runs_all_audits_in_requested_order(self):
        called_order = []

        def fake_import(module_name, package=None):
            called_order.append(module_name)

            class FakeAudit:
                def audit(self):
                    return {"module": module_name}

            mod = type("FakeMod", (), {})()
            for _, cls_name, _ in [
                (".domain_settings", "DomainAudit", ""),
                (".endpoint_security", "SecurityAudit", ""),
                (".remote_access", "RemoteAccessSettings", ""),
                (".shared_folders", "SharedFolders", ""),
                (".sensitive_paths", "SensitivePaths", ""),
                (".suspicious_processes", "SuspiciousProcesses", ""),
                (".network_settings", "NetworkSettings", ""),
                (".gateway_discovery", "GatewayDiscovery", ""),
                (".installed_apps", "InstalledApps", ""),
                (".password_policy", "PasswordPolicy", ""),
                (".credential_integrity", "CredentialIntegrity", ""),
                (".ssl_interception", "SSLInterception", ""),
                (".suspicious_proxy", "SuspiciousProxy", ""),
                (".system_settings", "SystemSettings", ""),
            ]:
                setattr(mod, cls_name, FakeAudit)
            return mod

        stdout = io.StringIO()
        with patch("secuditor.cli.import_module", side_effect=fake_import):
            with contextlib.redirect_stdout(stdout):
                exit_code = main(["-all", "--json"])

        self.assertEqual(exit_code, 0)
        expected_modules = [
            ".system_settings",
            ".endpoint_security",
            ".remote_access",
            ".shared_folders",
            ".sensitive_paths",
            ".suspicious_processes",
            ".network_settings",
            ".gateway_discovery",
            ".installed_apps",
            ".domain_settings",
            ".password_policy",
            ".credential_integrity",
            ".suspicious_proxy",
            ".ssl_interception",
        ]
        self.assertEqual(called_order, expected_modules)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(
            list(payload.keys()),
            [m.lstrip(".") for m in expected_modules],
        )
        self.assertNotIn("summary_report", payload)
        self.assertNotIn("wifi_security", payload)
        self.assertNotIn("traffic_flow", payload)
        self.assertNotIn("lan_scanner", payload)

    def test_main_all_plain_text_prints_summary_report_at_end(self):
        def fake_import(module_name, package=None):
            class FakeAudit:
                def audit(self):
                    return {"platform": "Windows", "hostname": "TESTHOST"}

            mod = type("FakeMod", (), {})()
            for _, cls_name, _ in [
                (".domain_settings", "DomainAudit", ""),
                (".endpoint_security", "SecurityAudit", ""),
                (".remote_access", "RemoteAccessSettings", ""),
                (".shared_folders", "SharedFolders", ""),
                (".sensitive_paths", "SensitivePaths", ""),
                (".suspicious_processes", "SuspiciousProcesses", ""),
                (".network_settings", "NetworkSettings", ""),
                (".gateway_discovery", "GatewayDiscovery", ""),
                (".installed_apps", "InstalledApps", ""),
                (".password_policy", "PasswordPolicy", ""),
                (".credential_integrity", "CredentialIntegrity", ""),
                (".ssl_interception", "SSLInterception", ""),
                (".suspicious_proxy", "SuspiciousProxy", ""),
                (".system_settings", "SystemSettings", ""),
            ]:
                setattr(mod, cls_name, FakeAudit)
            return mod

        stdout = io.StringIO()
        with patch("secuditor.cli.import_module", side_effect=fake_import):
            with contextlib.redirect_stdout(stdout):
                exit_code = main(["-all"])

        self.assertEqual(exit_code, 0)
        rendered = stdout.getvalue()
        idx_ssl = rendered.rfind("Secuditor SSL Interception Audit")
        idx_summary = rendered.rfind("Summary Report")
        self.assertGreater(idx_ssl, 0)
        self.assertGreater(idx_summary, idx_ssl)
        self.assertIn("Security Element", rendered[idx_summary:])
        self.assertIn("MITRE ATT&CK", rendered[idx_summary:])

    def test_print_results_formats_inline_list_dicts_multiline_and_acronyms(self):
        sample = {
            "adapters": [
                {
                    "name": "Ethernet 2",
                    "mac_address": "aa:bb:cc:dd:ee:ff",
                    "addresses": [
                        {"ip": "192.168.1.10", "version": 4},
                    ],
                }
            ],
            "ntp": {"value": "Line 1\nLine 2"},
            "hardware": {"Hardware": {"Printers": {"status": "available", "devices": []}}},
        }
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            print_results("Sample", sample, as_json=False)
        rendered = stdout.getvalue()
        self.assertIn("  - Name: Ethernet 2", rendered)
        self.assertIn("    MAC Address: aa:bb:cc:dd:ee:ff", rendered)
        self.assertIn("      - IP: 192.168.1.10", rendered)
        self.assertIn("    Line 1\n    Line 2", rendered)
        self.assertIn("Hardware:\n  Printers:", rendered)

    def test_main_output_writes_json_file_and_creates_parent_dirs(self):
        class FakeAudit:
            def audit(self):
                return {"platform": "TestOS", "ok": True, "dash": "–"}

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "nested", "dir", "domain.json")
            stdout = io.StringIO()
            with patch("secuditor.cli.import_module") as mock_import:
                mock_import.return_value.DomainAudit = FakeAudit
                with contextlib.redirect_stdout(stdout):
                    exit_code = main(["-dsa", "--json", "-o", out_path])

            self.assertEqual(exit_code, 0)
            self.assertIn("Report saved to:", stdout.getvalue())
            self.assertTrue(os.path.isfile(out_path))
            with open(out_path, encoding="utf-8") as fh:
                saved = json.load(fh)
            self.assertEqual(saved, {"platform": "TestOS", "ok": True, "dash": "–"})

    def test_main_all_output_writes_plain_text_with_summary_report(self):
        def fake_import(module_name, package=None):
            class FakeAudit:
                def audit(self):
                    return {"platform": "Windows", "hostname": "TESTHOST"}

            mod = type("FakeMod", (), {})()
            for _, cls_name, _ in [
                (".domain_settings", "DomainAudit", ""),
                (".endpoint_security", "SecurityAudit", ""),
                (".remote_access", "RemoteAccessSettings", ""),
                (".shared_folders", "SharedFolders", ""),
                (".sensitive_paths", "SensitivePaths", ""),
                (".suspicious_processes", "SuspiciousProcesses", ""),
                (".network_settings", "NetworkSettings", ""),
                (".gateway_discovery", "GatewayDiscovery", ""),
                (".installed_apps", "InstalledApps", ""),
                (".password_policy", "PasswordPolicy", ""),
                (".ssl_interception", "SSLInterception", ""),
                (".suspicious_proxy", "SuspiciousProxy", ""),
                (".system_settings", "SystemSettings", ""),
            ]:
                setattr(mod, cls_name, FakeAudit)
            return mod

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "full_audit.txt")
            stdout = io.StringIO()
            with patch("secuditor.cli.import_module", side_effect=fake_import):
                with contextlib.redirect_stdout(stdout):
                    exit_code = main(["-all", "--output", out_path])

            self.assertEqual(exit_code, 0)
            self.assertIn("Report saved to:", stdout.getvalue())
            with open(out_path, encoding="utf-8") as fh:
                content = fh.read()
            self.assertIn("Secuditor SSL Interception Audit", content)
            self.assertIn("Summary Report – TESTHOST", content)
            self.assertIn("MITRE ATT&CK", content)

    def test_main_output_rejects_existing_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            stderr = io.StringIO()
            with patch("secuditor.cli.import_module") as mock_import:
                with contextlib.redirect_stderr(stderr):
                    exit_code = main(["-dsa", "-o", tmpdir])

            self.assertEqual(exit_code, 1)
            self.assertIn("Output path is a directory", stderr.getvalue())
            mock_import.assert_not_called()

    def test_wifi_standalone_flags_dispatch_and_output(self):
        calls = []

        class FakeWifi:
            def audit(self, view="all", active_rescan=False):
                calls.append((view, active_rescan))
                return {
                    "platform": "Linux",
                    "hostname": "TESTHOST",
                    "status": "ok",
                    "view": view,
                    "active_ssids": ["CorpWiFi"],
                    "nearby_ssids": ["CorpWiFi", "Guest"],
                }

            @classmethod
            def format_report(cls, report):
                return f"WIFI VIEW={report['view']}"

        for argv, expected_call in (
            (["-wif", "-sid", "--json"], ("ssid", False)),
            (["-wif", "-cur"], ("current", False)),
            (["-wif", "-sec"], ("security", False)),
            (["-wif", "-ap"], ("nearby", False)),
            (["-wif", "-all", "-scan"], ("all", True)),
            (["--wifi"], ("all", False)),
        ):
            with self.subTest(argv=argv):
                calls.clear()
                stdout = io.StringIO()
                with patch("secuditor.cli.import_module") as mock_import:
                    mock_import.return_value.WifiSecurity = FakeWifi
                    with contextlib.redirect_stdout(stdout):
                        exit_code = main(argv)
                self.assertEqual(exit_code, 0)
                self.assertEqual(calls, [expected_call])

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "wifi.json")
            stdout = io.StringIO()
            with patch("secuditor.cli.import_module") as mock_import:
                mock_import.return_value.WifiSecurity = FakeWifi
                with contextlib.redirect_stdout(stdout):
                    exit_code = main(["-wif", "-sid", "--json", "-o", out_path])
            self.assertEqual(exit_code, 0)
            with open(out_path, encoding="utf-8") as fh:
                saved = json.load(fh)
            self.assertEqual(saved["view"], "ssid")
            self.assertEqual(saved["active_ssids"], ["CorpWiFi"])

    def test_traffic_standalone_port_shorthand_filters_and_validation(self):
        captured_kwargs = []

        class FakeTraffic:
            def audit(self, **kwargs):
                captured_kwargs.append(kwargs)
                return {
                    "platform": "Windows",
                    "hostname": "TESTHOST",
                    "mode": "User-mode polling",
                    "interface": "Ethernet",
                    "local_ip": "192.168.1.10",
                    "subnet": "192.168.1.0/24",
                    "duration_seconds": kwargs.get("duration", 10.0),
                    "elapsed_seconds": 0.1,
                    "filters": {"ports": kwargs.get("ports") or "all"},
                    "flow_count": 0,
                    "flows": [],
                    "limitations": [],
                }

            @staticmethod
            def format_flow_line(flow, arrow="->"):
                return f"[FLOW] {flow}"

            @classmethod
            def format_report(cls, report):
                return "TRAFFIC REPORT"

        stdout = io.StringIO()
        with patch("secuditor.cli.import_module") as mock_import:
            mock_import.return_value.TrafficFlow = FakeTraffic
            with contextlib.redirect_stdout(stdout):
                rc1 = main(["-trf", "-80", "--json"])
                rc2 = main(["-trf", "-80,443", "-out", "-tcp", "-proc", "chrome", "-t", "5", "--json"])
                rc3 = main(["-trf", "-all", "-live", "--json"])

        self.assertEqual((rc1, rc2, rc3), (0, 0, 0))
        self.assertEqual(captured_kwargs[0]["ports"], [80])
        self.assertEqual(captured_kwargs[0]["duration"], 10.0)
        self.assertEqual(captured_kwargs[1]["ports"], [80, 443])
        self.assertEqual(captured_kwargs[1]["directions"], ["OUT"])
        self.assertEqual(captured_kwargs[1]["protocols"], ["TCP"])
        self.assertEqual(captured_kwargs[1]["process"], "chrome")
        self.assertEqual(captured_kwargs[1]["duration"], 5.0)
        self.assertIsNone(captured_kwargs[2]["ports"])
        self.assertEqual(captured_kwargs[2]["duration"], 0.0)

        # Invalid port > 65535 returns error code 1
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc_bad = main(["-trf", "-70000"])
        self.assertEqual(rc_bad, 1)
        self.assertIn("Port must be between 1 and 65535", stderr.getvalue())

        # Combining -all with a port shorthand fails argument parsing
        stderr2 = io.StringIO()
        with contextlib.redirect_stderr(stderr2):
            with self.assertRaises(SystemExit):
                main(["-trf", "-all", "-80"])

    def test_enter_to_stop_triggers_stop_event_on_enter(self):
        import sys
        import threading
        from secuditor.cli import _enter_to_stop

        class FakeTTY:
            def isatty(self):
                return True

            def readline(self):
                return "\n"

        stop_event = threading.Event()
        if sys.platform == "win32":
            with (
                patch("sys.stdin", FakeTTY()),
                patch("msvcrt.kbhit", side_effect=[True]),
                patch("msvcrt.getwch", return_value="\r"),
            ):
                with _enter_to_stop(stop_event):
                    stop_event.wait(1.0)
        else:
            fake_tty = FakeTTY()
            with (
                patch("sys.stdin", fake_tty),
                patch("select.select", return_value=([fake_tty], [], [])),
            ):
                with _enter_to_stop(stop_event):
                    stop_event.wait(1.0)
        self.assertTrue(stop_event.is_set())

    def test_cli_divider_fallback_conflict_detection_and_traffic_interrupt(self):
        from secuditor.cli import _detect_standalone_tool, _parse_ports_list, _print_value

        # 1. Non-UTF-8 stdout falls back to ASCII '-' instead of raising UnicodeEncodeError
        class AsciiBuffer(io.StringIO):
            encoding = "ascii"

            def write(self, s):
                s.encode("ascii")
                return super().write(s)

        ascii_out = AsciiBuffer()
        with contextlib.redirect_stdout(ascii_out):
            _print_value({"Resources": {"CPU": "Test"}})
        self.assertIn("-" * 50, ascii_out.getvalue())

        # 2. Conflicting standalone tools are rejected (returns None)
        tool, rem = _detect_standalone_tool(["-wif", "-trf"])
        self.assertIsNone(tool)
        self.assertEqual(rem, ["-wif", "-trf"])

        # 3. Empty port list and NaN duration fail validation
        with self.assertRaises(ValueError):
            _parse_ports_list([""])
        with self.assertRaises(ValueError):
            _parse_ports_list([","])

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc_nan = main(["-trf", "-t", "nan"])
        self.assertEqual(rc_nan, 1)

        # 4. Ctrl+C in -trf --json still emits flows collected via on_flow
        class InterruptingTraffic:
            system = "Linux"

            def audit(self, **kwargs):
                cb = kwargs.get("on_flow")
                if cb:
                    cb({"protocol": "TCP", "direction": "OUT", "pid": 1, "process": "curl", "source": "10.0.0.2:50000", "destination": "1.1.1.1:443", "detail": "ESTABLISHED"})
                raise KeyboardInterrupt()

            @classmethod
            def format_report(cls, report):
                return f"flows={report['flow_count']}"

        json_out = io.StringIO()
        with patch("secuditor.cli.import_module") as mock_import:
            mock_import.return_value.TrafficFlow = InterruptingTraffic
            with contextlib.redirect_stdout(json_out):
                rc_int = main(["-trf", "-live", "--json"])
        self.assertEqual(rc_int, 0)
        parsed = json.loads(json_out.getvalue())
        self.assertEqual(parsed["flow_count"], 1)
        self.assertEqual(parsed["flows"][0]["process"], "curl")

    def test_lan_standalone_flags_port_shorthand_output_and_trf_lan_non_collision(self):
        from secuditor.cli import _detect_standalone_tool

        # 1. `-trf -lan` must stay routed to Traffic Flow with LAN direction filter
        tool, rem = _detect_standalone_tool(["-trf", "-lan", "-t", "2"])
        self.assertEqual(tool, "trf")
        self.assertEqual(rem, ["-lan", "-t", "2"])

        # Conflicting standalone tools must be rejected
        for bad in (["-wif", "-lan"], ["-lan", "-trf"], ["-lan", "-wif"]):
            t, _ = _detect_standalone_tool(bad)
            self.assertIsNone(t)

        # 2. `-lan` with subnet, port shorthand, protocol filter, and --json
        captured_kwargs = []

        class FakeLanScanner:
            system = "Linux"

            def audit(self, **kwargs):
                captured_kwargs.append(kwargs)
                return {
                    "platform": "Linux",
                    "interface": "eth0",
                    "local_ip": "192.168.1.10",
                    "local_mac": "00:11:22:33:44:55",
                    "default_gateways": ["192.168.1.1"],
                    "subnet": kwargs.get("subnet") or "192.168.1.0/24",
                    "vpn_active": False,
                    "apipa": False,
                    "port_scan": kwargs.get("do_port_scan", True),
                    "protocols": kwargs.get("protocols") or ["TCP", "UDP"],
                    "ports_scanned": kwargs.get("ports") or [],
                    "stopped_early": False,
                    "elapsed_seconds": 0.4,
                    "device_count": 1,
                    "devices": [
                        {
                            "ip": "192.168.1.1",
                            "vendor": "Fortinet",
                            "mac": "00:09:0f:aa:bb:cc",
                            "alive": True,
                            "open_ports": [80, 443] if kwargs.get("do_port_scan", True) else [],
                        }
                    ],
                    "warnings": [],
                }

            @classmethod
            def format_report(cls, results):
                return f"LAN count={results['device_count']} port_scan={results['port_scan']}"

        stdout = io.StringIO()
        with patch("secuditor.cli.import_module") as mock_import:
            mock_import.return_value.LanScanner = FakeLanScanner
            with contextlib.redirect_stdout(stdout):
                rc = main(["-lan", "-sub", "192.168.1.0/24", "-22,80", "-tcp", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(captured_kwargs[-1]["subnet"], "192.168.1.0/24")
        self.assertEqual(captured_kwargs[-1]["ports"], [22, 80])
        self.assertEqual(captured_kwargs[-1]["protocols"], ["TCP"])
        self.assertTrue(captured_kwargs[-1]["do_port_scan"])
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["device_count"], 1)

        # 3. `-lan -host -o <file>` disables port scanning and writes text output
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = os.path.join(tmpdir, "nested", "lan_report.txt")
            stdout_file = io.StringIO()
            with patch("secuditor.cli.import_module") as mock_import:
                mock_import.return_value.LanScanner = FakeLanScanner
                with contextlib.redirect_stdout(stdout_file):
                    rc2 = main(["-lan", "-host", "-o", out_file])
            self.assertEqual(rc2, 0)
            self.assertFalse(captured_kwargs[-1]["do_port_scan"])
            with open(out_file, encoding="utf-8") as fh:
                content = fh.read()
            self.assertIn("LAN count=1 port_scan=False", content)

        # 4. Invalid option combinations rejected
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["-lan", "-host", "-80"])
            with self.assertRaises(SystemExit):
                main(["-lan", "-all", "-80"])


if __name__ == "__main__":
    unittest.main()
