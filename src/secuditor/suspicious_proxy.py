# Secuditor CLI – Copyright (c) 2026 Menahem Levinski

"""Cross-platform proxy configuration and suspicious local proxy audit."""

import ipaddress
import os
import platform
import re
import shutil
from urllib.parse import urlparse

import psutil

from ._utils import (
    _system_exe,
    is_shadow_admin_profile,
    read_registry_value,
    run_command,
    run_command_result,
    verify_authenticode_native,
)
from .ssl_interception import LEGIT_ISSUERS

__all__ = ["SuspiciousProxy", "SuspiciousProxyAudit", "ProxyAudit"]


class SuspiciousProxyAudit:
    """Inspect system/environment proxies, PAC scripts, and local proxy listeners."""

    _KNOWN_TUNNEL_TOOLS = {
        "chisel",
        "ngrok",
        "frpc",
        "frps",
        "gost",
        "mitmdump",
        "mitmweb",
        "mitmproxy",
        "fiddler",
        "burpsuite",
        "socat",
        "plink",
        "proxifier",
        "tor",
        "stunnel",
        "ligolo-ng",
        "bore",
        "rathole",
    }
    _LOCALHOST_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}
    _TOR_PORTS = {9050, 9150}
    _SOCKS_PORTS = {1080}

    _WINDOWS_SUSPICIOUS_LOCATIONS = (
        "\\appdata\\roaming\\",
        "\\appdata\\local\\temp\\",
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
        "\\windows\\temp\\",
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

    def __init__(self, timeout=8.0):
        self.timeout = timeout
        self.system = platform.system()

    def _run(self, args):
        return run_command(args, timeout=self.timeout)

    @staticmethod
    def _sanitize_proxy_value(raw_value: str | None) -> tuple[str | None, bool]:
        """Redact embedded `user:pass@` credentials in proxy/PAC URLs (authority-scoped)."""
        if not raw_value:
            return raw_value, False
        had_creds = False

        def _redact_token(tok: str) -> str:
            nonlocal had_creds
            prefix = ""
            rest = tok
            eq_idx = tok.find("=")
            scheme_idx = tok.find("://")
            if (
                eq_idx > 0
                and (scheme_idx < 0 or eq_idx < scheme_idx)
                and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+.-]*", tok[:eq_idx])
            ):
                prefix = tok[: eq_idx + 1]
                rest = tok[eq_idx + 1 :]

            scheme_part = ""
            if "://" in rest:
                sp, after_scheme = rest.split("://", 1)
                scheme_part = f"{sp}://"
            else:
                after_scheme = rest

            # Only scan authority (before first '/', '?', '#') so path '@' never false-matches.
            slash_pos = len(after_scheme)
            for delim in ("/", "?", "#"):
                pos = after_scheme.find(delim)
                if 0 <= pos < slash_pos:
                    slash_pos = pos
            authority = after_scheme[:slash_pos]
            tail = after_scheme[slash_pos:]

            at_idx = authority.rfind("@")
            if at_idx <= 0:
                return tok
            userinfo = authority[:at_idx]
            hostpart = authority[at_idx + 1 :]
            if not hostpart:
                return tok
            had_creds = True
            if ":" in userinfo:
                user_only = userinfo.split(":", 1)[0]
                redacted_auth = f"{user_only}:***@{hostpart}"
            else:
                redacted_auth = f"***@{hostpart}"
            return f"{prefix}{scheme_part}{redacted_auth}{tail}"

        out_tokens = []
        for part in re.split(r"([;\s]+)", str(raw_value)):
            if not part or re.fullmatch(r"[;\s]+", part):
                out_tokens.append(part)
            else:
                out_tokens.append(_redact_token(part))
        return "".join(out_tokens), had_creds

    @classmethod
    def _is_loopback_host(cls, host: str | None) -> bool:
        if not host:
            return False
        cleaned = host.strip().lower()
        if cleaned in cls._LOCALHOST_HOSTS:
            return True
        try:
            return ipaddress.ip_address(cleaned.strip("[]")).is_loopback
        except ValueError:
            return False

    @staticmethod
    def _parse_proxy_endpoints(raw_value: str | None) -> list[tuple[str, str, int | None]]:
        """Parse proxy strings (WinINET/WinHTTP/URLs) into (scheme, host, port) tuples."""
        endpoints = []
        if not isinstance(raw_value, str) or not raw_value.strip():
            return endpoints

        default_ports = {
            "http": 80,
            "https": 443,
            "socks": 1080,
            "socks4": 1080,
            "socks5": 1080,
        }

        for part in re.split(r"[;\s]+", raw_value.strip()):
            item = part.strip()
            if not item:
                continue

            scheme = "http"
            kv_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)=(.+)$", item)
            if kv_match:
                scheme = kv_match.group(1).strip().lower() or "http"
                item = kv_match.group(2).strip()
                if not item:
                    continue

            candidate = item if "://" in item else f"{scheme}://{item}"
            try:
                parsed = urlparse(candidate)
                host = (parsed.hostname or "").strip().lower()
                parsed_scheme = (parsed.scheme or scheme).lower()
                port = parsed.port
                if port is None:
                    port = default_ports.get(parsed_scheme)
                if host:
                    endpoints.append((parsed_scheme, host, port))
            except Exception:
                continue

        return endpoints

    @staticmethod
    def _is_public_ip(host: str | None) -> bool:
        if not host:
            return False
        try:
            ip_obj = ipaddress.ip_address(host.strip("[]"))
            return not (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_unspecified
            )
        except ValueError:
            return False

    @staticmethod
    def _is_ip_literal(host: str | None) -> bool:
        if not host:
            return False
        try:
            ipaddress.ip_address(host.strip("[]"))
            return True
        except ValueError:
            return False

    def _get_binary_signature(self, path: str) -> tuple[str, str]:
        """Return (status, signer) for a listener binary where supported."""
        if self.system not in ("Windows", "Darwin"):
            return "Not Applicable", ""

        if not path:
            return "Unknown", ""

        if self.system == "Windows":
            sig_info = verify_authenticode_native(path)
            return (
                sig_info.get("status") or "Unknown",
                (sig_info.get("signer") or "").strip(),
            )

        if self.system == "Darwin" and shutil.which("codesign"):
            verify_res = run_command_result(
                ["codesign", "--verify", "--strict", path],
                timeout=min(self.timeout, 5.0),
            )
            if verify_res is None:
                return "Unknown", ""
            rc, _out, _err = verify_res
            if rc != 0:
                return "Unsigned", ""
            detail_res = run_command_result(
                ["codesign", "-dv", path],
                timeout=min(self.timeout, 5.0),
            )
            signer = ""
            if detail_res is not None:
                text = (detail_res[1] or "") + "\n" + (detail_res[2] or "")
                m = re.search(r"^Authority=(.+)$", text, re.MULTILINE)
                if m:
                    signer = m.group(1).strip()
            return "Valid", signer

        return "Not Applicable", ""

    def _find_listener_for_port(self, port: int | None, target_host: str | None = None):
        """Find listening socket owner process on `port`."""
        if not port:
            return None
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            return {
                "pid": None,
                "name": "Restricted (Permission Denied)",
                "path": "",
                "signature": "Unknown",
                "signer": "",
                "restricted": True,
            }
        except Exception:
            return None

        target_clean = (target_host or "").strip("[]").lower()
        for conn in conns:
            if (
                conn.status != psutil.CONN_LISTEN
                or not conn.laddr
                or conn.laddr.port != port
            ):
                continue
            lip = (conn.laddr.ip or "").lower()
            if lip.startswith("::ffff:"):
                lip_norm = lip[7:]
            else:
                lip_norm = lip
            if target_clean == "localhost":
                if lip_norm not in ("127.0.0.1", "0.0.0.0", "::", "::1"):
                    continue
            elif target_clean == "::1":
                if lip not in ("::1", "::"):
                    continue
            elif target_clean and self._is_loopback_host(target_clean):
                if lip_norm not in (target_clean, "0.0.0.0", "::"):
                    continue

            pid = conn.pid
            name, exe = "Unknown", ""
            access_denied = False
            if pid:
                try:
                    proc = psutil.Process(pid)
                    name = proc.name() or "Unknown"
                    exe = proc.exe() or ""
                except psutil.AccessDenied:
                    access_denied = True
                    try:
                        name = psutil.Process(pid).name() or "System/Protected"
                    except Exception:
                        name = "System/Protected"
                except (psutil.NoSuchProcess, OSError):
                    pass

            if exe:
                sig_status, signer = self._get_binary_signature(exe)
            elif self.system not in ("Windows", "Darwin"):
                sig_status, signer = "Not Applicable", ""
            else:
                sig_status, signer = ("Restricted" if access_denied else "Unknown"), ""

            return {
                "pid": pid,
                "name": name,
                "path": exe,
                "signature": sig_status,
                "signer": signer,
                "access_denied": access_denied,
            }
        return None

    def _scan_unregistered_proxy_listeners(
        self, configured_ports: set[int], suspicious_locs: tuple[str, ...]
    ) -> list[dict]:
        """Detect unregistered local tunnel/MITM/Tor/SOCKS listeners even when ProxyEnable=0."""
        findings: list[dict] = []
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            return findings

        seen_keys = set()
        for conn in conns:
            if len(findings) >= 10:
                break
            if conn.status != psutil.CONN_LISTEN or not conn.laddr:
                continue
            port = conn.laddr.port
            if port in configured_ports:
                continue
            pid = conn.pid
            key = (pid, port)
            if key in seen_keys:
                continue

            name, exe = "Unknown", ""
            access_denied = False
            if pid:
                try:
                    proc = psutil.Process(pid)
                    name = proc.name() or "Unknown"
                    exe = proc.exe() or ""
                except psutil.AccessDenied:
                    access_denied = True
                    try:
                        name = psutil.Process(pid).name() or "Unknown"
                    except Exception:
                        pass
                except (psutil.NoSuchProcess, OSError):
                    continue

            proc_stem = os.path.splitext(name.lower())[0]
            in_tunnel = proc_stem in self._KNOWN_TUNNEL_TOOLS
            in_tor = port in self._TOR_PORTS
            in_socks = port in self._SOCKS_PORTS
            if not (in_tunnel or in_tor or in_socks):
                continue

            if exe:
                sig_status, signer = self._get_binary_signature(exe)
            elif self.system not in ("Windows", "Darwin"):
                sig_status, signer = "Not Applicable", ""
            else:
                sig_status, signer = ("Restricted" if access_denied else "Unknown"), ""

            proc_path_l = os.path.normcase(exe).lower() if exe else ""
            in_susp_path = bool(
                proc_path_l and any(loc in proc_path_l for loc in suspicious_locs)
            )

            reason = None
            if in_tunnel:
                reason = f"Unregistered tunnel/MITM tool listening on port {port} ({name})"
            elif in_tor:
                reason = f"Unregistered Tor proxy listener on port {port} ({name})"
            elif in_socks and (
                sig_status not in ("Valid", "Not Applicable", "Restricted")
                or in_susp_path
            ):
                reason = f"Unregistered SOCKS proxy listener on port {port} ({name})"

            if reason:
                seen_keys.add(key)
                findings.append({
                    "pid": pid,
                    "port": port,
                    "name": name,
                    "path": exe,
                    "signature": sig_status,
                    "signer": signer,
                    "reason": reason,
                })
        return findings

    @staticmethod
    def _read_wpad_flag_from_blob(hive: str, user_sub: str) -> bool | None:
        """Inspect byte 8 bit 0x08 of Connections\\DefaultConnectionSettings (Win10/11 WPAD state)."""
        blob = read_registry_value(
            hive, f"{user_sub}\\Connections", "DefaultConnectionSettings"
        )
        if isinstance(blob, (bytes, bytearray)) and len(blob) > 8:
            return bool(blob[8] & 0x08)
        return None

    # --- Platform collectors ---

    @classmethod
    def _collect_wininet(cls):
        user_sub = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        policy_sub = r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"

        def _clean(val):
            s = str(val).strip() if val is not None else ""
            return s or None

        hkcu_enable = read_registry_value("HKCU", user_sub, "ProxyEnable") or 0
        hkcu_server = _clean(read_registry_value("HKCU", user_sub, "ProxyServer"))
        hkcu_pac = _clean(read_registry_value("HKCU", user_sub, "AutoConfigURL"))
        hkcu_override = _clean(read_registry_value("HKCU", user_sub, "ProxyOverride"))
        hkcu_auto = bool(read_registry_value("HKCU", user_sub, "AutoDetect") or 0)

        hklm_enable = read_registry_value("HKLM", user_sub, "ProxyEnable") or 0
        hklm_server = _clean(read_registry_value("HKLM", user_sub, "ProxyServer"))
        hklm_pac = _clean(read_registry_value("HKLM", user_sub, "AutoConfigURL"))
        hklm_override = _clean(read_registry_value("HKLM", user_sub, "ProxyOverride"))

        pol_per_user = read_registry_value("HKLM", policy_sub, "ProxySettingsPerUser")
        pol_enable = read_registry_value("HKLM", policy_sub, "ProxyEnable") or 0
        pol_server = _clean(read_registry_value("HKLM", policy_sub, "ProxyServer"))
        pol_pac = _clean(read_registry_value("HKLM", policy_sub, "AutoConfigURL"))
        pol_override = _clean(read_registry_value("HKLM", policy_sub, "ProxyOverride"))

        blob_hive = "HKLM" if pol_per_user == 0 else "HKCU"
        blob_wpad = cls._read_wpad_flag_from_blob(blob_hive, user_sub)
        autodetect = blob_wpad if blob_wpad is not None else hkcu_auto

        manual = None
        raw_manual = ""
        if pol_per_user == 0:
            sources = [
                (hklm_enable, hklm_server, "[HKLM] "),
                (pol_enable, pol_server, "[Policy] "),
                (hkcu_enable, hkcu_server, ""),
            ]
            pac = hklm_pac or pol_pac or hkcu_pac
            override = hklm_override or pol_override or hkcu_override
        else:
            sources = [
                (hkcu_enable, hkcu_server, ""),
                (hklm_enable, hklm_server, "[HKLM] "),
                (pol_enable, pol_server, "[Policy] "),
            ]
            pac = hkcu_pac or hklm_pac or pol_pac
            override = hkcu_override or hklm_override or pol_override

        manual_entries = []
        raw_servers = []
        seen_servers = set()
        for enabled, server, prefix in sources:
            if enabled and server:
                s_key = server.strip().lower()
                if s_key not in seen_servers:
                    seen_servers.add(s_key)
                    manual_entries.append(f"{prefix}{server}")
                    raw_servers.append(server)

        manual = "; ".join(manual_entries) if manual_entries else None
        raw_manual = "; ".join(raw_servers) if raw_servers else ""

        return {
            "manual": manual,
            "raw_manual": raw_manual,
            "pac": pac,
            "override": override,
            "autodetect": autodetect,
            "policy_enforced": bool((pol_enable and pol_server) or pol_pac)
            or (pol_per_user == 0),
        }

    def _collect_winhttp(self):
        """Read WinHTTP proxy via locale-independent WinHttpGetDefaultProxyConfiguration (+ advproxy)."""
        try:
            import ctypes
            from ctypes import wintypes

            class _WINHTTP_PROXY_INFO(ctypes.Structure):
                _fields_ = [
                    ("dwAccessType", wintypes.DWORD),
                    ("lpszProxy", ctypes.c_void_p),
                    ("lpszProxyBypass", ctypes.c_void_p),
                ]

            winhttp = ctypes.WinDLL(_system_exe("winhttp.dll"), use_last_error=True)
            kernel32 = ctypes.WinDLL(_system_exe("kernel32.dll"), use_last_error=True)
            winhttp.WinHttpGetDefaultProxyConfiguration.argtypes = [
                ctypes.POINTER(_WINHTTP_PROXY_INFO)
            ]
            winhttp.WinHttpGetDefaultProxyConfiguration.restype = wintypes.BOOL
            kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
            kernel32.GlobalFree.restype = ctypes.c_void_p

            info = _WINHTTP_PROXY_INFO()
            if winhttp.WinHttpGetDefaultProxyConfiguration(ctypes.byref(info)):
                proxy_val = ""
                try:
                    if info.lpszProxy:
                        proxy_val = (ctypes.wstring_at(info.lpszProxy) or "").strip()
                finally:
                    if info.lpszProxy:
                        kernel32.GlobalFree(info.lpszProxy)
                    if info.lpszProxyBypass:
                        kernel32.GlobalFree(info.lpszProxyBypass)

                # WINHTTP_ACCESS_TYPE_NAMED_PROXY = 3
                if info.dwAccessType == 3 and proxy_val:
                    return proxy_val, proxy_val, ""

                # Check Win11 / Server 2025 advanced WinHTTP proxy
                adv_out = self._run(["netsh.exe", "winhttp", "show", "advproxy"])
                if adv_out:
                    adv_proxy_val = ""
                    adv_pac_val = ""
                    m_proxy = re.search(
                        r"^\s*Proxy\s*:\s*(.+)$",
                        adv_out,
                        re.IGNORECASE | re.MULTILINE,
                    )
                    if m_proxy:
                        cand = m_proxy.group(1).strip()
                        if cand and cand.lower() not in ("(none)", "none", "direct", ""):
                            adv_proxy_val = cand
                    m_pac = re.search(
                        r"^\s*AutoConfigUrl\s*:\s*(\S+)",
                        adv_out,
                        re.IGNORECASE | re.MULTILINE,
                    )
                    if m_pac:
                        cand_pac = m_pac.group(1).strip()
                        if cand_pac and cand_pac.lower() not in ("(none)", "none", ""):
                            adv_pac_val = cand_pac
                    if adv_proxy_val and adv_pac_val:
                        return (
                            f"[AdvProxy] {adv_proxy_val} (PAC: {adv_pac_val})",
                            adv_proxy_val,
                            adv_pac_val,
                        )
                    if adv_proxy_val:
                        return f"[AdvProxy] {adv_proxy_val}", adv_proxy_val, ""
                    if adv_pac_val:
                        return f"[AdvProxy PAC] {adv_pac_val}", "", adv_pac_val

                return "Direct Access", "", ""
        except Exception:
            pass

        out = self._run(["netsh.exe", "winhttp", "show", "proxy"])
        if not out:
            return "Unable to determine", "", ""
        if "direct access" in out.lower():
            return "Direct Access", "", ""
        m = re.search(r"Proxy Server\(s\)\s*:\s*(.+)", out, re.IGNORECASE)
        if m:
            val = m.group(1).strip()
            return val, val, ""
        return "Configured / Unknown", "", ""

    def _collect_portproxy_rules(self):
        rules = []
        # Prefer direct registry lookup on Windows (locale-independent, zero subprocess spawn)
        if self.system == "Windows":
            reg_ok = False
            try:
                import winreg

                access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
                base_sub = r"SYSTEM\CurrentControlSet\Services\PortProxy"
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_sub, 0, access):
                        reg_ok = True
                except FileNotFoundError:
                    return rules

                for proto_dir in ("v4tov4", "v4tov6", "v6tov4", "v6tov6"):
                    sub = f"{base_sub}\\{proto_dir}\\tcp"
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, access) as rk:
                            idx = 0
                            while True:
                                try:
                                    vname, vval, _ = winreg.EnumValue(rk, idx)
                                    idx += 1
                                    if isinstance(vname, str) and isinstance(vval, str):
                                        listen_part = vname.replace("/", ":")
                                        conn_part = vval.replace("/", ":")
                                        rules.append(f"{listen_part} -> {conn_part}")
                                except OSError:
                                    break
                    except FileNotFoundError:
                        continue
                if reg_ok:
                    return rules
            except Exception:
                pass

        out = self._run(["netsh.exe", "interface", "portproxy", "show", "all"])
        if not out:
            return rules
        for line in out.splitlines():
            m = re.match(r"^\s*(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s*$", line)
            if m:
                listen_ip, listen_port, conn_ip, conn_port = m.groups()
                rules.append(f"{listen_ip}:{listen_port} -> {conn_ip}:{conn_port}")
        return rules

    def _collect_linux_system_proxy(self):
        manual_parts = []
        pac = None
        autodetect = False

        if shutil.which("gsettings"):
            mode = (
                self._run(["gsettings", "get", "org.gnome.system.proxy", "mode"]) or ""
            ).strip().strip("'\"")
            if mode == "manual":
                for schema_suffix, scheme in (
                    ("http", "http"),
                    ("https", "https"),
                    ("socks", "socks5"),
                ):
                    host = (
                        self._run([
                            "gsettings",
                            "get",
                            f"org.gnome.system.proxy.{schema_suffix}",
                            "host",
                        ])
                        or ""
                    ).strip().strip("'\"")
                    port_raw = (
                        self._run([
                            "gsettings",
                            "get",
                            f"org.gnome.system.proxy.{schema_suffix}",
                            "port",
                        ])
                        or ""
                    ).strip()
                    if host:
                        host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
                        port_part = (
                            f":{port_raw}"
                            if port_raw.isdigit() and int(port_raw) > 0
                            else ""
                        )
                        manual_parts.append(f"{scheme}={host_fmt}{port_part}")
            elif mode == "auto":
                pac_raw = (
                    self._run([
                        "gsettings",
                        "get",
                        "org.gnome.system.proxy",
                        "autoconfig-url",
                    ])
                    or ""
                ).strip().strip("'\"")
                if pac_raw:
                    pac = pac_raw
                else:
                    autodetect = True

        raw_manual = ";".join(manual_parts)
        return {
            "manual": raw_manual or None,
            "raw_manual": raw_manual,
            "pac": pac,
            "autodetect": autodetect,
            "policy_enforced": False,
        }

    def _collect_macos_system_proxy(self):
        manual_parts = []
        pac = None
        autodetect = False

        out = self._run(["scutil", "--proxy"])
        if out:
            kv = {}
            for line in out.splitlines():
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                kv[k.strip()] = v.strip()

            for prefix, scheme in (
                ("HTTP", "http"),
                ("HTTPS", "https"),
                ("SOCKS", "socks5"),
            ):
                if kv.get(f"{prefix}Enable") == "1" and kv.get(f"{prefix}Proxy"):
                    host = kv[f"{prefix}Proxy"]
                    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
                    port = kv.get(f"{prefix}Port")
                    port_part = (
                        f":{port}" if port and port.isdigit() and int(port) > 0 else ""
                    )
                    manual_parts.append(f"{scheme}={host_fmt}{port_part}")

            if kv.get("ProxyAutoConfigEnable") == "1":
                pac = kv.get("ProxyAutoConfigURLString") or None
            if kv.get("ProxyAutoDiscoveryEnable") == "1":
                autodetect = True

        raw_manual = ";".join(manual_parts)
        return {
            "manual": raw_manual or None,
            "raw_manual": raw_manual,
            "pac": pac,
            "autodetect": autodetect,
            "policy_enforced": False,
        }

    def _collect_env_proxies(self):
        """Collect proxy env vars across Process, HKCU/HKLM (Windows), or /etc/environment (Linux) without shadowing."""
        vars_to_check = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
        entries = []
        seen_entries = set()
        no_proxy_vals = []
        seen_no_proxy = set()

        def _add_entry(scope_lbl: str, key: str, raw_val):
            if not raw_val or not str(raw_val).strip():
                return
            val = str(raw_val).strip()
            dedup_key = (key.upper(), val.lower())
            if dedup_key not in seen_entries:
                seen_entries.add(dedup_key)
                entries.append((scope_lbl, key.upper(), val))

        def _add_no_proxy(raw_val):
            if not raw_val or not str(raw_val).strip():
                return
            val = str(raw_val).strip()
            if val.lower() not in seen_no_proxy:
                seen_no_proxy.add(val.lower())
                no_proxy_vals.append(val)

        for key in vars_to_check:
            _add_entry("", key, os.environ.get(key))
            _add_entry("", key, os.environ.get(key.lower()))
        _add_no_proxy(os.environ.get("NO_PROXY"))
        _add_no_proxy(os.environ.get("no_proxy"))

        if self.system == "Windows":
            for scope_lbl, hive, subkey in (
                ("[HKCU]", "HKCU", r"Environment"),
                (
                    "[HKLM]",
                    "HKLM",
                    r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
                ),
            ):
                for key in vars_to_check:
                    _add_entry(scope_lbl, key, read_registry_value(hive, subkey, key))
                _add_no_proxy(read_registry_value(hive, subkey, "NO_PROXY"))
        elif self.system == "Linux":
            try:
                with open(
                    "/etc/environment", encoding="utf-8", errors="replace"
                ) as f:
                    for line in f:
                        line = line.split("#", 1)[0].strip()
                        if line.lower().startswith("export "):
                            line = line[7:].strip()
                        if "=" not in line:
                            continue
                        k, v = line.split("=", 1)
                        k_up = k.strip().upper()
                        v_clean = v.strip().strip("'\"")
                        if k_up in vars_to_check and v_clean:
                            _add_entry("[/etc/environment]", k_up, v_clean)
                        elif k_up == "NO_PROXY" and v_clean:
                            _add_no_proxy(v_clean)
            except OSError:
                pass

        return entries, no_proxy_vals

    def check_suspicious_proxy(self):
        """Inspect proxy settings and listeners and return a structured report."""
        try:
            winhttp_pac = ""
            if self.system == "Windows":
                sys_proxy = self._collect_wininet()
                winhttp_res = self._collect_winhttp()
                if isinstance(winhttp_res, tuple) and len(winhttp_res) >= 3:
                    winhttp_display, winhttp_raw, winhttp_pac = (
                        winhttp_res[0],
                        winhttp_res[1],
                        winhttp_res[2],
                    )
                else:
                    winhttp_display, winhttp_raw = winhttp_res
                portproxy_rules = self._collect_portproxy_rules()
                suspicious_locs = self._WINDOWS_SUSPICIOUS_LOCATIONS
            elif self.system == "Linux":
                sys_proxy = self._collect_linux_system_proxy()
                winhttp_display, winhttp_raw = None, ""
                portproxy_rules = []
                suspicious_locs = self._POSIX_SUSPICIOUS_LOCATIONS
            elif self.system == "Darwin":
                sys_proxy = self._collect_macos_system_proxy()
                winhttp_display, winhttp_raw = None, ""
                portproxy_rules = []
                suspicious_locs = self._POSIX_SUSPICIOUS_LOCATIONS
            else:
                sys_proxy = {
                    "manual": None,
                    "raw_manual": "",
                    "pac": None,
                    "autodetect": False,
                    "policy_enforced": False,
                }
                winhttp_display, winhttp_raw = None, ""
                portproxy_rules = []
                suspicious_locs = self._POSIX_SUSPICIOUS_LOCATIONS

            env_raw = self._collect_env_proxies()
            if isinstance(env_raw, tuple) and len(env_raw) == 2:
                env_entries, env_no_proxy = env_raw
            elif isinstance(env_raw, dict):
                env_entries = [("", k, v) for k, v in env_raw.items()]
                env_no_proxy = []
            else:
                env_entries, env_no_proxy = [], []

            has_plaintext_creds = False
            sanitized_manual, c1 = self._sanitize_proxy_value(sys_proxy.get("manual"))
            sanitized_pac, c2 = self._sanitize_proxy_value(sys_proxy.get("pac"))
            sanitized_winhttp_disp, c3 = self._sanitize_proxy_value(winhttp_display)
            sanitized_winhttp_pac, c4 = self._sanitize_proxy_value(winhttp_pac)
            has_plaintext_creds = c1 or c2 or c3 or c4

            sanitized_env_display = []
            endpoints = []
            if sys_proxy.get("raw_manual"):
                endpoints.extend(
                    self._parse_proxy_endpoints(sys_proxy["raw_manual"])
                )
            if winhttp_raw:
                endpoints.extend(self._parse_proxy_endpoints(winhttp_raw))
            for scope_lbl, key, val in env_entries:
                endpoints.extend(self._parse_proxy_endpoints(val))
                san_val, c_env = self._sanitize_proxy_value(val)
                if c_env:
                    has_plaintext_creds = True
                prefix = f"{scope_lbl} " if scope_lbl else ""
                sanitized_env_display.append(f"{prefix}{key}={san_val}")

            triggers = []
            high_risk_triggers = set()

            if has_plaintext_creds:
                msg = "Plaintext credentials in proxy configuration"
                triggers.append(msg)
                high_risk_triggers.add(msg)

            target_host = None
            target_port = None
            listener_info = None
            loopback_listeners = []
            seen_loopback_keys = set()
            configured_loopback_ports = set()
            has_unverified_loopback = False
            has_restricted_loopback = False

            for scheme, host, port in endpoints:
                if target_host is None:
                    target_host, target_port = host, port

                if scheme.startswith("socks") or port in self._TOR_PORTS:
                    msg = f"SOCKS/Tor proxy configured ({host}:{port or '?'})"
                    if msg not in triggers:
                        triggers.append(msg)
                        high_risk_triggers.add(msg)

                if self._is_public_ip(host):
                    msg = f"Public IP proxy target ({host})"
                    if msg not in triggers:
                        triggers.append(msg)
                        high_risk_triggers.add(msg)

                if self._is_loopback_host(host) and port:
                    configured_loopback_ports.add(port)
                    info = self._find_listener_for_port(port, host)
                    if listener_info is None:
                        listener_info = info
                    if not info:
                        has_unverified_loopback = True
                        msg = f"Unowned/inactive local proxy on port {port}"
                        if msg not in triggers:
                            triggers.append(msg)
                    elif info.get("restricted"):
                        has_unverified_loopback = True
                        has_restricted_loopback = True
                    else:
                        lkey = (info.get("pid"), port)
                        if lkey not in seen_loopback_keys:
                            seen_loopback_keys.add(lkey)
                            loopback_listeners.append(info)

                        proc_stem = os.path.splitext(
                            (info.get("name") or "").lower()
                        )[0]
                        proc_path_l = os.path.normcase(
                            info.get("path") or ""
                        ).lower()
                        sig = info.get("signature", "Unknown")

                        if proc_stem in self._KNOWN_TUNNEL_TOOLS:
                            msg = (
                                f"Tunnel/MITM tool listening on port {port} "
                                f"({info.get('name')})"
                            )
                            if msg not in triggers:
                                triggers.append(msg)
                                high_risk_triggers.add(msg)

                        if proc_path_l and any(
                            loc in proc_path_l for loc in suspicious_locs
                        ):
                            msg = (
                                f"Local proxy running from suspicious path "
                                f"({info.get('name')})"
                            )
                            if msg not in triggers:
                                triggers.append(msg)
                                high_risk_triggers.add(msg)

                        if info.get("access_denied") and not info.get("path"):
                            msg = (
                                f"System-level local proxy listener "
                                f"({info.get('name')} — run as Admin to verify signature)"
                            )
                            if msg not in triggers:
                                triggers.append(msg)
                        elif sig not in ("Valid", "Not Applicable", "Restricted"):
                            msg = (
                                f"Untrusted/unsigned local proxy listener "
                                f"({info.get('name')}: {sig})"
                            )
                            if msg not in triggers:
                                triggers.append(msg)
                                high_risk_triggers.add(msg)

            # Scan for unregistered local tunnel / MITM / Tor / SOCKS listeners
            unregistered_listeners = self._scan_unregistered_proxy_listeners(
                configured_loopback_ports, suspicious_locs
            )
            for unreg in unregistered_listeners:
                msg = unreg["reason"]
                if msg not in triggers:
                    triggers.append(msg)
                    high_risk_triggers.add(msg)

            proxy_detected = bool(
                sys_proxy.get("manual")
                or sys_proxy.get("pac")
                or winhttp_raw
                or winhttp_pac
                or env_entries
                or portproxy_rules
                or unregistered_listeners
            )

            # Evaluate PAC URL(s) from system proxy and WinHTTP AdvProxy
            pac_url = sanitized_pac
            seen_pacs = set()
            for candidate_pac in (sanitized_pac, sanitized_winhttp_pac):
                if not candidate_pac or candidate_pac in seen_pacs:
                    continue
                seen_pacs.add(candidate_pac)
                pac_lower = candidate_pac.lower()
                if pac_lower.startswith("file:") or candidate_pac.startswith("\\\\"):
                    msg = f"Local/UNC PAC script ({candidate_pac})"
                    if msg not in triggers:
                        triggers.append(msg)
                        high_risk_triggers.add(msg)
                else:
                    parsed_pac = urlparse(candidate_pac)
                    if parsed_pac.scheme.lower() == "http":
                        msg = (
                            f"Unencrypted HTTP PAC URL "
                            f"({parsed_pac.hostname or candidate_pac})"
                        )
                        if msg not in triggers:
                            triggers.append(msg)
                            high_risk_triggers.add(msg)
                    if parsed_pac.hostname and self._is_ip_literal(
                        parsed_pac.hostname
                    ):
                        msg = f"IP-literal PAC host ({parsed_pac.hostname})"
                        if msg not in triggers:
                            triggers.append(msg)
                            high_risk_triggers.add(msg)

            # Evaluate Windows netsh portproxy rules
            if portproxy_rules:
                msg = f"Active netsh portproxy rule ({len(portproxy_rules)})"
                triggers.append(msg)
                high_risk_triggers.add(msg)

            # Determine legitimacy: require ALL configured loopback listeners to be validly signed
            # by a recognized security/OS vendor (word-boundary matched) with no unregistered listeners.
            from .ssl_interception import SSLInterceptionAudit

            legit = False
            legit_reason = None
            legit_candidates = list(LEGIT_ISSUERS) + ["Microsoft", "Apple"]
            if (
                loopback_listeners
                and not unregistered_listeners
                and not has_unverified_loopback
            ):
                matched_vendors = []
                all_verified = True
                for l_info in loopback_listeners:
                    if l_info.get("signature") != "Valid":
                        all_verified = False
                        break
                    signer_str = (l_info.get("signer") or "").strip()
                    matched = SSLInterceptionAudit._matches_issuer_list(
                        [signer_str], legit_candidates
                    )
                    if not matched:
                        all_verified = False
                        break
                    if matched not in matched_vendors:
                        matched_vendors.append(matched)
                if all_verified and matched_vendors:
                    legit = True
                    legit_reason = f"Signed by {', '.join(matched_vendors)}"

            if (
                not legit
                and sys_proxy.get("policy_enforced")
                and not high_risk_triggers
            ):
                legit = True
                legit_reason = "Enforced by system policy"

            if not proxy_detected and not triggers:
                verdict = "Not Detected"
                reason = None
            elif not triggers and has_restricted_loopback and not legit:
                verdict = "Unknown"
                reason = "Local proxy owner could not be verified (elevated privileges required)"
            elif not triggers:
                verdict = "Likely Legitimate"
                reason = (
                    legit_reason
                    or "Proxy configured with no suspicious indicators"
                )
            elif legit and not high_risk_triggers:
                verdict = "Likely Legitimate"
                reason = legit_reason
            else:
                verdict = "Suspicious"
                reason = ", ".join(triggers)

            env_summary = (
                ", ".join(sanitized_env_display)
                if sanitized_env_display
                else "None"
            )

            bypass_parts = []
            if sys_proxy.get("override"):
                bypass_parts.append(sys_proxy["override"])
            for np_val in env_no_proxy:
                if np_val not in bypass_parts:
                    bypass_parts.append(np_val)

            configuration = {
                "system_manual": sanitized_manual or "Disabled",
                "system_pac": pac_url or "None",
                "autodetect_wpad": sys_proxy.get("autodetect", False),
                "env_proxy": env_summary,
                "bypass_list": "; ".join(bypass_parts) if bypass_parts else "None",
            }
            if self.system == "Windows":
                configuration["winhttp_proxy"] = sanitized_winhttp_disp
                configuration["portproxy_rules"] = portproxy_rules

            listener_section = {
                "target_host": target_host or "N/A",
                "target_port": (
                    target_port if target_port is not None else "N/A"
                ),
                "owner_process": (
                    f"{listener_info.get('name')} (PID: {listener_info.get('pid')})"
                    if listener_info
                    else "N/A"
                ),
                "owner_path": (
                    (listener_info.get("path") or "N/A")
                    if listener_info
                    else "N/A"
                ),
                "owner_signature": (
                    listener_info.get("signature", "N/A")
                    if listener_info
                    else "N/A"
                ),
                "owner_signer": (
                    (listener_info.get("signer") or "N/A")
                    if listener_info
                    else "N/A"
                ),
            }
            if unregistered_listeners:
                listener_section["unregistered_listeners"] = [
                    f"{u['name']} (PID: {u['pid']}, port {u['port']})"
                    for u in unregistered_listeners
                ]

            report_payload = {
                "platform": self.system,
                "hostname": platform.node(),
                "analysis": {
                    "verdict": verdict,
                    "proxy_detected": proxy_detected,
                    "proxy_legit": legit,
                    "proxy_reason": reason,
                    "triggers": triggers,
                },
                "configuration": configuration,
                "listener": listener_section,
            }
            if self.system == "Windows" and is_shadow_admin_profile():
                report_payload["notes"] = [
                    "Running under an isolated elevated/Administrator Protection profile; "
                    "HKCU WinINet proxy values reflect the elevated profile rather than the standard desktop user."
                ]
            return report_payload

        except Exception as exc:
            return {
                "platform": self.system,
                "hostname": platform.node(),
                "error": str(exc),
                "analysis": {
                    "verdict": "Unknown",
                    "proxy_detected": False,
                    "proxy_legit": False,
                    "proxy_reason": str(exc),
                    "triggers": [],
                },
                "configuration": {},
                "listener": {},
            }

    def audit(self):
        """Run the suspicious proxy audit and return a structured report."""
        return self.check_suspicious_proxy()


SuspiciousProxy = SuspiciousProxyAudit
ProxyAudit = SuspiciousProxyAudit

if __name__ == "__main__":
    import json

    print(json.dumps(
        SuspiciousProxyAudit().audit(),
        indent=2,
        ensure_ascii=False,
    ))
