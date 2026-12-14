# Secuditor CLI – Copyright (c) 2026 Menahem Levinski

"""Cross-platform read-only Wi-Fi Security Analyzer (independent module)."""

import json
import os
import platform
import re
import shutil
import socket
import struct
import sys
import threading
import time

from ._utils import _system_exe, run_command
from .gateway_discovery import GatewayDiscoveryAudit

__all__ = ["WifiSecurity", "WifiSecurityAudit", "WifiAuditor"]


class WifiSecurityAudit:
    """Read-only Wi-Fi Security Analyzer across Windows (wlanapi), Linux (nmcli/iw), and macOS."""

    # DOT11_AUTH_ALGORITHM
    _AUTH_NAMES = {
        1: "Open",
        2: "Shared Key (WEP)",
        3: "WPA-Enterprise",
        4: "WPA-Personal",
        5: "WPA-None",
        6: "WPA2-Enterprise",
        7: "WPA2-Personal",
        8: "WPA3-Enterprise (192-bit)",
        9: "WPA3-Personal (SAE)",
        10: "Enhanced Open (OWE)",
        11: "WPA3-Enterprise",
    }

    # DOT11_CIPHER_ALGORITHM
    _CIPHER_NAMES = {
        0: "None",
        1: "WEP-40",
        2: "TKIP",
        4: "AES-CCMP",
        5: "WEP-104",
        6: "BIP",
        8: "GCMP-128",
        9: "GCMP-256",
        10: "CCMP-256",
        256: "WPA-Group",
        257: "WEP",
    }

    # DOT11_PHY_TYPE
    _PHY_NAMES = {
        1: "FHSS",
        2: "DSSS",
        3: "IR",
        4: "802.11a",
        5: "802.11b",
        6: "802.11g",
        7: "802.11n (Wi-Fi 4)",
        8: "802.11ac (Wi-Fi 5)",
        9: "802.11ad",
        10: "802.11ax (Wi-Fi 6/6E)",
        11: "802.11be (Wi-Fi 7)",
    }

    # WLAN_INTERFACE_STATE
    _IFACE_STATE_NAMES = {
        0: "Not Ready",
        1: "Connected",
        2: "Ad-Hoc Formed",
        3: "Disconnecting",
        4: "Disconnected",
        5: "Associating",
        6: "Discovering",
        7: "Authenticating",
    }

    # RSN (IEEE 802.11) OUI 00:0F:AC cipher & AKM suites
    _RSN_CIPHER_SUITES = {
        1: "WEP-40",
        2: "TKIP",
        4: "AES-CCMP",
        5: "WEP-104",
        8: "GCMP-128",
        9: "GCMP-256",
        10: "CCMP-256",
    }
    _RSN_AKM_SUITES = {
        1: "WPA2-Enterprise",
        2: "WPA2-Personal",
        3: "WPA2-Enterprise (FT)",
        4: "WPA2-Personal (FT)",
        5: "WPA2-Enterprise",
        6: "WPA2-Personal",
        8: "WPA3-Personal (SAE)",
        9: "WPA3-Personal (FT-SAE)",
        11: "WPA3-Enterprise (Suite-B)",
        12: "WPA3-Enterprise (192-bit)",
        13: "WPA3-Enterprise (FT-SHA384)",
        14: "WPA2/WPA3-Enterprise (FILS-SHA256)",
        15: "WPA3-Enterprise (FILS-SHA384)",
        16: "WPA2/WPA3-Enterprise (FT-FILS-SHA256)",
        17: "WPA3-Enterprise (FT-FILS-SHA384)",
        18: "Enhanced Open (OWE)",
        19: "WPA2/WPA3-Personal (FT-PSK-SHA384)",
        20: "WPA2/WPA3-Personal (PSK-SHA384)",
        24: "WPA3-Personal (SAE-EXT)",
    }

    _VALID_VIEWS = ("all", "ssid", "current", "security", "nearby")

    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout
        self.system = platform.system()

    def _run(self, args: list[str]) -> str | None:
        return run_command(args, timeout=self.timeout)

    # --- Shared sanitization, parsing & anomaly helpers ---

    @staticmethod
    def _sanitize_ssid(raw: bytes | str) -> str:
        """Decode untrusted SSID safely, stripping control and Unicode BiDi override characters."""
        if not raw:
            return "<Hidden SSID>"
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
        cleaned_chars = []
        for ch in text:
            cp = ord(ch)
            if cp < 0x20 or (0x7F <= cp <= 0x9F):
                continue
            if (
                cp in (0x200E, 0x200F, 0x061C)
                or (0x202A <= cp <= 0x202E)
                or (0x2066 <= cp <= 0x2069)
            ):
                continue
            cleaned_chars.append(ch)
        cleaned = "".join(cleaned_chars).strip()
        if not cleaned:
            return "<Hidden SSID>"
        return cleaned[:48]

    @staticmethod
    def _format_bssid(mac_bytes) -> str:
        return ":".join(f"{int(b):02X}" for b in mac_bytes)

    @staticmethod
    def _lookup_bssid_vendor(bssid: str, oui_db: dict[str, str] | None = None) -> str:
        if not bssid or len(bssid) < 8:
            return "Unknown"
        mac_key = bssid.strip().upper().replace("-", ":")
        prefix = mac_key[:8]
        table = oui_db if oui_db is not None else GatewayDiscoveryAudit._BUILTIN_OUI_PREFIXES
        vendor = table.get(prefix) or table.get(prefix.replace(":", "-"))
        if vendor:
            return vendor
        try:
            first_octet = int(mac_key[:2], 16)
            if first_octet & 0x02:
                return "Randomized MAC"
        except ValueError:
            pass
        return "Unknown"

    @staticmethod
    def _freq_khz_to_band_channel(freq_khz: int) -> tuple[str, str]:
        """Convert WLAN center frequency in kHz to (band_str, channel_str)."""
        if not freq_khz:
            return "Unknown", "?"
        mhz = int(round(freq_khz / 1000.0))
        if mhz == 2484:
            return "2.4 GHz", "14"
        if 2412 <= mhz <= 2472:
            return "2.4 GHz", str((mhz - 2407) // 5)
        if 5160 <= mhz <= 5895:
            return "5 GHz", str((mhz - 5000) // 5)
        if 5955 <= mhz <= 7115:
            return "6 GHz", str((mhz - 5950) // 5)
        return f"{mhz} MHz", "?"

    @staticmethod
    def _grade_security(auth: str, cipher: str) -> tuple[str, str]:
        """Return (grade_label, risk_level) in ('Strong', 'Good', 'Medium', 'High', 'Unknown')."""
        auth_u = (auth or "").upper()
        cipher_u = (cipher or "").upper()

        if "WEP" in auth_u or "WEP" in cipher_u:
            return "WEP [High Risk]", "High"
        if "OWE" in auth_u or "ENHANCED OPEN" in auth_u:
            return "Enhanced Open (OWE) [Good]", "Good"
        if auth_u == "OPEN" or (cipher_u == "NONE" and "WPA" not in auth_u):
            return "Open / Unencrypted [High Risk]", "High"
        if "TKIP" in cipher_u:
            return f"{auth} (TKIP) [Weak / Medium Risk]", "Medium"
        if auth_u.startswith("WPA-") or auth_u in ("WPA", "WPA1"):
            return f"{auth} [Weak / Medium Risk]", "Medium"
        if "WPA3" in auth_u:
            return f"{auth} [Strong]", "Strong"
        if "WPA2" in auth_u:
            return f"{auth} [Good]", "Good"
        return f"{auth or 'Unknown'}", "Unknown"

    @classmethod
    def _parse_bss_security_from_ies(
        cls, ie_bytes: bytes, capability_info: int
    ) -> tuple[str, str, str]:
        """Parse 802.11 Information Elements (RSN IE 48 & WPA IE 221) for per-BSSID security."""
        has_rsn_ie = False
        rsn_akms: list[str] = []
        rsn_ciphers: list[str] = []
        pmf_state = ""
        wpa1_ciphers: list[str] = []
        wpa1_akms: list[str] = []

        pos = 0
        total = len(ie_bytes)
        while pos + 2 <= total:
            ie_id = ie_bytes[pos]
            ie_len = ie_bytes[pos + 1]
            data_start = pos + 2
            data_end = data_start + ie_len
            if data_end > total:
                break
            body = ie_bytes[data_start:data_end]
            pos = data_end

            # IE 48: RSN (WPA2 / WPA3 / OWE)
            if ie_id == 48 and len(body) >= 8:
                has_rsn_ie = True
                try:
                    off = 6
                    pw_count = struct.unpack_from("<H", body, off)[0]
                    off += 2
                    for _ in range(pw_count):
                        if off + 4 > len(body):
                            break
                        if body[off : off + 3] == b"\x00\x0f\xac":
                            cname = cls._RSN_CIPHER_SUITES.get(body[off + 3])
                            if cname and cname not in rsn_ciphers:
                                rsn_ciphers.append(cname)
                        off += 4
                    if off + 2 <= len(body):
                        akm_count = struct.unpack_from("<H", body, off)[0]
                        off += 2
                        for _ in range(akm_count):
                            if off + 4 > len(body):
                                break
                            if body[off : off + 3] == b"\x00\x0f\xac":
                                aname = cls._RSN_AKM_SUITES.get(body[off + 3])
                                if aname and aname not in rsn_akms:
                                    rsn_akms.append(aname)
                            off += 4
                    if off + 2 <= len(body):
                        rsn_caps = struct.unpack_from("<H", body, off)[0]
                        mfpr = bool(rsn_caps & 0x0040)
                        mfpc = bool(rsn_caps & 0x0080)
                        if mfpr:
                            pmf_state = "PMF Required"
                        elif mfpc:
                            pmf_state = "PMF Capable"
                except struct.error:
                    pass

            # IE 221: Vendor-specific WPA1 (OUI 00:50:F2, type 01)
            elif (
                ie_id == 221
                and len(body) >= 12
                and body[:4] == b"\x00\x50\xf2\x01"
            ):
                try:
                    off = 10
                    pw_count = struct.unpack_from("<H", body, off)[0]
                    off += 2
                    for _ in range(pw_count):
                        if off + 4 > len(body):
                            break
                        if body[off : off + 3] == b"\x00\x50\xf2":
                            cname = {2: "TKIP", 4: "AES-CCMP"}.get(body[off + 3])
                            if cname and cname not in wpa1_ciphers:
                                wpa1_ciphers.append(cname)
                        off += 4
                    if off + 2 <= len(body):
                        akm_count = struct.unpack_from("<H", body, off)[0]
                        off += 2
                        for _ in range(akm_count):
                            if off + 4 > len(body):
                                break
                            if body[off : off + 3] == b"\x00\x50\xf2":
                                aname = {
                                    1: "WPA-Enterprise",
                                    2: "WPA-Personal",
                                }.get(body[off + 3])
                                if aname and aname not in wpa1_akms:
                                    wpa1_akms.append(aname)
                            off += 4
                except struct.error:
                    pass

        if rsn_akms:
            has_wpa3 = any("WPA3" in a for a in rsn_akms)
            has_wpa2 = any("WPA2" in a for a in rsn_akms)
            has_owe = any("OWE" in a for a in rsn_akms)
            if has_wpa3 and has_wpa2:
                auth = (
                    "WPA2/WPA3-Personal"
                    if any("Personal" in a for a in rsn_akms)
                    else "WPA2/WPA3-Enterprise"
                )
            elif has_wpa3:
                auth = next(a for a in rsn_akms if "WPA3" in a)
            elif has_owe:
                auth = "Enhanced Open (OWE)"
            else:
                auth = rsn_akms[0]
            cipher = "/".join(rsn_ciphers) if rsn_ciphers else "AES-CCMP"
            return auth, cipher, pmf_state

        if has_rsn_ie:
            cipher = "/".join(rsn_ciphers) if rsn_ciphers else "AES-CCMP"
            return "WPA2/WPA3 (RSN)", cipher, pmf_state

        if wpa1_akms:
            auth = wpa1_akms[0]
            cipher = "/".join(wpa1_ciphers) if wpa1_ciphers else "TKIP"
            return auth, cipher, ""

        if capability_info & 0x0010:
            return "WEP", "WEP", ""
        return "Open", "None", ""

    @classmethod
    def _analyze_anomalies(
        cls, current_connections: list[dict], bss_entries: list[dict]
    ) -> list[dict]:
        """Identify Wi-Fi security risks and Evil-Twin indicators without mesh false positives."""
        warnings: list[dict] = []

        for conn in current_connections:
            ssid = conn.get("ssid", "<Hidden SSID>")
            auth = conn.get("auth", "Unknown")
            cipher = conn.get("cipher", "Unknown")
            _, risk = cls._grade_security(auth, cipher)
            if risk == "High":
                warnings.append({
                    "severity": "HIGH",
                    "title": f"Active connection '{ssid}' uses insecure encryption ({auth} / {cipher})",
                    "detail": (
                        "Traffic on this wireless link can be intercepted locally. "
                        "Avoid sensitive logins or use a trusted VPN."
                    ),
                })
            elif risk == "Medium":
                warnings.append({
                    "severity": "MEDIUM",
                    "title": f"Active connection '{ssid}' uses deprecated security ({auth} / {cipher})",
                    "detail": (
                        "Legacy WPA/TKIP is vulnerable to downgrade and cryptanalytic attacks. "
                        "Prefer WPA2-AES or WPA3."
                    ),
                })

        by_ssid: dict[str, list[dict]] = {}
        for entry in bss_entries:
            ssid = entry.get("ssid", "")
            if not ssid or ssid in ("<Hidden SSID>", "<redacted>"):
                continue
            by_ssid.setdefault(ssid, []).append(entry)

        for ssid, aps in sorted(by_ssid.items(), key=lambda kv: kv[0].lower()):
            if len(aps) < 2:
                continue

            has_encrypted = any(ap.get("risk") in ("Strong", "Good") for ap in aps)
            has_open_or_wep = any(ap.get("risk") == "High" for ap in aps)

            if has_encrypted and has_open_or_wep:
                open_bssids = ", ".join(
                    ap["bssid"] for ap in aps if ap.get("risk") == "High"
                )[:80]
                enc_modes = ", ".join(
                    sorted({ap["auth"] for ap in aps if ap.get("risk") in ("Strong", "Good")})
                )
                warnings.append({
                    "severity": "HIGH",
                    "title": f"Potential Evil Twin / Security Downgrade on SSID '{ssid}'",
                    "detail": (
                        f"Broadcast simultaneously as {enc_modes} AND "
                        f"unencrypted/WEP (BSSID: {open_bssids})."
                    ),
                })

            vendors = sorted({
                ap.get("vendor", "Unknown")
                for ap in aps
                if ap.get("vendor") and ap.get("vendor") != "Unknown"
            })
            if len(vendors) >= 2:
                warnings.append({
                    "severity": "ADVISORY",
                    "title": f"Mixed AP hardware vendors detected for SSID '{ssid}' ({len(aps)} APs)",
                    "detail": (
                        f"Vendors seen: {', '.join(v[:15] for v in vendors[:4])}. "
                        "Common with range extenders, but verify if unexpected on a corporate/home network."
                    ),
                })

        return warnings

    # --- Platform collectors ---

    def _collect_windows(
        self,
        active_rescan: bool = False,
        stop_event: threading.Event | None = None,
    ) -> dict:
        """Read-only Wi-Fi audit via Windows native wlanapi.dll (never reads saved credentials)."""
        result = {
            "platform": "Windows",
            "hostname": socket.gethostname(),
            "status": "ok",
            "message": "",
            "location_blocked": False,
            "interfaces": [],
            "current_connections": [],
            "networks": [],
            "warnings": [],
        }

        import ctypes
        from ctypes import wintypes

        try:
            wlan_dll = _system_exe("wlanapi.dll")
            if not os.path.isabs(wlan_dll) or not os.path.isfile(wlan_dll):
                raise OSError("wlanapi.dll not present in System32")
            wlan = ctypes.WinDLL(wlan_dll, use_last_error=True)
        except OSError:
            result["status"] = "unavailable"
            result["message"] = "Windows WLAN API (wlanapi.dll) is not available on this system."
            return result

        class _GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class _DOT11_SSID(ctypes.Structure):
            _fields_ = [
                ("uSSIDLength", ctypes.c_ulong),
                ("ucSSID", ctypes.c_ubyte * 32),
            ]

        class _WLAN_INTERFACE_INFO(ctypes.Structure):
            _fields_ = [
                ("InterfaceGuid", _GUID),
                ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", ctypes.c_uint),
            ]

        class _WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("dot11Ssid", _DOT11_SSID),
                ("dot11BssType", ctypes.c_uint),
                ("dot11Bssid", ctypes.c_ubyte * 6),
                ("dot11PhyType", ctypes.c_uint),
                ("uDot11PhyIndex", ctypes.c_ulong),
                ("wlanSignalQuality", ctypes.c_ulong),
                ("ulRxRate", ctypes.c_ulong),
                ("ulTxRate", ctypes.c_ulong),
            ]

        class _WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("bSecurityEnabled", wintypes.BOOL),
                ("bOneXEnabled", wintypes.BOOL),
                ("dot11AuthAlgorithm", ctypes.c_uint),
                ("dot11CipherAlgorithm", ctypes.c_uint),
            ]

        class _WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("isState", ctypes.c_uint),
                ("wlanConnectionMode", ctypes.c_uint),
                ("strProfileName", ctypes.c_wchar * 256),
                ("wlanAssociationAttributes", _WLAN_ASSOCIATION_ATTRIBUTES),
                ("wlanSecurityAttributes", _WLAN_SECURITY_ATTRIBUTES),
            ]

        class _WLAN_AVAILABLE_NETWORK(ctypes.Structure):
            _fields_ = [
                ("strProfileName", ctypes.c_wchar * 256),
                ("dot11Ssid", _DOT11_SSID),
                ("dot11BssType", ctypes.c_uint),
                ("uNumberOfBssids", ctypes.c_ulong),
                ("bNetworkConnectable", wintypes.BOOL),
                ("wlanNotConnectableReason", wintypes.DWORD),
                ("uNumberOfPhyTypes", ctypes.c_ulong),
                ("dot11PhyTypes", ctypes.c_uint * 8),
                ("bMorePhyTypes", wintypes.BOOL),
                ("wlanSignalQuality", ctypes.c_ulong),
                ("bSecurityEnabled", wintypes.BOOL),
                ("dot11DefaultAuthAlgorithm", ctypes.c_uint),
                ("dot11DefaultCipherAlgorithm", ctypes.c_uint),
                ("dwFlags", wintypes.DWORD),
                ("dwReserved", wintypes.DWORD),
            ]

        class _WLAN_RATE_SET(ctypes.Structure):
            _fields_ = [
                ("uRateSetLength", ctypes.c_ulong),
                ("usRateSet", ctypes.c_ushort * 126),
            ]

        class _WLAN_BSS_ENTRY(ctypes.Structure):
            _fields_ = [
                ("dot11Ssid", _DOT11_SSID),
                ("uPhyId", ctypes.c_ulong),
                ("dot11Bssid", ctypes.c_ubyte * 6),
                ("dot11BssType", ctypes.c_uint),
                ("dot11BssPhyType", ctypes.c_uint),
                ("lRssi", ctypes.c_long),
                ("uLinkQuality", ctypes.c_ulong),
                ("bInRegDomain", ctypes.c_ubyte),
                ("usBeaconPeriod", ctypes.c_ushort),
                ("ullTimestamp", ctypes.c_ulonglong),
                ("ullHostTimestamp", ctypes.c_ulonglong),
                ("usCapabilityInformation", ctypes.c_ushort),
                ("ulChCenterFrequency", ctypes.c_ulong),
                ("wlanRateSet", _WLAN_RATE_SET),
                ("ulIeOffset", ctypes.c_ulong),
                ("ulIeSize", ctypes.c_ulong),
            ]

        wlan.WlanOpenHandle.argtypes = [
            wintypes.DWORD, ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.HANDLE),
        ]
        wlan.WlanOpenHandle.restype = wintypes.DWORD
        wlan.WlanCloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        wlan.WlanCloseHandle.restype = wintypes.DWORD
        wlan.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        wlan.WlanFreeMemory.restype = None
        wlan.WlanEnumInterfaces.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        ]
        wlan.WlanEnumInterfaces.restype = wintypes.DWORD
        wlan.WlanQueryInterface.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_GUID), ctypes.c_uint,
            ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
        ]
        wlan.WlanQueryInterface.restype = wintypes.DWORD
        wlan.WlanGetAvailableNetworkList.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_GUID), wintypes.DWORD,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        ]
        wlan.WlanGetAvailableNetworkList.restype = wintypes.DWORD
        wlan.WlanGetNetworkBssList.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_GUID), ctypes.c_void_p,
            ctypes.c_uint, wintypes.BOOL, ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        wlan.WlanGetNetworkBssList.restype = wintypes.DWORD
        wlan.WlanScan.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_GUID),
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ]
        wlan.WlanScan.restype = wintypes.DWORD

        neg_ver = wintypes.DWORD(0)
        h_client = wintypes.HANDLE()
        rc = wlan.WlanOpenHandle(2, None, ctypes.byref(neg_ver), ctypes.byref(h_client))
        if rc == 1062:
            result["status"] = "service_stopped"
            result["message"] = "WLAN AutoConfig service (WlanSvc) is not running."
            return result
        if rc == 5:
            result["status"] = "access_denied"
            result["message"] = "Access denied opening Windows WLAN service."
            return result
        if rc != 0:
            result["status"] = "error"
            result["message"] = f"Unable to open Windows WLAN API (error {rc})."
            return result

        try:
            p_if_list = ctypes.c_void_p()
            rc = wlan.WlanEnumInterfaces(h_client, None, ctypes.byref(p_if_list))
            if rc != 0 or not p_if_list.value:
                result["status"] = "error"
                result["message"] = f"Failed to enumerate wireless interfaces (error {rc})."
                return result

            iface_records = []
            try:
                num_ifaces = ctypes.c_uint.from_address(p_if_list.value).value
                base_addr = p_if_list.value + 8
                stride = ctypes.sizeof(_WLAN_INTERFACE_INFO)
                for idx in range(num_ifaces):
                    info = _WLAN_INTERFACE_INFO.from_address(base_addr + idx * stride)
                    guid_copy = _GUID()
                    ctypes.memmove(
                        ctypes.byref(guid_copy),
                        ctypes.byref(info.InterfaceGuid),
                        ctypes.sizeof(_GUID),
                    )
                    state_name = self._IFACE_STATE_NAMES.get(
                        info.isState, f"State({info.isState})"
                    )
                    iface_records.append(
                        (guid_copy, info.strInterfaceDescription, info.isState, state_name)
                    )
                    result["interfaces"].append({
                        "description": info.strInterfaceDescription,
                        "state": state_name,
                    })
            finally:
                wlan.WlanFreeMemory(p_if_list)

            if not iface_records:
                result["status"] = "no_adapter"
                result["message"] = "No wireless network adapter detected on this machine."
                return result

            if active_rescan:
                for guid_copy, _, _, _ in iface_records:
                    if stop_event and stop_event.is_set():
                        return result
                    try:
                        wlan.WlanScan(h_client, ctypes.byref(guid_copy), None, None, None)
                    except Exception:
                        pass
                for _ in range(15):
                    if stop_event and stop_event.is_set():
                        return result
                    time.sleep(0.1)

            seen_bssids = set()
            for guid_copy, desc, state_code, _state_name in iface_records:
                if stop_event and stop_event.is_set():
                    break

                # 1. Active connection (wlan_intf_opcode_current_connection = 7)
                if state_code == 1:
                    data_size = wintypes.DWORD(0)
                    p_conn = ctypes.c_void_p()
                    q_rc = wlan.WlanQueryInterface(
                        h_client, ctypes.byref(guid_copy), 7, None,
                        ctypes.byref(data_size), ctypes.byref(p_conn), None,
                    )
                    if q_rc == 0 and p_conn.value:
                        try:
                            if data_size.value >= ctypes.sizeof(_WLAN_CONNECTION_ATTRIBUTES):
                                conn = _WLAN_CONNECTION_ATTRIBUTES.from_address(p_conn.value)
                                assoc = conn.wlanAssociationAttributes
                                sec = conn.wlanSecurityAttributes
                                ssid_len = min(int(assoc.dot11Ssid.uSSIDLength), 32)
                                ssid = self._sanitize_ssid(bytes(assoc.dot11Ssid.ucSSID[:ssid_len]))
                                bssid = self._format_bssid(assoc.dot11Bssid)
                                auth = self._AUTH_NAMES.get(
                                    sec.dot11AuthAlgorithm, f"Auth({sec.dot11AuthAlgorithm})"
                                )
                                cipher = self._CIPHER_NAMES.get(
                                    sec.dot11CipherAlgorithm, f"Cipher({sec.dot11CipherAlgorithm})"
                                )
                                phy = self._PHY_NAMES.get(
                                    assoc.dot11PhyType, f"PHY({assoc.dot11PhyType})"
                                )
                                grade, risk = self._grade_security(auth, cipher)
                                result["current_connections"].append({
                                    "adapter": desc,
                                    "ssid": ssid,
                                    "bssid": bssid,
                                    "vendor": self._lookup_bssid_vendor(bssid),
                                    "auth": auth,
                                    "cipher": cipher,
                                    "grade": grade,
                                    "risk": risk,
                                    "signal_pct": int(assoc.wlanSignalQuality),
                                    "phy": phy,
                                    "rx_mbps": round(assoc.ulRxRate / 1000.0, 1),
                                    "tx_mbps": round(assoc.ulTxRate / 1000.0, 1),
                                })
                        finally:
                            wlan.WlanFreeMemory(p_conn)
                    elif q_rc == 5:
                        result["location_blocked"] = True

                # 2. Available network list (fallback auth/cipher map by SSID)
                avail_map: dict[str, tuple[str, str, int]] = {}
                p_avail = ctypes.c_void_p()
                av_rc = wlan.WlanGetAvailableNetworkList(
                    h_client, ctypes.byref(guid_copy), 0x00000003,
                    None, ctypes.byref(p_avail),
                )
                if av_rc == 0 and p_avail.value:
                    try:
                        n_avail = ctypes.c_uint.from_address(p_avail.value).value
                        a_base = p_avail.value + 8
                        a_stride = ctypes.sizeof(_WLAN_AVAILABLE_NETWORK)
                        for idx in range(n_avail):
                            net = _WLAN_AVAILABLE_NETWORK.from_address(
                                a_base + idx * a_stride
                            )
                            slen = min(int(net.dot11Ssid.uSSIDLength), 32)
                            ssid = self._sanitize_ssid(bytes(net.dot11Ssid.ucSSID[:slen]))
                            auth = self._AUTH_NAMES.get(
                                net.dot11DefaultAuthAlgorithm, "Unknown"
                            )
                            cipher = self._CIPHER_NAMES.get(
                                net.dot11DefaultCipherAlgorithm, "Unknown"
                            )
                            avail_map.setdefault(
                                ssid, (auth, cipher, int(net.wlanSignalQuality))
                            )
                    finally:
                        wlan.WlanFreeMemory(p_avail)
                elif av_rc == 5:
                    result["location_blocked"] = True

                # 3. Per-BSSID list (exact BSSID, RSSI, frequency/channel, raw RSN/WPA IEs)
                p_bss = ctypes.c_void_p()
                bss_rc = wlan.WlanGetNetworkBssList(
                    h_client, ctypes.byref(guid_copy), None, 3, False,
                    None, ctypes.byref(p_bss),
                )
                if bss_rc == 5:
                    result["location_blocked"] = True
                elif bss_rc == 0 and p_bss.value:
                    try:
                        total_size = ctypes.c_uint.from_address(p_bss.value).value
                        n_bss = ctypes.c_uint.from_address(p_bss.value + 4).value
                        b_base = p_bss.value + 8
                        b_stride = ctypes.sizeof(_WLAN_BSS_ENTRY)
                        for idx in range(n_bss):
                            entry_addr = b_base + idx * b_stride
                            if (entry_addr - p_bss.value) + b_stride > total_size:
                                break
                            bss = _WLAN_BSS_ENTRY.from_address(entry_addr)
                            slen = min(int(bss.dot11Ssid.uSSIDLength), 32)
                            ssid = self._sanitize_ssid(bytes(bss.dot11Ssid.ucSSID[:slen]))
                            bssid = self._format_bssid(bss.dot11Bssid)
                            dedup_key = (ssid, bssid)
                            if dedup_key in seen_bssids:
                                continue
                            seen_bssids.add(dedup_key)

                            ie_bytes = b""
                            if bss.ulIeOffset > 0 and bss.ulIeSize > 0:
                                ie_start = entry_addr + bss.ulIeOffset
                                ie_rel_end = (ie_start - p_bss.value) + bss.ulIeSize
                                if ie_rel_end <= total_size and bss.ulIeSize <= 65536:
                                    ie_bytes = ctypes.string_at(ie_start, bss.ulIeSize)

                            if ie_bytes:
                                auth, cipher, pmf = self._parse_bss_security_from_ies(
                                    ie_bytes, int(bss.usCapabilityInformation)
                                )
                                if auth == "WPA2/WPA3 (RSN)" and ssid in avail_map:
                                    av_auth, av_cipher, _ = avail_map[ssid]
                                    if av_auth and av_auth not in ("Open", "WEP", "Unknown"):
                                        auth = av_auth
                                    if av_cipher and av_cipher not in ("None", "WEP", "Unknown"):
                                        cipher = av_cipher
                            elif ssid in avail_map:
                                auth, cipher, _ = avail_map[ssid]
                                pmf = ""
                            else:
                                auth = (
                                    "WEP"
                                    if (bss.usCapabilityInformation & 0x0010)
                                    else "Open"
                                )
                                cipher = "WEP" if auth == "WEP" else "None"
                                pmf = ""

                            grade, risk = self._grade_security(auth, cipher)
                            band, channel = self._freq_khz_to_band_channel(
                                int(bss.ulChCenterFrequency)
                            )
                            result["networks"].append({
                                "ssid": ssid,
                                "bssid": bssid,
                                "vendor": self._lookup_bssid_vendor(bssid),
                                "auth": auth,
                                "cipher": cipher,
                                "pmf": pmf,
                                "grade": grade,
                                "risk": risk,
                                "signal_pct": int(bss.uLinkQuality),
                                "rssi_dbm": int(bss.lRssi),
                                "band": band,
                                "channel": channel,
                                "phy": self._PHY_NAMES.get(bss.dot11BssPhyType, ""),
                            })
                    finally:
                        wlan.WlanFreeMemory(p_bss)

            result["networks"].sort(
                key=lambda n: (n["signal_pct"], n["rssi_dbm"]), reverse=True
            )
            result["warnings"] = self._analyze_anomalies(
                result["current_connections"], result["networks"]
            )
            return result
        finally:
            wlan.WlanCloseHandle(h_client, None)

    @staticmethod
    def _split_nmcli_escaped(line: str) -> list[str]:
        """Split a terse nmcli line on unescaped ':' separators."""
        fields: list[str] = []
        buf: list[str] = []
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if ch == "\\" and i + 1 < n:
                buf.append(line[i + 1])
                i += 2
            elif ch == ":":
                fields.append("".join(buf))
                buf = []
                i += 1
            else:
                buf.append(ch)
                i += 1
        fields.append("".join(buf))
        return fields

    @classmethod
    def _parse_nmcli_security(cls, raw_sec: str) -> tuple[str, str]:
        sec = (raw_sec or "").strip()
        if not sec or sec == "--":
            return "Open", "None"
        sec_u = sec.upper()
        if "WEP" in sec_u:
            return "WEP", "WEP"
        has_wpa3 = "WPA3" in sec_u or "SAE" in sec_u
        has_wpa2 = "WPA2" in sec_u
        has_wpa1 = bool(re.search(r"\bWPA1\b", sec_u))
        has_ent = "802.1X" in sec_u or "EAP" in sec_u
        if "OWE" in sec_u:
            return "Enhanced Open (OWE)", "AES-CCMP"
        if has_wpa3 and has_wpa2:
            auth = "WPA2/WPA3-Enterprise" if has_ent else "WPA2/WPA3-Personal"
            return auth, "AES-CCMP"
        if has_wpa3:
            auth = "WPA3-Enterprise" if has_ent else "WPA3-Personal (SAE)"
            return auth, "AES-CCMP"
        if has_wpa2:
            auth = "WPA2-Enterprise" if has_ent else "WPA2-Personal"
            return auth, "TKIP" if "TKIP" in sec_u else "AES-CCMP"
        if has_wpa1:
            auth = "WPA-Enterprise" if has_ent else "WPA-Personal"
            return auth, "TKIP"
        return sec, "Unknown"

    def _collect_linux(self, active_rescan: bool = False) -> dict:
        """Read-only Wi-Fi audit on Linux using nmcli (non-root safe) with iw fallback."""
        result = {
            "platform": "Linux",
            "hostname": socket.gethostname(),
            "status": "ok",
            "message": "",
            "location_blocked": False,
            "interfaces": [],
            "current_connections": [],
            "networks": [],
            "warnings": [],
        }

        dev_out = (
            self._run(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device"])
            if shutil.which("nmcli")
            else None
        )
        if dev_out is not None:
            for line in dev_out.splitlines():
                parts = self._split_nmcli_escaped(line)
                if len(parts) >= 3 and parts[1].strip().lower() == "wifi":
                    result["interfaces"].append({
                        "description": parts[0].strip(),
                        "state": parts[2].strip().capitalize(),
                    })

            if not result["interfaces"]:
                result["status"] = "no_adapter"
                result["message"] = "No wireless network adapter detected on this machine."
                return result

            cmd = [
                "nmcli", "-t", "-e", "yes",
                "-f", "IN-USE,SSID,BSSID,SECURITY,CHAN,FREQ,SIGNAL,DEVICE",
                "dev", "wifi", "list",
                "--rescan", "yes" if active_rescan else "no",
            ]
            wifi_out = self._run(cmd)
            if not wifi_out and not active_rescan:
                # Fallback to auto if cache is empty
                cmd[-1] = "auto"
                wifi_out = self._run(cmd)

            seen_bssids = set()
            for line in (wifi_out or "").splitlines():
                parts = self._split_nmcli_escaped(line)
                if len(parts) < 7:
                    continue
                in_use = parts[0].strip() == "*"
                ssid = self._sanitize_ssid(parts[1])
                bssid = parts[2].strip().upper()
                auth, cipher = self._parse_nmcli_security(parts[3])
                chan = parts[4].strip() or "?"
                freq_m = re.search(r"(\d+)", parts[5])
                freq_mhz = int(freq_m.group(1)) if freq_m else 0
                band, calc_ch = self._freq_khz_to_band_channel(freq_mhz * 1000)
                channel = chan if chan != "?" else calc_ch
                try:
                    sig_pct = int(parts[6].strip())
                except ValueError:
                    sig_pct = 0
                adapter = parts[7].strip() if len(parts) >= 8 else (
                    result["interfaces"][0]["description"] if result["interfaces"] else "wlan0"
                )
                rssi_est = int((sig_pct / 2) - 100) if sig_pct > 0 else -100
                grade, risk = self._grade_security(auth, cipher)
                vendor = self._lookup_bssid_vendor(bssid)

                dedup_key = (ssid, bssid)
                if dedup_key not in seen_bssids:
                    seen_bssids.add(dedup_key)
                    result["networks"].append({
                        "ssid": ssid,
                        "bssid": bssid or "Unknown",
                        "vendor": vendor,
                        "auth": auth,
                        "cipher": cipher,
                        "pmf": "",
                        "grade": grade,
                        "risk": risk,
                        "signal_pct": sig_pct,
                        "rssi_dbm": rssi_est,
                        "band": band,
                        "channel": channel,
                        "phy": "",
                    })

                if in_use:
                    result["current_connections"].append({
                        "adapter": adapter,
                        "ssid": ssid,
                        "bssid": bssid or "Unknown",
                        "vendor": vendor,
                        "auth": auth,
                        "cipher": cipher,
                        "grade": grade,
                        "risk": risk,
                        "signal_pct": sig_pct,
                        "phy": "",
                        "rx_mbps": 0.0,
                        "tx_mbps": 0.0,
                    })

            result["networks"].sort(
                key=lambda n: (n["signal_pct"], n["rssi_dbm"]), reverse=True
            )
            result["warnings"] = self._analyze_anomalies(
                result["current_connections"], result["networks"]
            )
            return result

        # Fallback to `iw` if NetworkManager is not installed
        if shutil.which("iw"):
            dev_out = self._run(["iw", "dev"])
            ifaces = re.findall(r"^\s*Interface\s+(\S+)", dev_out or "", re.MULTILINE)
            if not ifaces:
                result["status"] = "no_adapter"
                result["message"] = "No wireless network adapter detected on this machine."
                return result
            for iface in ifaces:
                link_out = self._run(["iw", "dev", iface, "link"]) or ""
                connected = "connected to " in link_out.lower()
                result["interfaces"].append({
                    "description": iface,
                    "state": "Connected" if connected else "Disconnected",
                })
                if connected:
                    bssid_m = re.search(r"Connected to ([0-9a-fA-F:]{17})", link_out)
                    ssid_m = re.search(r"^\s*SSID:\s*(.+)$", link_out, re.MULTILINE)
                    sig_m = re.search(r"signal:\s*(-?\d+)\s*dBm", link_out)
                    bssid = bssid_m.group(1).upper() if bssid_m else "Unknown"
                    ssid = self._sanitize_ssid(ssid_m.group(1)) if ssid_m else "<Hidden SSID>"
                    rssi = int(sig_m.group(1)) if sig_m else -100
                    sig_pct = max(0, min(100, 2 * (rssi + 100)))
                    result["current_connections"].append({
                        "adapter": iface,
                        "ssid": ssid,
                        "bssid": bssid,
                        "vendor": self._lookup_bssid_vendor(bssid),
                        "auth": "Unknown",
                        "cipher": "Unknown",
                        "grade": "Unknown",
                        "risk": "Unknown",
                        "signal_pct": sig_pct,
                        "phy": "",
                        "rx_mbps": 0.0,
                        "tx_mbps": 0.0,
                    })
            return result

        result["status"] = "unavailable"
        result["message"] = "Neither nmcli nor iw was found to inspect Linux Wi-Fi state."
        return result

    def _collect_macos(self) -> dict:
        """Read-only Wi-Fi audit on macOS via system_profiler SPAirPortDataType."""
        result = {
            "platform": "Darwin",
            "hostname": socket.gethostname(),
            "status": "ok",
            "message": "",
            "location_blocked": False,
            "interfaces": [],
            "current_connections": [],
            "networks": [],
            "warnings": [],
        }

        out = self._run(["system_profiler", "SPAirPortDataType", "-json"])
        if not out:
            result["status"] = "unavailable"
            result["message"] = "Unable to query macOS AirPort / Wi-Fi data."
            return result

        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            result["status"] = "error"
            result["message"] = "Failed to parse macOS SPAirPortDataType output."
            return result

        def _parse_sec(raw_s: str) -> tuple[str, str]:
            s = (raw_s or "").replace("spairport_security_mode_", "").strip().lower()
            if not s or "redacted" in s or "unknown" in s:
                return "Unknown", "Unknown"
            if "owe" in s or "enhanced_open" in s or "enhanced open" in s:
                return "OWE (Enhanced Open)", "AES-CCMP"
            if "none" in s or s == "open" or "open_" in s:
                return "Open", "None"
            if "wep" in s:
                return "WEP", "WEP"
            if "wpa3" in s and "wpa2" in s:
                return (
                    "WPA2/WPA3-Enterprise" if "enterprise" in s else "WPA2/WPA3-Personal",
                    "AES-CCMP",
                )
            if "wpa3" in s:
                return "WPA3-Enterprise" if "enterprise" in s else "WPA3-Personal (SAE)", "AES-CCMP"
            if "wpa2" in s:
                return "WPA2-Enterprise" if "enterprise" in s else "WPA2-Personal", "AES-CCMP"
            if "wpa" in s:
                return "WPA-Personal", "TKIP"
            return raw_s, "Unknown"

        def _parse_rate(raw_rate) -> float:
            if raw_rate is None:
                return 0.0
            try:
                return float(raw_rate)
            except (TypeError, ValueError):
                m = re.search(r"(\d+(?:\.\d+)?)", str(raw_rate))
                return float(m.group(1)) if m else 0.0

        airports = data.get("SPAirPortDataType") or []
        for entry in airports:
            for iface in entry.get("spairport_airport_interfaces") or []:
                name = iface.get("_name") or "en0"
                raw_status = str(iface.get("spairport_status_information") or "").lower()
                connected = (
                    "connected" in raw_status
                    and "not_connected" not in raw_status
                    and "not connected" not in raw_status
                    and "disconnected" not in raw_status
                )
                result["interfaces"].append({
                    "description": name,
                    "state": "Connected" if connected else "Disconnected",
                })

                cur = iface.get("spairport_current_network_information")
                if isinstance(cur, dict):
                    raw_ssid = str(cur.get("_name") or "")
                    if raw_ssid.lower() == "<redacted>":
                        result["location_blocked"] = True
                    ssid = self._sanitize_ssid(raw_ssid)
                    auth, cipher = _parse_sec(cur.get("spairport_security_mode") or "")
                    grade, risk = self._grade_security(auth, cipher)
                    bssid = str(cur.get("spairport_network_bssid") or "Unknown").upper()
                    sig_noise = str(cur.get("spairport_signal_noise") or "")
                    sig_m = re.search(r"(-?\d+)\s*dBm", sig_noise)
                    rssi = int(sig_m.group(1)) if sig_m else -100
                    sig_pct = max(0, min(100, 2 * (rssi + 100))) if sig_m else 0
                    result["current_connections"].append({
                        "adapter": name,
                        "ssid": ssid,
                        "bssid": bssid,
                        "vendor": self._lookup_bssid_vendor(bssid),
                        "auth": auth,
                        "cipher": cipher,
                        "grade": grade,
                        "risk": risk,
                        "signal_pct": sig_pct,
                        "phy": str(cur.get("spairport_network_phymode") or ""),
                        "rx_mbps": 0.0,
                        "tx_mbps": _parse_rate(cur.get("spairport_network_rate")),
                    })

                for net in iface.get("spairport_airport_other_local_wireless_networks") or []:
                    if not isinstance(net, dict):
                        continue
                    raw_ssid = str(net.get("_name") or "")
                    if raw_ssid.lower() == "<redacted>":
                        result["location_blocked"] = True
                    ssid = self._sanitize_ssid(raw_ssid)
                    auth, cipher = _parse_sec(net.get("spairport_security_mode") or "")
                    grade, risk = self._grade_security(auth, cipher)
                    bssid = str(net.get("spairport_network_bssid") or "Unknown").upper()
                    ch_raw = str(net.get("spairport_network_channel") or "?")
                    ch_m = re.search(r"(\d+)", ch_raw)
                    channel = ch_m.group(1) if ch_m else "?"
                    ch_low = ch_raw.lower()
                    if re.search(r"6\s*ghz", ch_low):
                        band = "6 GHz"
                    elif re.search(r"5\s*ghz", ch_low):
                        band = "5 GHz"
                    elif re.search(r"2\.4\s*ghz", ch_low):
                        band = "2.4 GHz"
                    elif channel.isdigit():
                        band = "5 GHz" if int(channel) > 14 else "2.4 GHz"
                    else:
                        band = "Unknown"
                    sig_noise = str(net.get("spairport_signal_noise") or "")
                    sig_m = re.search(r"(-?\d+)\s*dBm", sig_noise)
                    rssi = int(sig_m.group(1)) if sig_m else -100
                    sig_pct = max(0, min(100, 2 * (rssi + 100))) if sig_m else 0
                    result["networks"].append({
                        "ssid": ssid,
                        "bssid": bssid,
                        "vendor": self._lookup_bssid_vendor(bssid),
                        "auth": auth,
                        "cipher": cipher,
                        "pmf": "",
                        "grade": grade,
                        "risk": risk,
                        "signal_pct": sig_pct,
                        "rssi_dbm": rssi,
                        "band": band,
                        "channel": channel,
                        "phy": str(net.get("spairport_network_phymode") or ""),
                    })

        if not result["interfaces"]:
            result["status"] = "no_adapter"
            result["message"] = "No wireless network adapter detected on this machine."
            return result

        result["networks"].sort(
            key=lambda n: (n["signal_pct"], n["rssi_dbm"]), reverse=True
        )
        result["warnings"] = self._analyze_anomalies(
            result["current_connections"], result["networks"]
        )
        return result

    # --- Public API ---

    def collect_wifi_audit(
        self,
        active_rescan: bool = False,
        stop_event: threading.Event | None = None,
    ) -> dict:
        """Collect full cross-platform Wi-Fi security data."""
        if self.system == "Windows":
            return self._collect_windows(
                active_rescan=active_rescan, stop_event=stop_event
            )
        if self.system == "Linux":
            return self._collect_linux(active_rescan=active_rescan)
        if self.system == "Darwin":
            return self._collect_macos()
        return {
            "platform": self.system,
            "hostname": socket.gethostname(),
            "status": "unsupported",
            "message": f"Wi-Fi security analysis is not supported on {self.system}.",
            "location_blocked": False,
            "interfaces": [],
            "current_connections": [],
            "networks": [],
            "warnings": [],
        }

    @classmethod
    def filter_view(cls, report: dict, view: str = "all") -> dict:
        """Project a full Wi-Fi audit dict into a focused view ('all', 'ssid', 'current', 'security', 'nearby')."""
        v = view if view in cls._VALID_VIEWS else "all"
        base = {
            "platform": report.get("platform"),
            "hostname": report.get("hostname"),
            "status": report.get("status", "ok"),
            "view": v,
        }
        if report.get("message"):
            base["message"] = report["message"]
        if report.get("location_blocked"):
            base["location_blocked"] = True

        if v == "all":
            return {**report, "view": "all"}

        if v == "ssid":
            active_ssids = list(
                dict.fromkeys(
                    c.get("ssid", "<Hidden SSID>")
                    for c in report.get("current_connections", [])
                )
            )
            nearby_ssids = list(
                dict.fromkeys(
                    n.get("ssid", "<Hidden SSID>")
                    for n in report.get("networks", [])
                )
            )
            base["active_ssids"] = active_ssids
            base["nearby_ssids"] = nearby_ssids
            return base

        if v == "current":
            base["interfaces"] = report.get("interfaces", [])
            base["current_connections"] = report.get("current_connections", [])
            return base

        if v == "security":
            risky = [
                n
                for n in report.get("networks", [])
                if n.get("risk") in ("High", "Medium")
            ]
            base["warnings"] = report.get("warnings", [])
            base["insecure_networks"] = risky
            return base

        # v == "nearby"
        base["networks"] = report.get("networks", [])
        return base

    def audit(self, view: str = "all", active_rescan: bool = False) -> dict:
        """Run the Wi-Fi Security Analyzer and return a structured report."""
        full = self.collect_wifi_audit(active_rescan=active_rescan)
        return self.filter_view(full, view=view)

    @classmethod
    def format_report(cls, report: dict) -> str:
        """Format Wi-Fi Security Analyzer results into clean plain-text CLI output."""
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        try:
            "–→".encode(encoding)
            dash, arrow = "–", "→"
        except (UnicodeEncodeError, LookupError):
            dash, arrow = "-", "->"

        status = report.get("status", "ok")
        if status != "ok":
            return f"Status: {report.get('message') or status}"

        view = report.get("view", "all")
        lines: list[str] = []

        if view == "ssid":
            active = report.get("active_ssids", [])
            nearby = report.get("nearby_ssids", [])
            lines.append("Active Wi-Fi SSID:")
            if active:
                for s in active:
                    lines.append(f"  - {s}")
            else:
                lines.append("  (none)")
            lines.append("")
            lines.append(f"Nearby Wi-Fi SSIDs ({len(nearby)}):")
            if nearby:
                for s in nearby:
                    lines.append(f"  - {s}")
            else:
                lines.append("  (none)")
            if report.get("location_blocked"):
                lines.append("")
                lines.append(
                    "[!] Nearby SSIDs were restricted by OS Location privacy settings."
                )
            return "\n".join(lines)

        if view in ("all", "current"):
            if report.get("interfaces"):
                lines.append("Wireless Adapters:")
                for iface in report.get("interfaces", []):
                    lines.append(f"  - {iface['description']} ({iface['state']})")
                lines.append("")

            conns = report.get("current_connections", [])
            has_connected_iface = any(
                str(i.get("state") or "").lower() == "connected"
                for i in (report.get("interfaces") or [])
            )
            lines.append("Active Wi-Fi Connection:")
            if not conns:
                if report.get("location_blocked") and has_connected_iface:
                    lines.append(
                        "  Connected (details restricted by OS Location privacy / elevated profile isolation)."
                    )
                    if report.get("platform") == "Windows":
                        lines.append(
                            "  Enable Location Services (Settings -> Privacy & security -> Location) to view SSID/BSSID."
                        )
                else:
                    lines.append("  Not currently connected to a Wi-Fi network.")
            else:
                for c in conns:
                    lines.append(f"  SSID:       {c['ssid']}")
                    lines.append(
                        f"  Security:   {c['grade']} | Cipher: {c['cipher']}"
                    )
                    lines.append(
                        f"  BSSID:      {c['bssid']} ({str(c.get('vendor', 'Unknown'))[:15]})"
                    )
                    link_parts = [f"Signal {c.get('signal_pct', 0)}%"]
                    if c.get("phy"):
                        link_parts.append(f"PHY: {c['phy']}")
                    if c.get("rx_mbps") or c.get("tx_mbps"):
                        link_parts.append(
                            f"Rx {c.get('rx_mbps', 0)} Mbps / Tx {c.get('tx_mbps', 0)} Mbps"
                        )
                    lines.append(f"  Link:       {' | '.join(link_parts)}")
            if view == "current":
                if report.get("location_blocked"):
                    lines.append("")
                    lines.append(
                        "[!] Active Wi-Fi details were restricted by OS Location privacy settings."
                    )
                return "\n".join(lines)
            lines.append("")

        if view in ("all", "security"):
            warnings = report.get("warnings", [])
            lines.append(f"Security Findings & Warnings ({len(warnings)}):")
            if not warnings:
                lines.append(
                    "  No active Wi-Fi security anomalies or Evil-Twin conflicts detected."
                )
            else:
                for w in warnings:
                    lines.append(f"  [{w['severity']}] {w['title']}")
                    lines.append(f"         {arrow} {w['detail']}")
            if view == "security":
                risky = report.get("insecure_networks", [])
                lines.append("")
                lines.append(f"Insecure / Weak Nearby Networks ({len(risky)}):")
                if not risky:
                    lines.append("  None detected.")
                else:
                    for n in risky:
                        lines.append(
                            f"  - {n['ssid']} | {n['grade']} | {n['bssid']} "
                            f"({n['band']} Ch{n['channel']}, {n['signal_pct']}%)"
                        )
                if report.get("location_blocked"):
                    lines.append("")
                    lines.append(
                        "[!] Nearby BSSID scan was restricted by OS Location privacy settings."
                    )
                return "\n".join(lines)
            lines.append("")

        if report.get("location_blocked"):
            lines.append(
                "[!] Nearby BSSID scan was restricted by OS Location privacy settings."
            )
            lines.append("")

        if view in ("all", "nearby"):
            nets = report.get("networks", [])
            high_cnt = sum(1 for n in nets if n.get("risk") == "High")
            med_cnt = sum(1 for n in nets if n.get("risk") == "Medium")
            summary_note = (
                f"  (Open/WEP: {high_cnt} | Legacy WPA/TKIP: {med_cnt})"
                if nets
                else ""
            )
            lines.append(f"Nearby Wi-Fi Access Points Detected: {len(nets)}{summary_note}")
            if not nets:
                if not report.get("location_blocked"):
                    lines.append(
                        "  No nearby Wi-Fi access points found. Try '-wif -scan' to trigger a rescan."
                    )
            else:
                sep = dash * 116
                lines.append(sep)
                lines.append(
                    f"{'SSID':<24} {'Security':<23} {'Cipher':<10} "
                    f"{'Band/Ch':<12} {'Signal':<12} {'BSSID':<18} {'Vendor'}"
                )
                lines.append(sep)
                for n in nets:
                    ssid_disp = str(n.get("ssid", ""))[:23]
                    sec_disp = str(n.get("auth", "Unknown"))
                    if n.get("risk") == "High":
                        sec_disp = f"{sec_disp} [!]"
                    elif n.get("risk") == "Medium":
                        sec_disp = f"{sec_disp} [~]"
                    elif n.get("pmf") == "PMF Required":
                        sec_disp = f"{sec_disp} (PMF)"
                    sec_disp = sec_disp[:22]
                    cipher_disp = str(n.get("cipher", ""))[:9]
                    band_ch = f"{n.get('band', '?')} Ch{n.get('channel', '?')}"
                    sig_disp = f"{n.get('signal_pct', 0):>3}% ({n.get('rssi_dbm', 0)}dBm)"
                    vendor_disp = str(n.get("vendor", "Unknown"))[:15]
                    lines.append(
                        f"{ssid_disp:<24} {sec_disp:<23} {cipher_disp:<10} "
                        f"{band_ch:<12} {sig_disp:<12} {str(n.get('bssid', '')):<18} {vendor_disp}"
                    )

        return "\n".join(lines)


WifiSecurity = WifiSecurityAudit
WifiAuditor = WifiSecurityAudit

if __name__ == "__main__":
    print(json.dumps(WifiSecurityAudit().audit(), indent=2, ensure_ascii=False))
