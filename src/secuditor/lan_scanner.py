# Secuditor CLI – Copyright (c) 2026 Menahem Levinski

"""Cross-platform standalone LAN Discovery & Port Scanner (independent module)."""

from collections.abc import Callable, Iterable
import concurrent.futures
import ipaddress
import platform
import re
import shutil
import socket
import sys
import threading
import time
import uuid

import psutil

from ._utils import _system_exe, run_command, run_command_result
from .gateway_discovery import GatewayDiscoveryAudit

__all__ = ["LanScanner", "LanScannerAudit"]


class LanScannerAudit:
    """Active local-network host discovery and TCP/UDP port scanner across Windows, Linux, and macOS."""

    MAX_SUBNET_HOSTS = 512

    COMMON_PORTS_TCP: tuple[int, ...] = (
        21, 22, 23, 53, 80, 88, 111, 389, 443, 445, 554, 631, 636, 990, 1080,
        1433, 1521, 1883, 2049, 2222, 2375, 2376, 3268, 3269, 3306, 3389,
        5000, 5060, 5061, 5432, 5601, 5900, 5985, 5986, 6379, 8000, 8008,
        8080, 8081, 8443, 8888, 9000, 9001, 9100, 9200, 10000, 10443, 11211,
        27017,
    )

    # Port 67 (DHCP) is resolved passively on Windows via iphlpapi; others use protocol-valid UDP_PROBES.
    COMMON_PORTS_UDP: tuple[int, ...] = (
        53, 67, 69, 123, 137, 161, 520, 1434, 1900, 3478, 5353, 5683, 11211,
    )

    UDP_PROBES: dict[int, bytes] = {
        53: b"\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01",
        69: b"\x00\x01test\x00octet\x00",
        123: b"\x1b" + 47 * b"\0",
        137: (
            b"\x80\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00!\x00\x01"
        ),
        161: (
            b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x00"
            b"\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"
        ),
        520: b"\x01\x01\x00\x00" + 20 * b"\x00",
        1434: b"\x02",
        1900: (
            b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
            b'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n'
        ),
        3478: (
            b"\x00\x01\x00\x00\x21\x12\xa4\x42"
            b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
        ),
        5353: (
            b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"
        ),
        5683: b"\x40\x01\x12\x34",
        11211: b"\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n",
    }

    # Additional common LAN endpoint/IoT/NIC OUI prefixes supplementing GatewayDiscoveryAudit._BUILTIN_OUI_PREFIXES
    _EXTRA_OUI_PREFIXES: dict[str, str] = {
        # Apple
        "00:03:93": "Apple",
        "00:1B:63": "Apple",
        "28:CF:E9": "Apple",
        "3C:15:C2": "Apple",
        "A4:5E:60": "Apple",
        "AC:BC:32": "Apple",
        "F0:18:98": "Apple",
        # Intel
        "00:1B:21": "Intel",
        "3C:A9:F4": "Intel",
        "48:51:B7": "Intel",
        "80:86:F2": "Intel",
        "A4:C4:94": "Intel",
        "D8:F2:CA": "Intel",
        # Dell / HP / Lenovo
        "00:14:22": "Dell",
        "18:03:73": "Dell",
        "F8:B1:56": "Dell",
        "00:17:A4": "HP",
        "3C:D9:2B": "HP",
        "D4:C9:EF": "HP",
        "00:06:1B": "Lenovo",
        "54:EE:75": "Lenovo",
        # Raspberry Pi / Espressif / Synology / QNAP / Brother / Sonos
        "B8:27:EB": "Raspberry Pi",
        "DC:A6:32": "Raspberry Pi",
        "E4:5F:01": "Raspberry Pi",
        "2C:CF:67": "Raspberry Pi",
        "24:0A:C4": "Espressif",
        "30:AE:A4": "Espressif",
        "00:11:32": "Synology",
        "00:08:9B": "QNAP",
        "00:80:77": "Brother",
        "00:0E:58": "Sonos",
        "B8:E9:37": "Sonos",
        # Samsung / Google / Amazon
        "00:12:FB": "Samsung",
        "34:23:BA": "Samsung",
        "3C:5A:B4": "Google",
        "54:60:09": "Google",
        "44:65:0D": "Amazon",
        "74:C2:46": "Amazon",
    }

    _VPN_KEYWORDS: tuple[str, ...] = (
        "vpn",
        "ppp",
        "tap",
        "tun",
        "utun",
        "wg",
        "wireguard",
        "anyconnect",
        "forti",
        "globalprotect",
        "tailscale",
        "zerotier",
        "openvpn",
        "nordlynx",
        "protonvpn",
        "mullvad",
    )

    _VIRTUAL_ADAPTER_HINTS: tuple[str, ...] = (
        "vmnet",
        "virtualbox",
        "vbox",
        "docker",
        "vethernet",
        "hyper-v",
        "wsl",
        "default switch",
        "br-",
        "virbr",
        "veth",
    )

    _TABLE_HEADERS = ("IP Address", "Vendor", "MAC", "Alive", "Open Ports")
    _TABLE_COL_WIDTHS = (15, 26, 20, 8, 40)

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self.system = platform.system()
        self._oui_cache: dict[str, str] = {}
        self._oui_lock = threading.Lock()

    # ------------------------------------------------------------------
    # Helpers: OUI vendor lookup, VPN check, subnet math
    # ------------------------------------------------------------------

    @classmethod
    def _is_vpn_interface_name(cls, name: str | None) -> bool:
        if not name:
            return False
        lname = name.lower()
        return any(k in lname for k in cls._VPN_KEYWORDS)

    @staticmethod
    def _guess_subnet(
        ip: str | None, mask_bits: int = 24
    ) -> ipaddress.IPv4Network | None:
        if not ip:
            return None
        try:
            return ipaddress.IPv4Network(f"{ip}/{mask_bits}", strict=False)
        except ValueError:
            return None

    def _lookup_vendor(self, mac: str | None) -> str:
        """Offline vendor lookup via built-in OUI table + system IEEE OUI files."""
        norm = GatewayDiscoveryAudit._normalize_mac(mac) if mac else None
        if not norm:
            return "Unknown"

        oui = norm[:8].upper()
        with self._oui_lock:
            cached = self._oui_cache.get(oui)
        if cached is not None:
            return cached

        vendor = "Unknown"
        try:
            first_byte = int(norm.split(":", 1)[0], 16)
            if first_byte & 0b00000010:
                vendor = "Virtual/Software MAC"
        except ValueError:
            pass

        if vendor == "Unknown":
            vendor = (
                GatewayDiscoveryAudit._BUILTIN_OUI_PREFIXES.get(oui)
                or self._EXTRA_OUI_PREFIXES.get(oui)
                or GatewayDiscoveryAudit._lookup_system_oui(oui)
                or "Unknown"
            )

        with self._oui_lock:
            self._oui_cache[oui] = vendor
        return vendor

    # ------------------------------------------------------------------
    # Cross-platform interface, gateway, MAC, ping, ARP, passive DHCP
    # ------------------------------------------------------------------

    @staticmethod
    def _get_default_interface_and_ip(
        addrs: dict | None = None,
    ) -> tuple[str | None, str | None]:
        """Detect the default routing interface and local IPv4 address (no wire packet)."""
        interface: str | None = None
        local_ip: str | None = None
        try:
            interfaces = addrs if addrs is not None else psutil.net_if_addrs()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                try:
                    s.connect(("8.8.8.8", 80))
                    local_ip = s.getsockname()[0]
                except OSError:
                    pass

            if local_ip:
                for name, if_addrs in interfaces.items():
                    for addr in if_addrs:
                        if addr.family == socket.AF_INET and addr.address == local_ip:
                            interface = name
                            break
                    if interface:
                        break
        except Exception:
            pass
        return interface, local_ip

    @staticmethod
    def _get_interface_mac(interface: str | None, addrs: dict) -> str | None:
        """Read hardware MAC of `interface` from psutil, with uuid.getnode fallback."""
        af_link = getattr(psutil, "AF_LINK", getattr(socket, "AF_PACKET", None))
        if interface and interface in addrs and af_link is not None:
            for addr in addrs.get(interface, []):
                if addr.family == af_link and addr.address:
                    norm = GatewayDiscoveryAudit._normalize_mac(addr.address)
                    if norm:
                        return norm
        try:
            mac_int = uuid.getnode()
            raw = ":".join(f"{(mac_int >> i) & 0xFF:02x}" for i in range(40, -1, -8))
            return GatewayDiscoveryAudit._normalize_mac(raw)
        except Exception:
            return None

    def get_ipv4_default_gateways(self) -> list[dict[str, str | int | None]]:
        """Return active IPv4 default gateway entries across Windows, Linux, and macOS."""
        entries: list[dict[str, str | int | None]] = []
        seen: set[str] = set()

        def _add(gw: str, iface_ip: str | None = None, metric: int | None = None) -> None:
            gw_clean = gw.strip()
            try:
                ip_obj = ipaddress.IPv4Address(gw_clean)
            except ValueError:
                return
            if ip_obj.is_unspecified or ip_obj.is_loopback:
                return
            gw_str = str(ip_obj)
            if gw_str in seen:
                return
            seen.add(gw_str)
            entries.append({"gateway": gw_str, "interface_ip": iface_ip, "metric": metric})

        if self.system == "Windows":
            route_out = run_command(["route.exe", "print", "-4", "0.0.0.0"], timeout=self.timeout) or ""
            route_rows: list[tuple[int, str, str]] = []
            for line in route_out.splitlines():
                m = re.match(
                    r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s*$",
                    line,
                )
                if m:
                    route_rows.append((int(m.group(3)), m.group(1), m.group(2)))
            for metric, gw, iface_ip in sorted(route_rows, key=lambda r: r[0]):
                _add(gw, iface_ip=iface_ip, metric=metric)

            if not entries:
                ipcfg = run_command(["ipconfig.exe"], timeout=self.timeout) or ""
                collecting = False
                for raw_line in ipcfg.splitlines():
                    line = raw_line.strip()
                    if "Default Gateway" in line and ":" in line:
                        collecting = True
                        _add(line.split(":", 1)[-1])
                    elif collecting:
                        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", line):
                            _add(line)
                        else:
                            collecting = False

        elif self.system == "Darwin":
            out = run_command(["route", "-n", "get", "-inet", "default"], timeout=self.timeout) or ""
            for line in out.splitlines():
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                if k.strip().lower() == "gateway":
                    _add(v.strip().split("%", 1)[0])
            if not entries:
                ns_out = run_command(["netstat", "-rn", "-f", "inet"], timeout=self.timeout) or ""
                for line in ns_out.splitlines():
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "default":
                        _add(parts[1])

        else:
            # Linux / other POSIX
            if shutil.which("ip"):
                out = run_command(["ip", "-4", "route", "show", "default"], timeout=self.timeout) or ""
                for line in out.splitlines():
                    m = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", line)
                    if m:
                        _add(m.group(1))
            if not entries:
                try:
                    with open("/proc/net/route", encoding="utf-8") as fh:
                        for line in fh.readlines()[1:]:
                            fields = line.split()
                            if len(fields) >= 3 and fields[1] == "00000000":
                                gw_hex = int(fields[2], 16)
                                _add(socket.inet_ntoa(gw_hex.to_bytes(4, "little")))
                except OSError:
                    pass

        return entries

    def _ping(self, ip: str, timeout_ms: int = 300) -> bool:
        """Send a single ICMP echo probe to `ip` across Windows, Linux, and macOS."""
        try:
            ip_str = str(ipaddress.IPv4Address(ip))
        except ValueError:
            return False

        if self.system == "Windows":
            cmd = ["ping.exe", "-n", "1", "-w", str(timeout_ms), ip_str]
        elif self.system == "Darwin":
            # macOS `ping -W` is milliseconds; `-t 1` sets 1-second deadline reliably.
            cmd = ["ping", "-c", "1", "-t", "1", ip_str]
        else:
            timeout_sec = max(1, (timeout_ms + 999) // 1000)
            cmd = ["ping", "-c", "1", "-W", str(timeout_sec), ip_str]

        res = run_command_result(cmd, timeout=2.5)
        if res is None:
            return False
        rc, stdout, _ = res
        if rc != 0 or not stdout:
            return False

        # Windows ping.exe exits 0 on ICMP error replies ("Destination host unreachable");
        # require an actual echo reply line referencing `ip_str` with `TTL=<n>`.
        ip_pat = re.compile(rf"(?<!\d){re.escape(ip_str)}(?!\d)")
        ttl_pat = re.compile(r"\bttl\s*=\s*\d+", re.IGNORECASE)
        return any(
            ip_pat.search(line) and ttl_pat.search(line)
            for line in stdout.splitlines()
        )

    def _parse_arp_table(self) -> dict[str, str]:
        """Harvest IPv4 -> normalized MAC entries across Windows, Linux, and macOS."""
        ip_to_mac: dict[str, str] = {}
        mac_pat = r"(?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}"

        if self.system == "Windows":
            out = run_command(["arp.exe", "-a"], timeout=self.timeout) or ""
            for line in out.splitlines():
                m = re.search(rf"(\d+\.\d+\.\d+\.\d+)\s+({mac_pat})", line)
                if m:
                    norm = GatewayDiscoveryAudit._normalize_mac(m.group(2))
                    if norm:
                        ip_to_mac[m.group(1)] = norm

        elif self.system == "Darwin":
            out = run_command(["arp", "-an"], timeout=self.timeout) or ""
            for line in out.splitlines():
                m = re.search(rf"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+({mac_pat})", line)
                if m:
                    norm = GatewayDiscoveryAudit._normalize_mac(m.group(2))
                    if norm:
                        ip_to_mac[m.group(1)] = norm

        else:
            # Linux: prefer `ip neigh`, supplement with `/proc/net/arp`, fallback to `arp -an`
            if shutil.which("ip"):
                out = run_command(["ip", "-4", "neigh", "show"], timeout=self.timeout) or ""
                for line in out.splitlines():
                    m = re.search(rf"^(\d+\.\d+\.\d+\.\d+)\b.*\blladdr\s+({mac_pat})", line)
                    if m:
                        norm = GatewayDiscoveryAudit._normalize_mac(m.group(2))
                        if norm:
                            ip_to_mac[m.group(1)] = norm
            try:
                with open("/proc/net/arp", encoding="utf-8") as fh:
                    for line in fh.readlines()[1:]:
                        fields = line.split()
                        if len(fields) >= 4 and fields[0] not in ip_to_mac:
                            norm = GatewayDiscoveryAudit._normalize_mac(fields[3])
                            if norm:
                                ip_to_mac[fields[0]] = norm
            except OSError:
                pass
            if not ip_to_mac and shutil.which("arp"):
                out = run_command(["arp", "-an"], timeout=self.timeout) or ""
                for line in out.splitlines():
                    m = re.search(rf"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+({mac_pat})", line)
                    if m:
                        norm = GatewayDiscoveryAudit._normalize_mac(m.group(2))
                        if norm:
                            ip_to_mac[m.group(1)] = norm

        return ip_to_mac

    @staticmethod
    def _get_os_dhcp_servers() -> set[str]:
        """Passively read active IPv4 DHCP server IPs via Windows iphlpapi!GetAdaptersAddresses."""
        servers: set[str] = set()
        if sys.platform != "win32":
            return servers
        try:
            import ctypes
            from ctypes import wintypes

            class _SOCKET_ADDRESS(ctypes.Structure):
                _fields_ = [
                    ("lpSockaddr", ctypes.c_void_p),
                    ("iSockaddrLength", ctypes.c_int),
                ]

            class _IP_ADAPTER_ADDRESSES_LH(ctypes.Structure):
                pass

            _IP_ADAPTER_ADDRESSES_LH._fields_ = [
                ("Length", wintypes.ULONG),
                ("IfIndex", wintypes.DWORD),
                ("Next", ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH)),
                ("AdapterName", ctypes.c_char_p),
                ("FirstUnicastAddress", ctypes.c_void_p),
                ("FirstAnycastAddress", ctypes.c_void_p),
                ("FirstMulticastAddress", ctypes.c_void_p),
                ("FirstDnsServerAddress", ctypes.c_void_p),
                ("DnsSuffix", wintypes.LPWSTR),
                ("Description", wintypes.LPWSTR),
                ("FriendlyName", wintypes.LPWSTR),
                ("PhysicalAddress", ctypes.c_ubyte * 8),
                ("PhysicalAddressLength", wintypes.DWORD),
                ("Flags", wintypes.DWORD),
                ("Mtu", wintypes.DWORD),
                ("IfType", wintypes.DWORD),
                ("OperStatus", ctypes.c_int),
                ("Ipv6IfIndex", wintypes.DWORD),
                ("ZoneIndices", wintypes.DWORD * 16),
                ("FirstPrefix", ctypes.c_void_p),
                ("TransmitLinkSpeed", ctypes.c_uint64),
                ("ReceiveLinkSpeed", ctypes.c_uint64),
                ("FirstWinsServerAddress", ctypes.c_void_p),
                ("FirstGatewayAddress", ctypes.c_void_p),
                ("Ipv4Metric", wintypes.ULONG),
                ("Ipv6Metric", wintypes.ULONG),
                ("Luid", ctypes.c_uint64),
                ("Dhcpv4Server", _SOCKET_ADDRESS),
            ]

            iphlpapi = ctypes.WinDLL(_system_exe("iphlpapi.dll"), use_last_error=True)
            iphlpapi.GetAdaptersAddresses.argtypes = [
                wintypes.ULONG,
                wintypes.ULONG,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.ULONG),
            ]
            iphlpapi.GetAdaptersAddresses.restype = wintypes.ULONG

            GAA_FLAGS = 0x0002 | 0x0004 | 0x0008 | 0x0020
            buf_len = wintypes.ULONG(16384)
            buf = ctypes.create_string_buffer(buf_len.value)
            rc = iphlpapi.GetAdaptersAddresses(2, GAA_FLAGS, None, buf, ctypes.byref(buf_len))
            if rc == 111 and buf_len.value > 0:  # ERROR_BUFFER_OVERFLOW
                buf = ctypes.create_string_buffer(buf_len.value)
                rc = iphlpapi.GetAdaptersAddresses(2, GAA_FLAGS, None, buf, ctypes.byref(buf_len))

            if rc == 0:
                min_len = ctypes.sizeof(_IP_ADAPTER_ADDRESSES_LH)
                ptr = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH))
                while ptr:
                    adapter = ptr.contents
                    # IfOperStatusUp == 1, skip loopback (24), require DHCP enabled (0x0004)
                    if (
                        adapter.Length >= min_len
                        and adapter.OperStatus == 1
                        and adapter.IfType != 24
                        and (adapter.Flags & 0x0004)
                    ):
                        sa_ptr = adapter.Dhcpv4Server.lpSockaddr
                        sa_len = adapter.Dhcpv4Server.iSockaddrLength
                        if sa_ptr and sa_len >= 8:
                            raw = ctypes.string_at(sa_ptr, sa_len)
                            family = int.from_bytes(raw[0:2], "little")
                            if family == 2:  # AF_INET
                                dhcp_ip = socket.inet_ntop(socket.AF_INET, raw[4:8])
                                if dhcp_ip not in ("0.0.0.0", "255.255.255.255"):
                                    servers.add(dhcp_ip)
                    ptr = adapter.Next
        except Exception:
            pass
        return servers

    # ------------------------------------------------------------------
    # Target resolution & subnet clamping
    # ------------------------------------------------------------------

    @staticmethod
    def _get_interface_ipv4_subnet(
        interface: str | None,
        local_ip: str | None,
        addrs: dict,
    ) -> ipaddress.IPv4Network | None:
        if not interface or not local_ip:
            return None
        for addr in addrs.get(interface, []):
            if addr.family == socket.AF_INET and addr.address == local_ip and addr.netmask:
                try:
                    return ipaddress.IPv4Network(f"{local_ip}/{addr.netmask}", strict=False)
                except ValueError:
                    return None
        return None

    @classmethod
    def _find_physical_lan_fallback(cls, gw_entries: list, addrs: dict, stats: dict):
        """Find an active non-VPN IPv4 interface/subnet, preferring gateway-bearing adapters."""
        candidates = []
        for if_name, if_addrs in addrs.items():
            if cls._is_vpn_interface_name(if_name):
                continue
            if stats and if_name in stats and not stats[if_name].isup:
                continue
            for addr in if_addrs:
                if addr.family != socket.AF_INET or not addr.netmask:
                    continue
                try:
                    ip_obj = ipaddress.IPv4Address(addr.address)
                    net = ipaddress.IPv4Network(f"{addr.address}/{addr.netmask}", strict=False)
                except ValueError:
                    continue
                if ip_obj.is_loopback or addr.address.startswith("169.254.") or net.prefixlen >= 32:
                    continue
                candidates.append((if_name, addr.address, net))

        for entry in gw_entries:
            if_ip = entry.get("interface_ip")
            if if_ip:
                for cand in candidates:
                    if cand[1] == if_ip:
                        return cand

        for entry in gw_entries:
            try:
                gw_obj = ipaddress.IPv4Address(str(entry["gateway"]))
            except (KeyError, TypeError, ValueError):
                continue
            for cand in candidates:
                if gw_obj in cand[2]:
                    return cand

        for cand in candidates:
            lname = cand[0].lower()
            if not any(h in lname for h in cls._VIRTUAL_ADAPTER_HINTS):
                return cand

        return candidates[0] if candidates else None

    def _clamp_subnet(
        self,
        subnet: ipaddress.IPv4Network | None,
        local_ip: str | None = None,
        warnings: list[str] | None = None,
    ) -> ipaddress.IPv4Network | None:
        if subnet is None or subnet.num_addresses <= self.MAX_SUBNET_HOSTS:
            return subnet
        if local_ip:
            try:
                if ipaddress.IPv4Address(local_ip) in subnet:
                    clamped = self._guess_subnet(local_ip, 24)
                    if warnings is not None:
                        warnings.append(
                            f"Subnet {subnet} has {subnet.num_addresses} addresses "
                            f"(max {self.MAX_SUBNET_HOSTS}); restricted scan to {clamped}."
                        )
                    return clamped
            except ValueError:
                pass
        if warnings is not None:
            warnings.append(
                f"Subnet {subnet} is too large ({subnet.num_addresses} addresses; "
                f"max is {self.MAX_SUBNET_HOSTS}). Specify a /23 or smaller subnet."
            )
        return None

    def resolve_scan_target(
        self,
        explicit_subnet: str | ipaddress.IPv4Network | None = None,
    ) -> dict:
        """Resolve local interface, subnet, VPN state, default gateways, and warnings."""
        warnings: list[str] = []
        try:
            addrs = psutil.net_if_addrs()
        except Exception:
            addrs = {}
        try:
            stats = psutil.net_if_stats()
        except Exception:
            stats = {}

        interface, local = self._get_default_interface_and_ip(addrs=addrs)
        gw_entries = self.get_ipv4_default_gateways()
        gw_ips = [str(e["gateway"]) for e in gw_entries if e.get("gateway")]

        vpn_info = GatewayDiscoveryAudit(timeout=self.timeout).detect_vpn()
        if isinstance(vpn_info, dict):
            vpn_status_str = str(vpn_info.get("status") or "Not Detected")
        else:
            vpn_status_str = str(vpn_info or "Not Detected")
        vpn_status_low = vpn_status_str.strip().lower()
        vpn_detected = (
            vpn_status_low in ("active", "enabled", "connected")
            or vpn_status_low.startswith("enabled")
        )
        is_vpn_iface = self._is_vpn_interface_name(interface)
        vpn_active = vpn_detected or is_vpn_iface

        if explicit_subnet is not None:
            if isinstance(explicit_subnet, ipaddress.IPv4Network):
                raw_net = explicit_subnet
            else:
                try:
                    net_obj = ipaddress.ip_network(str(explicit_subnet).strip(), strict=False)
                except ValueError as exc:
                    raise ValueError(f"Invalid IPv4 subnet CIDR: {explicit_subnet}") from exc
                if not isinstance(net_obj, ipaddress.IPv4Network):
                    raise ValueError("Only IPv4 subnets are supported for LAN scanning.")
                raw_net = net_obj

            if raw_net.num_addresses > self.MAX_SUBNET_HOSTS:
                raise ValueError(
                    f"Subnet {raw_net} has {raw_net.num_addresses} addresses; "
                    f"maximum allowed is {self.MAX_SUBNET_HOSTS} (/23 or smaller)."
                )

            mac = self._get_interface_mac(interface, addrs)
            return {
                "interface": interface,
                "local_ip": local,
                "mac": mac,
                "subnet": raw_net,
                "extra_ips": [],
                "gw_ips": gw_ips,
                "vpn_active": vpn_active,
                "fell_back_iface": False,
                "apipa": False,
                "warnings": warnings,
            }

        raw_subnet = self._get_interface_ipv4_subnet(interface, local, addrs)
        apipa = isinstance(local, str) and local.startswith("169.254.") and not vpn_active
        needs_fallback = (not apipa) and (
            is_vpn_iface or raw_subnet is None or raw_subnet.prefixlen >= 32
        )

        fell_back_iface = False
        if needs_fallback:
            fallback = self._find_physical_lan_fallback(gw_entries, addrs, stats)
            if fallback:
                interface, local, raw_subnet = fallback
                fell_back_iface = True
            elif is_vpn_iface or (raw_subnet is not None and raw_subnet.prefixlen >= 32):
                raw_subnet = None

        mac = self._get_interface_mac(interface, addrs)
        subnet = None
        if not apipa and raw_subnet is not None and raw_subnet.prefixlen < 32:
            subnet = self._clamp_subnet(raw_subnet, local_ip=local, warnings=warnings)

        extra_ips = gw_ips if (vpn_active or subnet is None) and gw_ips else []

        if vpn_active:
            if fell_back_iface and subnet is not None:
                warnings.append(
                    "VPN detected — switched from tunnel interface to physical LAN adapter and Default Gateway."
                )
            elif subnet is not None:
                warnings.append(
                    "VPN detected — LAN discovery may be restricted by VPN routing. Scanning local subnet and Default Gateway."
                )
            elif extra_ips:
                warnings.append(
                    "VPN detected — unable to determine physical LAN subnet. Scanning Default Gateway only."
                )
            else:
                warnings.append(
                    "VPN detected — no scannable local LAN subnet or Default Gateway found."
                )

        if apipa:
            warnings.append("APIPA detected (169.254.x.x). No DHCP lease — LAN scan skipped.")
        elif subnet is None and not vpn_active:
            if extra_ips:
                warnings.append("Unable to determine local subnet mask — scanning Default Gateway only.")
            elif isinstance(local, str) and "." in local:
                warnings.append("Unable to determine network mask — LAN scan skipped.")
            else:
                warnings.append("Subnet detection skipped (IPv6-only or no active IPv4 address).")

        return {
            "interface": interface,
            "local_ip": local,
            "mac": mac,
            "subnet": subnet,
            "extra_ips": extra_ips,
            "gw_ips": gw_ips,
            "vpn_active": vpn_active,
            "fell_back_iface": fell_back_iface,
            "apipa": apipa,
            "warnings": warnings,
        }

    # ------------------------------------------------------------------
    # Port & Host scanning
    # ------------------------------------------------------------------

    @staticmethod
    def _is_stopped(stop_event: threading.Event | None) -> bool:
        return bool(stop_event is not None and stop_event.is_set())

    def _scan_ports(
        self,
        ip: str,
        ports: Iterable[int],
        *,
        scan_tcp: bool = True,
        scan_udp: bool = True,
        timeout: float = 0.5,
        max_workers: int = 32,
        stop_event: threading.Event | None = None,
        dhcp_servers: set[str] | None = None,
    ) -> list[int]:
        open_ports: list[int] = []
        ports_list = list(dict.fromkeys(ports))
        if not ports_list or self._is_stopped(stop_event):
            return []

        # Port 67 (DHCP server): resolved passively via OS adapter state on Windows
        if scan_udp and 67 in ports_list:
            resolved_dhcp = (
                dhcp_servers if dhcp_servers is not None else self._get_os_dhcp_servers()
            )
            if ip in resolved_dhcp:
                open_ports.append(67)
            ports_list = [p for p in ports_list if p != 67]

        if not ports_list or self._is_stopped(stop_event):
            return sorted(open_ports)

        tcp_set = set(self.COMMON_PORTS_TCP)
        udp_set = set(self.COMMON_PORTS_UDP)

        def _try_port(port: int) -> int | None:
            if self._is_stopped(stop_event):
                return None

            try_tcp = scan_tcp and (
                not scan_udp or port in tcp_set or port not in udp_set
            )
            if try_tcp:
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(timeout)
                        if s.connect_ex((ip, port)) == 0:
                            return port
                except OSError:
                    pass

            if self._is_stopped(stop_event):
                return None

            try_udp = scan_udp and (
                not scan_tcp or port in udp_set or port in self.UDP_PROBES
            )
            if try_udp:
                try:
                    probe = self.UDP_PROBES.get(port, b"\x00")
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.settimeout(timeout)
                        s.sendto(probe, (ip, port))
                        data, _ = s.recvfrom(1024)
                        if data:
                            return port
                except OSError:
                    pass

            return None

        worker_count = min(max_workers, len(ports_list))
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=worker_count)
        futures = {ex.submit(_try_port, port): port for port in ports_list}
        try:
            for fut in concurrent.futures.as_completed(futures):
                if self._is_stopped(stop_event):
                    for pending in futures:
                        pending.cancel()
                    break
                try:
                    res = fut.result()
                except Exception:
                    continue
                if res is not None:
                    open_ports.append(res)
        finally:
            stopped = self._is_stopped(stop_event)
            ex.shutdown(wait=not stopped, cancel_futures=stopped)

        return sorted(open_ports)

    def discover_network(
        self,
        subnet: ipaddress.IPv4Network | None,
        *,
        local_ip: str | None = None,
        do_port_scan: bool = True,
        ports: Iterable[int] | None = None,
        scan_tcp: bool = True,
        scan_udp: bool = True,
        on_device: Callable[[dict], None] | None = None,
        stop_event: threading.Event | None = None,
        extra_ips: Iterable[str] | None = None,
        tcp_timeout: float = 0.3,
        port_timeout: float = 0.5,
    ) -> list[dict]:
        """Discover hosts incrementally using TCP probes, ICMP ping, and OS ARP/neighbor cache."""
        if self._is_stopped(stop_event):
            return []

        extra_list: list[str] = []
        seen_extra: set[str] = set()
        for raw_ip in extra_ips or ():
            try:
                ip_str = str(ipaddress.IPv4Address(str(raw_ip).strip()))
            except ValueError:
                continue
            if local_ip and ip_str == local_ip:
                continue
            if ip_str not in seen_extra:
                seen_extra.add(ip_str)
                extra_list.append(ip_str)

        if subnet is not None:
            subnet = self._clamp_subnet(subnet, local_ip=local_ip)

        if not subnet and not extra_list:
            return []

        if subnet is not None:
            if subnet.prefixlen == 32:
                ips = [str(subnet.network_address)]
            else:
                ips = [str(ip) for ip in subnet.hosts()]
        else:
            ips = []

        ip_set = set(ips)
        for ip_str in extra_list:
            if ip_str not in ip_set:
                ips.append(ip_str)
                ip_set.add(ip_str)

        if not ips:
            return []

        if ports is None:
            default_ports: list[int] = []
            if scan_tcp:
                default_ports.extend(self.COMMON_PORTS_TCP)
            if scan_udp:
                default_ports.extend(self.COMMON_PORTS_UDP)
            ports_list = list(dict.fromkeys(default_ports))
        else:
            ports_list = list(dict.fromkeys(ports))

        dhcp_servers = (
            self._get_os_dhcp_servers()
            if (do_port_scan and scan_udp and 67 in ports_list)
            else set()
        )

        ip_mac = self._parse_arp_table()
        arp_lock = threading.Lock()
        last_arp_refresh = [time.monotonic()]
        # Cap concurrency on macOS to stay comfortably below default `ulimit -n 256`
        is_macos = self.system == "Darwin"
        ping_sem = threading.Semaphore(16 if is_macos else 64)
        port_scan_sem = threading.Semaphore(3 if is_macos else 6)
        port_workers = 16 if is_macos else 32
        max_host_workers = 32 if is_macos else 100

        emitted_ips: set[str] = set()
        emitted_lock = threading.Lock()
        callback_lock = threading.Lock()
        devices: list[dict] = []
        check_arp_fallback = bool(extra_list)

        def _emit(device: dict) -> None:
            with emitted_lock:
                if self._is_stopped(stop_event):
                    return
                if device["ip"] in emitted_ips:
                    return
                emitted_ips.add(device["ip"])
                devices.append(device)
            if on_device:
                with callback_lock:
                    if not self._is_stopped(stop_event):
                        on_device(device)

        def _get_mac(ip: str) -> str | None:
            with arp_lock:
                mac = ip_mac.get(ip)
                if mac:
                    return mac
                now_mono = time.monotonic()
                if now_mono - last_arp_refresh[0] >= 0.25:
                    ip_mac.update(self._parse_arp_table())
                    last_arp_refresh[0] = now_mono
                    return ip_mac.get(ip)
            return None

        def _probe_host(ip: str) -> None:
            if self._is_stopped(stop_event):
                return
            if local_ip and ip == local_ip:
                return

            tcp_alive = False
            for probe_port in (22, 53, 80, 139, 443, 445):
                if self._is_stopped(stop_event):
                    return
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(tcp_timeout)
                        if s.connect_ex((ip, probe_port)) == 0:
                            tcp_alive = True
                            break
                except OSError:
                    pass

            ping_alive = False
            if not tcp_alive and not self._is_stopped(stop_event):
                with ping_sem:
                    if not self._is_stopped(stop_event):
                        ping_alive = self._ping(ip, timeout_ms=300)

            in_arp = False
            if not tcp_alive and not ping_alive and check_arp_fallback:
                with arp_lock:
                    in_arp = ip in ip_mac

            if self._is_stopped(stop_event):
                return
            if not tcp_alive and not ping_alive and not in_arp:
                return

            alive = tcp_alive or ping_alive
            open_ports: list[int] = []
            if do_port_scan and ports_list:
                with port_scan_sem:
                    if not self._is_stopped(stop_event):
                        open_ports = self._scan_ports(
                            ip,
                            ports_list,
                            scan_tcp=scan_tcp,
                            scan_udp=scan_udp,
                            timeout=port_timeout,
                            max_workers=port_workers,
                            stop_event=stop_event,
                            dhcp_servers=dhcp_servers,
                        )
            if self._is_stopped(stop_event):
                return

            mac = _get_mac(ip)
            vendor = self._lookup_vendor(mac)
            _emit(
                {
                    "ip": ip,
                    "vendor": vendor,
                    "mac": mac,
                    "alive": alive,
                    "open_ports": open_ports,
                }
            )

        worker_count = min(max_host_workers, len(ips))
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=worker_count)
        futures = [ex.submit(_probe_host, ip) for ip in ips]
        try:
            for fut in concurrent.futures.as_completed(futures):
                if self._is_stopped(stop_event):
                    for pending in futures:
                        pending.cancel()
                    break
                try:
                    fut.result()
                except Exception:
                    pass
        finally:
            stopped = self._is_stopped(stop_event)
            ex.shutdown(wait=not stopped, cancel_futures=stopped)

        if self._is_stopped(stop_event):
            with emitted_lock:
                snapshot = list(devices)
            return sorted(snapshot, key=lambda d: socket.inet_aton(d["ip"]))

        # Include ARP-only hosts (firewalled hosts that dropped TCP/ICMP probes)
        if subnet is not None:
            fresh_arp = self._parse_arp_table()
            with emitted_lock:
                already = set(emitted_ips)
            arp_only: list[tuple[str, str]] = []
            for ip, mac in fresh_arp.items():
                try:
                    ip_obj = ipaddress.IPv4Address(ip)
                    if ip_obj not in subnet:
                        continue
                    if subnet.prefixlen < 31 and ip == str(subnet.broadcast_address):
                        continue
                    if local_ip and ip == local_ip:
                        continue
                    if ip in already:
                        continue
                    if not mac or mac.lower().startswith("ff:ff"):
                        continue
                    arp_only.append((ip, mac))
                except ValueError:
                    continue

            for ip, mac in arp_only:
                if self._is_stopped(stop_event):
                    break
                _emit(
                    {
                        "ip": ip,
                        "vendor": self._lookup_vendor(mac),
                        "mac": mac,
                        "alive": False,
                        "open_ports": [],
                    }
                )

        with emitted_lock:
            snapshot = list(devices)
        return sorted(snapshot, key=lambda d: socket.inet_aton(d["ip"]))

    # ------------------------------------------------------------------
    # Public audit API & formatters
    # ------------------------------------------------------------------

    def audit(
        self,
        *,
        subnet: str | ipaddress.IPv4Network | None = None,
        do_port_scan: bool = True,
        ports: Iterable[int] | None = None,
        protocols: Iterable[str] | None = None,
        on_device: Callable[[dict], None] | None = None,
        stop_event: threading.Event | None = None,
        resolved_target: dict | None = None,
    ) -> dict:
        """Run LAN discovery (and optional port scan) and return structured results."""
        start = time.monotonic()

        proto_set = (
            {str(p).upper() for p in protocols}
            if protocols
            else {"TCP", "UDP"}
        )
        scan_tcp = "TCP" in proto_set
        scan_udp = "UDP" in proto_set
        if not scan_tcp and not scan_udp:
            scan_tcp = scan_udp = True
            proto_set = {"TCP", "UDP"}

        custom_ports: list[int] | None = None
        if ports is not None:
            cleaned: set[int] = set()
            for p in ports:
                pi = int(p)
                if not (1 <= pi <= 65535):
                    raise ValueError(f"Port must be between 1 and 65535: {pi}")
                cleaned.add(pi)
            if not cleaned:
                raise ValueError("Port list cannot be empty.")
            custom_ports = sorted(cleaned)

        target = (
            resolved_target
            if resolved_target is not None
            else self.resolve_scan_target(explicit_subnet=subnet)
        )
        net = target["subnet"]
        extra_ips = target["extra_ips"]

        devices: list[dict] = []
        if (net is not None or extra_ips) and not self._is_stopped(stop_event):
            devices = self.discover_network(
                subnet=net,
                local_ip=target["local_ip"],
                do_port_scan=do_port_scan,
                ports=custom_ports,
                scan_tcp=scan_tcp,
                scan_udp=scan_udp,
                on_device=on_device,
                stop_event=stop_event,
                extra_ips=extra_ips,
            )

        elapsed = round(time.monotonic() - start, 2)
        if not do_port_scan:
            ports_scanned: list[int] | str = []
        elif custom_ports is not None:
            ports_scanned = custom_ports
        else:
            default_list: list[int] = []
            if scan_tcp:
                default_list.extend(self.COMMON_PORTS_TCP)
            if scan_udp:
                default_list.extend(self.COMMON_PORTS_UDP)
            ports_scanned = sorted(set(default_list))

        return {
            "platform": self.system,
            "interface": target["interface"],
            "local_ip": target["local_ip"],
            "local_mac": target["mac"],
            "default_gateways": target["gw_ips"],
            "subnet": str(net) if net is not None else None,
            "vpn_active": target["vpn_active"],
            "apipa": target["apipa"],
            "port_scan": do_port_scan,
            "protocols": sorted(proto_set),
            "ports_scanned": ports_scanned,
            "stopped_early": self._is_stopped(stop_event),
            "elapsed_seconds": elapsed,
            "device_count": len(devices),
            "devices": devices,
            "warnings": list(target["warnings"]),
        }

    @staticmethod
    def _trim_col(text: str, width: int) -> str:
        return (text[: max(1, width - 3)] + "...") if len(text) > width else text

    @classmethod
    def format_table_header(cls, dash: str = "–") -> tuple[str, str]:
        """Return (header_line, sep_line) for the LAN devices table."""
        header_line = "  ".join(
            h.center(w) for h, w in zip(cls._TABLE_HEADERS, cls._TABLE_COL_WIDTHS)
        )
        sep_line = dash * len(header_line)
        return header_line, sep_line

    @classmethod
    def format_device_row(cls, device: dict) -> str:
        """Format a single discovered host row."""
        w = cls._TABLE_COL_WIDTHS
        ip = str(device.get("ip") or "N/A")
        vendor = cls._trim_col(str(device.get("vendor") or "Unknown"), w[1])
        mac = cls._trim_col(str(device.get("mac") or "N/A"), w[2])
        alive = str(bool(device.get("alive")))
        open_ports = device.get("open_ports") or []
        ports_str = ", ".join(str(p) for p in open_ports) if open_ports else "N/A"
        ports_str = cls._trim_col(ports_str, w[4])
        return (
            f"{ip.ljust(w[0])}  {vendor.center(w[1])}  "
            f"{mac.center(w[2])}  {alive.center(w[3])}  {ports_str.center(w[4])}"
        )

    @classmethod
    def format_report(cls, results: dict) -> str:
        """Render full LAN Scanner results as a clean plain-text table."""
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        try:
            "–".encode(encoding)
            dash = "–"
        except (UnicodeEncodeError, LookupError):
            dash = "-"

        lines = [
            f"Interface: {results.get('interface') or 'N/A'}",
            f"Local MAC: {results.get('local_mac') or 'N/A'}",
            f"Local Adapter IP: {results.get('local_ip') or 'N/A'}",
        ]
        gws = results.get("default_gateways") or []
        if gws:
            lines.append(f"Default Gateway(s): {', '.join(gws)}")
        if results.get("subnet"):
            lines.append(f"Target Subnet: {results['subnet']}")
        mode_lbl = (
            f"Discovery + Port Scan ({'/'.join(results.get('protocols') or ['TCP', 'UDP'])})"
            if results.get("port_scan", True)
            else "Host Discovery Only (no port scan)"
        )
        lines.append(f"Scan Mode: {mode_lbl}")

        for warn in results.get("warnings") or []:
            lines.append(f"[!] {warn}")

        devices = results.get("devices") or []
        header_line, sep_line = cls.format_table_header(dash=dash)
        lines.extend(["", sep_line, header_line, sep_line])
        if devices:
            for dev in devices:
                lines.append(cls.format_device_row(dev))
        else:
            lines.append("No devices discovered.")
        lines.append(sep_line)

        if results.get("stopped_early"):
            lines.append("Scan stopped early by user.")
        lines.append(
            f"Found {results.get('device_count', len(devices))} device(s) "
            f"in {results.get('elapsed_seconds', 0)}s"
        )
        return "\n".join(lines)


LanScanner = LanScannerAudit
