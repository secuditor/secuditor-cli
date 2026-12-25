# Secuditor CLI – Copyright (c) 2026 Menahem Levinski

"""Cross-platform hybrid network Traffic Flow monitor (independent module)."""

import atexit
from collections.abc import Callable
import ipaddress
import os
import platform
import socket
import struct
import sys
import threading
import time
import uuid

import psutil

from ._utils import _system_exe

__all__ = ["TrafficFlow", "TrafficFlowAudit"]

_IS_WINDOWS = sys.platform == "win32"


class _EtwNetworkCapture:
    """
    Safe, read-only Windows Kernel ETW consumer for Microsoft-Windows-Kernel-Network
    ({7dd42a49-5329-4832-8dfd-43d979153a88}) using a dedicated private real-time session.
    Captures metadata only (PID, protocol, IPs, ports, byte size) — never packet payloads.
    Requires Administrator or Performance Log Users privileges; raises PermissionError otherwise.
    """

    # Event ID -> (proto, action, direction, is_ipv6)
    _EVENT_MAP = {
        10: ("TCP", "SEND", "OUT", False),
        11: ("TCP", "RECV", "IN", False),
        12: ("TCP", "CONNECT", "OUT", False),
        15: ("TCP", "ACCEPT", "IN", False),
        16: ("TCP", "RECONNECT", "OUT", False),
        18: ("TCP", "COPY", "IN", False),
        26: ("TCP", "SEND", "OUT", True),
        27: ("TCP", "RECV", "IN", True),
        28: ("TCP", "CONNECT", "OUT", True),
        31: ("TCP", "ACCEPT", "IN", True),
        32: ("TCP", "RECONNECT", "OUT", True),
        34: ("TCP", "COPY", "IN", True),
        42: ("UDP", "SEND", "OUT", False),
        43: ("UDP", "RECV", "IN", False),
        58: ("UDP", "SEND", "OUT", True),
        59: ("UDP", "RECV", "IN", True),
    }

    _STRUCTS = None

    @classmethod
    def _ensure_structs(cls):
        if cls._STRUCTS is not None:
            return cls._STRUCTS

        import ctypes
        from ctypes import wintypes

        class _GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", ctypes.c_ulong),
                ("Data2", ctypes.c_ushort),
                ("Data3", ctypes.c_ushort),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class _WNODE_HEADER(ctypes.Structure):
            _fields_ = [
                ("BufferSize", ctypes.c_ulong),
                ("ProviderId", ctypes.c_ulong),
                ("HistoricalContext", ctypes.c_uint64),
                ("TimeStamp", ctypes.c_int64),
                ("Guid", _GUID),
                ("ClientContext", ctypes.c_ulong),
                ("Flags", ctypes.c_ulong),
            ]

        class _EVENT_TRACE_PROPERTIES(ctypes.Structure):
            _fields_ = [
                ("Wnode", _WNODE_HEADER),
                ("BufferSize", ctypes.c_ulong),
                ("MinimumBuffers", ctypes.c_ulong),
                ("MaximumBuffers", ctypes.c_ulong),
                ("MaximumFileSize", ctypes.c_ulong),
                ("LogFileMode", ctypes.c_ulong),
                ("FlushTimer", ctypes.c_ulong),
                ("EnableFlags", ctypes.c_ulong),
                ("AgeLimit", ctypes.c_long),
                ("NumberOfBuffers", ctypes.c_ulong),
                ("FreeBuffers", ctypes.c_ulong),
                ("EventsLost", ctypes.c_ulong),
                ("BuffersWritten", ctypes.c_ulong),
                ("LogBuffersLost", ctypes.c_ulong),
                ("RealTimeBuffersLost", ctypes.c_ulong),
                ("LoggerThreadId", wintypes.HANDLE),
                ("LogFileNameOffset", ctypes.c_ulong),
                ("LoggerNameOffset", ctypes.c_ulong),
            ]

        class _EVENT_DESCRIPTOR(ctypes.Structure):
            _fields_ = [
                ("Id", ctypes.c_ushort),
                ("Version", ctypes.c_ubyte),
                ("Channel", ctypes.c_ubyte),
                ("Level", ctypes.c_ubyte),
                ("Opcode", ctypes.c_ubyte),
                ("Task", ctypes.c_ushort),
                ("Keyword", ctypes.c_uint64),
            ]

        class _EVENT_HEADER(ctypes.Structure):
            _fields_ = [
                ("Size", ctypes.c_ushort),
                ("HeaderType", ctypes.c_ushort),
                ("Flags", ctypes.c_ushort),
                ("EventProperty", ctypes.c_ushort),
                ("ThreadId", ctypes.c_ulong),
                ("ProcessId", ctypes.c_ulong),
                ("TimeStamp", ctypes.c_int64),
                ("ProviderId", _GUID),
                ("EventDescriptor", _EVENT_DESCRIPTOR),
                ("ProcessorTime", ctypes.c_uint64),
                ("ActivityId", _GUID),
            ]

        class _ETW_BUFFER_CONTEXT(ctypes.Structure):
            _fields_ = [
                ("ProcessorNumber", ctypes.c_ubyte),
                ("Alignment", ctypes.c_ubyte),
                ("LoggerId", ctypes.c_ushort),
            ]

        class _EVENT_RECORD(ctypes.Structure):
            _fields_ = [
                ("EventHeader", _EVENT_HEADER),
                ("BufferContext", _ETW_BUFFER_CONTEXT),
                ("ExtendedDataCount", ctypes.c_ushort),
                ("UserDataLength", ctypes.c_ushort),
                ("ExtendedData", ctypes.c_void_p),
                ("UserData", ctypes.c_void_p),
                ("UserContext", ctypes.c_void_p),
            ]

        class _EVENT_TRACE_HEADER(ctypes.Structure):
            _fields_ = [
                ("Size", ctypes.c_ushort),
                ("FieldTypeFlags", ctypes.c_ushort),
                ("Version", ctypes.c_ulong),
                ("ThreadId", ctypes.c_ulong),
                ("ProcessId", ctypes.c_ulong),
                ("TimeStamp", ctypes.c_int64),
                ("Guid", _GUID),
                ("ProcessorTime", ctypes.c_uint64),
            ]

        class _EVENT_TRACE(ctypes.Structure):
            _fields_ = [
                ("Header", _EVENT_TRACE_HEADER),
                ("InstanceId", ctypes.c_ulong),
                ("ParentInstanceId", ctypes.c_ulong),
                ("ParentGuid", _GUID),
                ("MofData", ctypes.c_void_p),
                ("MofLength", ctypes.c_ulong),
                ("BufferContext", _ETW_BUFFER_CONTEXT),
            ]

        class _TIME_ZONE_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("Bias", ctypes.c_long),
                ("StandardName", ctypes.c_wchar * 32),
                ("StandardDate", ctypes.c_ushort * 8),
                ("StandardBias", ctypes.c_long),
                ("DaylightName", ctypes.c_wchar * 32),
                ("DaylightDate", ctypes.c_ushort * 8),
                ("DaylightBias", ctypes.c_long),
            ]

        class _TRACE_LOGFILE_HEADER(ctypes.Structure):
            _fields_ = [
                ("BufferSize", ctypes.c_ulong),
                ("Version", ctypes.c_ulong),
                ("ProviderVersion", ctypes.c_ulong),
                ("NumberOfProcessors", ctypes.c_ulong),
                ("EndTime", ctypes.c_int64),
                ("TimerResolution", ctypes.c_ulong),
                ("MaximumFileSize", ctypes.c_ulong),
                ("LogFileMode", ctypes.c_ulong),
                ("BuffersWritten", ctypes.c_ulong),
                ("LogInstanceGuid", _GUID),
                ("LoggerName", wintypes.LPWSTR),
                ("LogFileName", wintypes.LPWSTR),
                ("TimeZone", _TIME_ZONE_INFORMATION),
                ("BootTime", ctypes.c_int64),
                ("PerfFreq", ctypes.c_int64),
                ("StartTime", ctypes.c_int64),
                ("ReservedFlags", ctypes.c_ulong),
                ("BuffersLost", ctypes.c_ulong),
            ]

        EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(_EVENT_RECORD))
        BUFFER_CALLBACK = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)

        class _EVENT_TRACE_LOGFILEW(ctypes.Structure):
            _fields_ = [
                ("LogFileName", wintypes.LPWSTR),
                ("LoggerName", wintypes.LPWSTR),
                ("CurrentTime", ctypes.c_int64),
                ("BuffersRead", ctypes.c_ulong),
                ("ProcessTraceMode", ctypes.c_ulong),
                ("CurrentEvent", _EVENT_TRACE),
                ("LogfileHeader", _TRACE_LOGFILE_HEADER),
                ("BufferCallback", BUFFER_CALLBACK),
                ("BufferSize", ctypes.c_ulong),
                ("Filled", ctypes.c_ulong),
                ("EventsLost", ctypes.c_ulong),
                ("EventRecordCallback", EVENT_RECORD_CALLBACK),
                ("IsKernelTrace", ctypes.c_ulong),
                ("Context", ctypes.c_void_p),
            ]

        advapi32 = ctypes.WinDLL(_system_exe("advapi32.dll"), use_last_error=True)
        advapi32.StartTraceW.argtypes = [
            ctypes.POINTER(ctypes.c_uint64), wintypes.LPCWSTR, ctypes.c_void_p
        ]
        advapi32.StartTraceW.restype = ctypes.c_ulong
        advapi32.ControlTraceW.argtypes = [
            ctypes.c_uint64, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_ulong
        ]
        advapi32.ControlTraceW.restype = ctypes.c_ulong
        advapi32.EnableTraceEx2.argtypes = [
            ctypes.c_uint64, ctypes.POINTER(_GUID), ctypes.c_ulong,
            ctypes.c_ubyte, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_ulong, ctypes.c_void_p,
        ]
        advapi32.EnableTraceEx2.restype = ctypes.c_ulong
        advapi32.OpenTraceW.argtypes = [ctypes.POINTER(_EVENT_TRACE_LOGFILEW)]
        advapi32.OpenTraceW.restype = ctypes.c_uint64
        advapi32.ProcessTrace.argtypes = [
            ctypes.POINTER(ctypes.c_uint64), ctypes.c_ulong,
            ctypes.c_void_p, ctypes.c_void_p,
        ]
        advapi32.ProcessTrace.restype = ctypes.c_ulong
        advapi32.CloseTrace.argtypes = [ctypes.c_uint64]
        advapi32.CloseTrace.restype = ctypes.c_ulong

        cls._STRUCTS = {
            "ctypes": ctypes,
            "advapi32": advapi32,
            "GUID": _GUID,
            "EVENT_TRACE_PROPERTIES": _EVENT_TRACE_PROPERTIES,
            "EVENT_TRACE_LOGFILEW": _EVENT_TRACE_LOGFILEW,
            "EVENT_RECORD_CALLBACK": EVENT_RECORD_CALLBACK,
            "BUFFER_CALLBACK": BUFFER_CALLBACK,
        }
        return cls._STRUCTS

    @classmethod
    def parse_user_data(cls, event_id: int, raw: bytes) -> dict | None:
        """Parse fixed binary payload of Microsoft-Windows-Kernel-Network IPv4/IPv6 events."""
        meta = cls._EVENT_MAP.get(event_id)
        if meta is None:
            return None
        proto, action, direction, is_ipv6 = meta
        seqnum = None
        try:
            if is_ipv6:
                if len(raw) < 44:
                    return None
                pid, size, daddr_b, saddr_b = struct.unpack_from("<II16s16s", raw, 0)
                dport, sport = struct.unpack_from(">HH", raw, 40)
                r_ip = socket.inet_ntop(socket.AF_INET6, daddr_b)
                l_ip = socket.inet_ntop(socket.AF_INET6, saddr_b)
                if proto == "TCP":
                    seq_off = 52 if action == "SEND" else (60 if action in ("CONNECT", "ACCEPT") else 44)
                    if len(raw) >= seq_off + 4:
                        seqnum = int(struct.unpack_from("<I", raw, seq_off)[0])
            else:
                if len(raw) < 20:
                    return None
                pid, size, daddr_b, saddr_b = struct.unpack_from("<II4s4s", raw, 0)
                dport, sport = struct.unpack_from(">HH", raw, 16)
                r_ip = socket.inet_ntop(socket.AF_INET, daddr_b)
                l_ip = socket.inet_ntop(socket.AF_INET, saddr_b)
                if proto == "TCP":
                    seq_off = 28 if action == "SEND" else (36 if action in ("CONNECT", "ACCEPT") else 20)
                    if len(raw) >= seq_off + 4:
                        seqnum = int(struct.unpack_from("<I", raw, seq_off)[0])
        except Exception:
            return None

        return {
            "event_id": int(event_id),
            "ip_ver": "IPv6" if is_ipv6 else "IPv4",
            "pid": int(pid),
            "proto": proto,
            "action": action,
            "direction": direction,
            "size": int(size),
            "l_ip": l_ip,
            "l_port": int(sport),
            "r_ip": r_ip,
            "r_port": int(dport),
            "seqnum": seqnum,
        }

    def __init__(
        self,
        on_event: Callable[[dict], None],
        stop_event: threading.Event | None = None,
        session_name: str | None = None,
    ):
        self._on_event = on_event
        self._stop_event = stop_event
        self._session_name = (
            session_name or f"SecuditorCLI-NetFlow-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        )
        self._lock = threading.Lock()
        self._session_handle = 0
        self._trace_handle = 0
        self._stopped = False
        self._event_cb = None
        self._buffer_cb = None
        self._logfile = None
        self._atexit_registered = False

    def _alloc_properties_buf(self):
        st = self._ensure_structs()
        ctypes = st["ctypes"]
        props_cls = st["EVENT_TRACE_PROPERTIES"]
        props_size = ctypes.sizeof(props_cls)
        total_size = props_size + 1024
        buf = ctypes.create_string_buffer(total_size)
        props = ctypes.cast(buf, ctypes.POINTER(props_cls)).contents
        props.Wnode.BufferSize = total_size
        props.Wnode.Flags = 0x00020000  # WNODE_FLAG_TRACED_GUID
        props.Wnode.ClientContext = 1   # QPC clock
        props.LogFileMode = 0x00000100  # EVENT_TRACE_REAL_TIME_MODE
        props.BufferSize = 64
        props.MinimumBuffers = 4
        props.MaximumBuffers = 32
        props.FlushTimer = 1
        props.LoggerNameOffset = props_size
        props.LogFileNameOffset = 0
        return buf, props

    def _stop_named_session(self):
        st = self._ensure_structs()
        buf, _ = self._alloc_properties_buf()
        st["advapi32"].ControlTraceW(0, self._session_name, buf, 1)

    def start(self):
        """Start private kernel network ETW session and open real-time trace handle."""
        if not _IS_WINDOWS:
            raise OSError("ETW capture is only supported on Windows")

        st = self._ensure_structs()
        ctypes = st["ctypes"]
        advapi32 = st["advapi32"]

        self._stop_named_session()

        buf, _ = self._alloc_properties_buf()
        sess_handle = ctypes.c_uint64(0)
        rc = advapi32.StartTraceW(ctypes.byref(sess_handle), self._session_name, buf)
        if rc == 5:
            raise PermissionError(
                "Administrator or Performance Log Users privilege required for Kernel ETW"
            )
        if rc != 0:
            raise OSError(f"StartTraceW failed with error {rc}")

        self._session_handle = int(sess_handle.value)
        self._stopped = False

        if not self._atexit_registered:
            atexit.register(self.stop)
            self._atexit_registered = True

        guid = st["GUID"](
            0x7DD42A49,
            0x5329,
            0x4832,
            (ctypes.c_ubyte * 8)(0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88),
        )
        rc = advapi32.EnableTraceEx2(
            ctypes.c_uint64(self._session_handle),
            ctypes.byref(guid),
            1,     # EVENT_CONTROL_CODE_ENABLE_PROVIDER
            4,     # TRACE_LEVEL_INFORMATION
            0x30,  # IPv4 | IPv6
            0,
            0,
            None,
        )
        if rc != 0:
            self.stop()
            if rc == 5:
                raise PermissionError(
                    "Access denied enabling Microsoft-Windows-Kernel-Network"
                )
            raise OSError(f"EnableTraceEx2 failed with error {rc}")

        def _on_etw_record(rec_ptr):
            if self._stop_event is not None and self._stop_event.is_set():
                return
            try:
                rec = rec_ptr.contents
                eid = int(rec.EventHeader.EventDescriptor.Id)
                if eid not in self._EVENT_MAP:
                    return
                ud_len = int(rec.UserDataLength)
                ud_ptr = rec.UserData
                if not ud_ptr or ud_len < 20:
                    return
                raw = ctypes.string_at(ud_ptr, min(ud_len, 64))
                parsed = self.parse_user_data(eid, raw)
                if parsed is not None:
                    if parsed["pid"] == 0:
                        hdr_pid = int(rec.EventHeader.ProcessId)
                        if hdr_pid and hdr_pid != 0xFFFFFFFF:
                            parsed["pid"] = hdr_pid
                    self._on_event(parsed)
            except Exception:
                pass

        def _on_etw_buffer(_logfile_ptr):
            if self._stop_event is not None and self._stop_event.is_set():
                return 0
            return 1

        self._event_cb = st["EVENT_RECORD_CALLBACK"](_on_etw_record)
        self._buffer_cb = st["BUFFER_CALLBACK"](_on_etw_buffer)

        logfile = st["EVENT_TRACE_LOGFILEW"]()
        logfile.LoggerName = self._session_name
        logfile.ProcessTraceMode = 0x10000100
        logfile.EventRecordCallback = self._event_cb
        logfile.BufferCallback = self._buffer_cb
        self._logfile = logfile

        invalid_handle = (1 << 64) - 1
        th = int(advapi32.OpenTraceW(ctypes.byref(logfile)))
        if th == 0 or th == invalid_handle:
            err = ctypes.get_last_error()
            self.stop()
            raise OSError(f"OpenTraceW failed with error {err}")

        self._trace_handle = th

    def process(self):
        """Block in ProcessTrace until stop() is called or stop_event is set."""
        with self._lock:
            if self._stopped or not self._trace_handle:
                return
            th = self._trace_handle
        st = self._ensure_structs()
        ctypes = st["ctypes"]
        handle_arr = (ctypes.c_uint64 * 1)(th)
        st["advapi32"].ProcessTrace(handle_arr, 1, None, None)

    def stop(self):
        """Idempotently close the trace consumer and stop the ETW session."""
        with self._lock:
            unreg_atexit = self._atexit_registered
            self._atexit_registered = False
            already_done = self._stopped and not self._trace_handle and not self._session_handle
            self._stopped = True
            th = self._trace_handle
            sh = self._session_handle
            self._trace_handle = 0
            self._session_handle = 0

        if unreg_atexit:
            try:
                atexit.unregister(self.stop)
            except Exception:
                pass

        if already_done:
            return

        try:
            st = self._ensure_structs()
            advapi32 = st["advapi32"]
            if th:
                advapi32.CloseTrace(th)
            if sh:
                buf, _ = self._alloc_properties_buf()
                advapi32.ControlTraceW(sh, None, buf, 1)
            else:
                self._stop_named_session()
        except Exception:
            pass


class TrafficFlowAudit:
    """Monitor live network traffic flows using Kernel ETW (Windows Admin) or psutil polling."""

    NOISE_PORTS = frozenset({5353, 1900, 123, 137, 138, 139})

    _PORT_SERVICES = {
        20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
        88: "Kerberos", 110: "POP3", 135: "RPC", 143: "IMAP", 161: "SNMP",
        389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
        587: "Submission", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
        1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle", 1883: "MQTT",
        2049: "NFS", 3128: "HTTP-Proxy", 3306: "MySQL", 3389: "RDP",
        5060: "SIP", 5432: "PostgreSQL", 5672: "AMQP", 5900: "VNC",
        5985: "WinRM", 5986: "WinRM-S", 6379: "Redis", 8080: "HTTP-Alt",
        8443: "HTTPS-Alt", 9050: "Tor-SOCKS", 9200: "Elasticsearch",
        27017: "MongoDB",
    }

    @staticmethod
    def _format_bytes(num_bytes: int) -> str:
        val = float(max(0, int(num_bytes or 0)))
        for unit in ("B", "KB", "MB", "GB"):
            if val < 1024.0 or unit == "GB":
                return f"{int(val)}{unit}" if unit == "B" else f"{val:.1f}{unit}"
            val /= 1024.0
        return f"{int(num_bytes)}B"

    @classmethod
    def _service_label(cls, proto: str, l_port: int | None, r_port: int | None) -> str:
        svc = cls._PORT_SERVICES.get(r_port) or cls._PORT_SERVICES.get(l_port)
        return f"{proto} ({svc})" if svc else proto

    def __init__(self, interval: float = 0.25):
        self.system = platform.system()
        self.interval = interval

    @staticmethod
    def _get_default_interface_and_ip() -> tuple[str | None, str | None]:
        local_ip = None
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]
        except OSError:
            pass

        iface_name = None
        try:
            addrs = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
            for name, addr_list in addrs.items():
                for addr in addr_list:
                    if addr.family == socket.AF_INET:
                        if local_ip and addr.address == local_ip:
                            return name, local_ip
                        if (
                            not local_ip
                            and not addr.address.startswith(("127.", "169.254."))
                            and stats.get(name)
                            and stats[name].isup
                        ):
                            iface_name, local_ip = name, addr.address
        except Exception:
            pass
        return iface_name, local_ip

    @staticmethod
    def _guess_subnet(local_ip: str | None, prefixlen: int = 24):
        if not local_ip:
            return None
        try:
            return ipaddress.ip_network(f"{local_ip}/{prefixlen}", strict=False)
        except ValueError:
            return None

    def _get_process_meta(self, pid: int | None) -> tuple[str, str]:
        if pid is None:
            return "N/A", "Unavailable"
        if pid == 0 or (self.system == "Windows" and pid == 4):
            return "System", "Kernel / System"
        try:
            proc = psutil.Process(pid)
            name = proc.name() or "N/A"
            try:
                exe = proc.exe() or "Unavailable"
            except (psutil.AccessDenied, OSError):
                exe = "Access Denied / Unavailable"
            return name, exe
        except Exception:
            return "N/A", "Unavailable"

    def _get_process_name(self, pid: int | None) -> str:
        return self._get_process_meta(pid)[0]

    @staticmethod
    def _fmt_endpoint(ip: str | None, port: int | None) -> str:
        if not ip:
            return f"*:{port if port is not None else '*'}"
        if ":" in ip and not ip.startswith("["):
            return f"[{ip}]:{port}"
        return f"{ip}:{port}"

    @classmethod
    def _is_noise_ip_or_port(cls, r_ip: str | None, l_port: int | None, r_port: int | None) -> bool:
        if r_ip:
            r_low = r_ip.lower()
            if r_low.startswith("fe80:") or r_low in ("::", "::1", "0.0.0.0"):
                return True
            if r_low.startswith(("127.", "169.254.")):
                return True
        if l_port in cls.NOISE_PORTS or r_port in cls.NOISE_PORTS:
            return True
        return False

    @classmethod
    def _is_noise_conn(cls, conn) -> bool:
        is_udp = conn.type == socket.SOCK_DGRAM
        allowed_statuses = ("ESTABLISHED", "CLOSE_WAIT", "SYN_SENT", "LISTEN")
        if is_udp:
            if conn.status not in ("NONE", ""):
                return True
            if not conn.raddr:
                return True
        elif conn.status not in allowed_statuses:
            return True

        r_ip = conn.raddr.ip if conn.raddr else None
        l_port = conn.laddr.port if conn.laddr else None
        r_port = conn.raddr.port if conn.raddr else None
        return cls._is_noise_ip_or_port(r_ip, l_port, r_port)

    @staticmethod
    def _detect_direction(
        laddr_ip: str,
        raddr_ip: str,
        local_port: int | None = None,
        listening_ports: set[int] | None = None,
        local_subnet=None,
    ) -> str:
        try:
            ipaddress.ip_address(laddr_ip)
            r_ip = ipaddress.ip_address(raddr_ip)
            if listening_ports and local_port in listening_ports:
                return "IN"
            if local_subnet is not None and r_ip.version == 4 and r_ip in local_subnet:
                return "LAN"
            return "OUT"
        except (ValueError, TypeError):
            return "UNKNOWN"

    @staticmethod
    def _matches_filters(
        proto: str,
        direction: str,
        proc_name: str,
        l_port: int | None,
        r_port: int | None,
        ports_set: set[int] | None,
        directions_set: set[str] | None,
        protocols_set: set[str] | None,
        proc_filter: str | None,
    ) -> bool:
        if ports_set:
            if l_port not in ports_set and (r_port not in ports_set if r_port is not None else True):
                return False
        if directions_set and direction.upper() not in directions_set:
            return False
        if protocols_set and proto.upper() not in protocols_set:
            return False
        if proc_filter and proc_filter not in (proc_name or "").lower():
            return False
        return True

    @staticmethod
    def format_flow_line(flow: dict, arrow: str = "→") -> str:
        proto = flow.get("protocol", "TCP")
        direction = flow.get("direction", "OUT")
        proc = flow.get("process", "N/A")
        src = flow.get("source", "")
        dst = flow.get("destination", "")
        detail = flow.get("detail") or flow.get("status") or ""
        return f"[FLOW] {proto} {direction} {proc} {src} {arrow} {dst} ({detail})"

    def _run_etw_capture(
        self,
        *,
        duration: float,
        ports_set: set[int] | None,
        directions_set: set[str] | None,
        protocols_set: set[str] | None,
        proc_filter: str | None,
        local_subnet,
        stop_event: threading.Event,
        flows: list[dict],
        on_flow: Callable[[dict], None] | None,
    ) -> bool:
        if self.system != "Windows" or not _IS_WINDOWS:
            return False

        local_ips: set[str] = set()
        try:
            for entries in psutil.net_if_addrs().values():
                for addr in entries:
                    if addr.family in (socket.AF_INET, socket.AF_INET6) and addr.address:
                        local_ips.add(addr.address.split("%", 1)[0].lower())
        except Exception:
            pass

        seen_records: dict[tuple, dict] = {}
        proc_cache: dict[int, tuple[str, str, float]] = {}

        def _cached_proc(pid: int) -> tuple[str, str]:
            if not pid or (self.system == "Windows" and pid == 4):
                return "System", "Kernel / System"
            now_m = time.monotonic()
            cached = proc_cache.get(pid)
            if cached and (now_m - cached[2]) < 5.0:
                return cached[0], cached[1]
            name, exe = self._get_process_meta(pid)
            if len(proc_cache) > 2048:
                proc_cache.clear()
            proc_cache[pid] = (name, exe, now_m)
            return name, exe

        def _handle_event(evt: dict):
            if stop_event.is_set():
                return
            proto = evt["proto"]
            action = evt["action"]
            direction = evt["direction"]
            pid = evt["pid"]
            l_ip = evt["l_ip"]
            l_port = evt["l_port"]
            r_ip = evt["r_ip"]
            r_port = evt["r_port"]
            size = evt["size"]

            # Normalize endpoints so l_ip:l_port is always local and r_ip:r_port is remote.
            if local_ips and r_ip.lower() in local_ips and l_ip.lower() not in local_ips:
                l_ip, r_ip = r_ip, l_ip
                l_port, r_port = r_port, l_port

            if self._is_noise_ip_or_port(r_ip, l_port, r_port):
                return

            if direction == "IN":
                disp_dir = "IN"
            else:
                try:
                    r_obj = ipaddress.ip_address(r_ip)
                    if local_subnet is not None and r_obj.version == 4 and r_obj in local_subnet:
                        disp_dir = "LAN"
                    else:
                        disp_dir = direction
                except ValueError:
                    disp_dir = direction

            proc_name, proc_path = _cached_proc(pid)
            if not self._matches_filters(
                proto, disp_dir, proc_name, l_port, r_port,
                ports_set, directions_set, protocols_set, proc_filter,
            ):
                return

            # PID-free 4-tuple dedup: prevents duplicate System(PID 0) + real-PID rows from DPC RECV + COPY.
            key = (proto, disp_dir, l_ip, l_port, r_ip, r_port)
            existing = seen_records.get(key)
            if existing is not None:
                if existing.get("pid") in (None, 0) and pid:
                    existing["pid"] = pid
                    existing["process"] = proc_name
                    existing["process_path"] = proc_path
                return

            if len(seen_records) > 5000:
                seen_records.clear()

            src = self._fmt_endpoint(l_ip, l_port)
            dst = self._fmt_endpoint(r_ip, r_port)
            if disp_dir == "IN":
                src, dst = dst, src
            disp_action = "RECV" if action == "COPY" else action
            detail = f"{disp_action}, {self._format_bytes(size)}" if size > 0 else disp_action
            record = {
                "protocol": proto,
                "service": self._service_label(proto, l_port, r_port),
                "ip_ver": evt.get("ip_ver", "IPv6" if ":" in l_ip else "IPv4"),
                "direction": disp_dir,
                "pid": pid,
                "process": proc_name,
                "process_path": proc_path,
                "source": src,
                "destination": dst,
                "detail": detail,
            }
            seen_records[key] = record
            flows.append(record)
            if on_flow is not None:
                on_flow(record)

        capture = _EtwNetworkCapture(on_event=_handle_event, stop_event=stop_event)
        try:
            capture.start()
        except (PermissionError, OSError):
            return False

        proc_done = threading.Event()

        def _watcher():
            start_t = time.monotonic()
            while not proc_done.is_set():
                if stop_event.is_set():
                    capture.stop()
                    return
                wait_s = 0.2
                if duration > 0:
                    remaining = duration - (time.monotonic() - start_t)
                    if remaining <= 0:
                        stop_event.set()
                        capture.stop()
                        return
                    wait_s = min(0.2, remaining)
                stop_event.wait(wait_s)

        watcher = threading.Thread(
            target=_watcher, daemon=True, name="SecuditorCLI-ETW-Watcher"
        )
        watcher.start()
        try:
            capture.process()
        except KeyboardInterrupt:
            stop_event.set()
            raise
        finally:
            proc_done.set()
            capture.stop()
            watcher.join(timeout=1.0)
        return True

    def _run_polling_capture(
        self,
        *,
        duration: float,
        ports_set: set[int] | None,
        directions_set: set[str] | None,
        protocols_set: set[str] | None,
        proc_filter: str | None,
        local_subnet,
        stop_event: threading.Event,
        flows: list[dict],
        on_flow: Callable[[dict], None] | None,
        limitations: list[str],
    ) -> None:
        seen: set[tuple] = set()
        start_t = time.monotonic()
        access_denied_warned = False

        while not stop_event.is_set():
            try:
                connections = psutil.net_connections(kind="inet")
            except (psutil.AccessDenied, PermissionError, OSError):
                if not access_denied_warned:
                    limitations.append(
                        "Connection enumeration was restricted; elevated privileges may be required."
                    )
                    access_denied_warned = True
                if self.system == "Darwin":
                    break
                connections = []

            listening_ports = {
                conn.laddr.port
                for conn in connections
                if conn.laddr and conn.status == "LISTEN"
            }

            for conn in connections:
                if stop_event.is_set():
                    break
                if not conn.laddr:
                    continue
                if self._is_noise_conn(conn):
                    continue

                proto = "UDP" if conn.type == socket.SOCK_DGRAM else "TCP"
                l_ip = conn.laddr.ip
                l_port = conn.laddr.port
                r_ip = conn.raddr.ip if conn.raddr else None
                r_port = conn.raddr.port if conn.raddr else None

                if conn.status == "LISTEN":
                    if l_ip in ("127.0.0.1", "::1", "0.0.0.0", "::"):
                        continue
                    direction = "LISTEN"
                    src = self._fmt_endpoint(l_ip, l_port)
                    dst = "*:*"
                elif r_ip:
                    direction = self._detect_direction(
                        l_ip,
                        r_ip,
                        local_port=l_port,
                        listening_ports=listening_ports,
                        local_subnet=local_subnet,
                    )
                    src = self._fmt_endpoint(l_ip, l_port)
                    dst = self._fmt_endpoint(r_ip, r_port)
                    if direction == "IN":
                        src, dst = dst, src
                else:
                    direction = "LOCAL"
                    src = self._fmt_endpoint(l_ip, l_port)
                    dst = "*:*"

                proc_name = self._get_process_name(conn.pid)
                if not self._matches_filters(
                    proto, direction, proc_name, l_port, r_port,
                    ports_set, directions_set, protocols_set, proc_filter,
                ):
                    continue

                key = (conn.pid, l_ip, l_port, r_ip, r_port, conn.status)
                if key in seen:
                    continue
                seen.add(key)
                if len(seen) > 5000:
                    seen.clear()

                record = {
                    "protocol": proto,
                    "service": self._service_label(proto, l_port, r_port),
                    "ip_ver": "IPv6" if ":" in l_ip else "IPv4",
                    "direction": direction,
                    "pid": conn.pid,
                    "process": proc_name,
                    "source": src,
                    "destination": dst,
                    "detail": conn.status or "ACTIVE",
                }
                flows.append(record)
                if on_flow is not None:
                    on_flow(record)

            if duration > 0 and (time.monotonic() - start_t) >= duration:
                break
            stop_event.wait(self.interval)

    def audit(
        self,
        ports: list[int] | set[int] | None = None,
        directions: list[str] | set[str] | None = None,
        protocols: list[str] | set[str] | None = None,
        process: str | None = None,
        duration: float = 10.0,
        stop_event: threading.Event | None = None,
        on_flow: Callable[[dict], None] | None = None,
    ) -> dict:
        """Capture and return deduplicated network traffic flows for `duration` seconds (`0` = until interrupted)."""
        active_stop = stop_event if stop_event is not None else threading.Event()
        ports_set = {int(p) for p in ports} if ports else None
        directions_set = {d.strip().upper() for d in directions if d} if directions else None
        protocols_set = {p.strip().upper() for p in protocols if p} if protocols else None
        proc_filter = process.strip().lower() if process else None

        iface, local_ip = self._get_default_interface_and_ip()
        local_subnet = self._guess_subnet(local_ip, 24)

        flows: list[dict] = []
        limitations: list[str] = []
        start_wall = time.monotonic()

        used_etw = self._run_etw_capture(
            duration=duration,
            ports_set=ports_set,
            directions_set=directions_set,
            protocols_set=protocols_set,
            proc_filter=proc_filter,
            local_subnet=local_subnet,
            stop_event=active_stop,
            flows=flows,
            on_flow=on_flow,
        )
        if used_etw:
            mode = "Kernel ETW"
        else:
            mode = "User-mode polling"
            if self.system == "Windows":
                limitations.append(
                    "Running in user-mode polling; run as Administrator for real-time Kernel ETW capture."
                )
            self._run_polling_capture(
                duration=duration,
                ports_set=ports_set,
                directions_set=directions_set,
                protocols_set=protocols_set,
                proc_filter=proc_filter,
                local_subnet=local_subnet,
                stop_event=active_stop,
                flows=flows,
                on_flow=on_flow,
                limitations=limitations,
            )

        elapsed = round(time.monotonic() - start_wall, 2)
        return {
            "platform": self.system,
            "hostname": socket.gethostname(),
            "mode": mode,
            "interface": iface or "N/A",
            "local_ip": local_ip or "N/A",
            "subnet": str(local_subnet) if local_subnet else "N/A",
            "duration_seconds": duration,
            "elapsed_seconds": elapsed,
            "filters": {
                "ports": sorted(ports_set) if ports_set else "all",
                "directions": sorted(directions_set) if directions_set else "all",
                "protocols": sorted(protocols_set) if protocols_set else "all",
                "process": process or "all",
            },
            "flow_count": len(flows),
            "flows": flows,
            "limitations": limitations,
        }

    @classmethod
    def format_report(cls, report: dict) -> str:
        """Render a captured Traffic Flow report into clean CLI text."""
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        try:
            "–→".encode(encoding)
            dash, arrow = "–", "→"
        except (UnicodeEncodeError, LookupError):
            dash, arrow = "-", "->"

        filters = report.get("filters") or {}
        ports_disp = (
            ", ".join(str(p) for p in filters["ports"])
            if isinstance(filters.get("ports"), list)
            else "All"
        )
        dirs_disp = (
            ", ".join(filters["directions"])
            if isinstance(filters.get("directions"), list)
            else "All"
        )
        protos_disp = (
            ", ".join(filters["protocols"])
            if isinstance(filters.get("protocols"), list)
            else "All"
        )
        proc_disp = filters.get("process") or "All"

        lines = [
            f"Mode: {report.get('mode', 'Unknown')}",
            f"Interface: {report.get('interface', 'N/A')}  |  Local IP: {report.get('local_ip', 'N/A')}  |  Subnet: {report.get('subnet', 'N/A')}",
            f"Filters: Ports={ports_disp} | Direction={dirs_disp} | Protocol={protos_disp} | Process={proc_disp}",
            f"Captured: {report.get('flow_count', 0)} flow(s) in {report.get('elapsed_seconds', 0)}s",
            dash * 60,
        ]
        flows = report.get("flows") or []
        if not flows:
            lines.append("No matching network flows captured.")
        else:
            for f in flows:
                lines.append(cls.format_flow_line(f, arrow=arrow))

        for lim in report.get("limitations") or []:
            lines.append("")
            lines.append(f"Note: {lim}")
        return "\n".join(lines)


TrafficFlow = TrafficFlowAudit

if __name__ == "__main__":
    import json

    print(json.dumps(TrafficFlowAudit().audit(duration=5.0), indent=2, ensure_ascii=False))
