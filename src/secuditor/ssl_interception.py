# Secuditor CLI – Copyright (c) 2026 Menahem Levinski

"""Cross-platform SSL/TLS interception and certificate trust inspection."""

import hashlib
import ipaddress
import os
import platform
import re
import shutil
import socket
import ssl
import tempfile
from urllib.parse import urlparse

from ._utils import run_command_result

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

try:
    import certifi
except ImportError:
    certifi = None

__all__ = ["SSLInterception", "SSLInterceptionAudit", "SSLInspection"]

LEGIT_ISSUERS = (
    "Kaspersky",
    "Fortinet",
    "Zscaler",
    "Blue Coat",
    "Symantec",
    "Cisco Umbrella",
    "Cisco Firepower",
    "Sophos",
    "ESET",
    "McAfee",
    "Bitdefender",
    "Check Point",
    "Palo Alto Networks",
    "Trend Micro",
    "Forcepoint",
    "Barracuda",
    "F5 Networks",
    "Juniper Networks",
    "CrowdStrike",
    "AVG Technologies",
    "AVG Antivirus",
    "AVG Web Shield",
    "Avast",
    "IBM Security",
    "Netskope",
    "Websense",
    "McAfee Network Security",
    "Cloudflare Gateway",
    "Forcepoint Web Security",
    "Symantec Web Security",
    "Trellix",
    "WatchGuard",
    "SonicWall",
    "Sangfor",
    "Securly",
    "Menlo Security",
    "iboss",
    "Cato Networks",
    "SentinelOne",
    "Broadcom",
    "Global Secure Access",
    "Microsoft Defender",
    "Perimeter 81",
    "Akamai",
    "Proofpoint",
    "Skyhigh Security",
)


class SSLInterceptionAudit:
    """Inspect TLS certificates to detect transparent SSL/TLS interception."""

    def __init__(self, host="www.google.com", port=443, timeout=5.0):
        self.host = host
        self.port = port
        self.timeout = timeout

    @staticmethod
    def _host_matches_pattern(host: str, pattern: str) -> bool:
        """Match a hostname against a certificate CN/SAN pattern including wildcards."""
        h = (host or "").strip().lower().rstrip(".")
        p = (pattern or "").strip().lower().rstrip(".")
        if not h or not p:
            return False
        if h == p:
            return True
        try:
            if ipaddress.ip_address(h.strip("[]")) == ipaddress.ip_address(p.strip("[]")):
                return True
        except ValueError:
            pass
        if p.startswith("*."):
            base = p[2:]
            if (
                base
                and h.endswith("." + base)
                and h.count(".") == base.count(".") + 1
            ):
                return True
        return False

    @staticmethod
    def _extract_issuer_fields(cert) -> list[str]:
        """Extract O, CN, and OU attribute values from a certificate issuer."""
        fields = []
        for oid in (
            NameOID.ORGANIZATION_NAME,
            NameOID.COMMON_NAME,
            NameOID.ORGANIZATIONAL_UNIT_NAME,
        ):
            try:
                for attr in cert.issuer.get_attributes_for_oid(oid):
                    val = str(attr.value or "").strip()
                    if val:
                        fields.append(val)
            except Exception:
                continue
        return fields

    @staticmethod
    def _matches_issuer_list(fields: list[str], candidates) -> str | None:
        """Match any candidate CA/vendor against issuer RDN values using token boundaries."""
        for token in candidates or ():
            tok = str(token or "").strip()
            if not tok:
                continue
            pattern = re.compile(
                rf"(?<!\w){re.escape(tok)}(?!\w)", re.IGNORECASE
            )
            for field in fields:
                if pattern.search(field):
                    return tok
        return None

    class _ProxyAuthRequiredError(Exception):
        pass

    @staticmethod
    def _parse_proxy_host_port(raw_proxy: str):
        """Extract (host, port) for HTTPS from an env, WinINet, WinHTTP, or OS proxy string."""
        if not raw_proxy:
            return None
        text = str(raw_proxy).strip()
        if not text:
            return None
        chosen = None
        if "=" in text:
            parts = {}
            for seg in re.split(r"[;\s]+", text):
                seg = seg.strip()
                if not seg:
                    continue
                kv_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)=(.+)$", seg)
                if kv_match:
                    parts[kv_match.group(1).strip().lower()] = kv_match.group(2).strip()
            if parts:
                chosen = parts.get("https") or parts.get("http")
        if chosen is None and "=" not in text:
            chosen = re.split(r"[;\s]+", text)[0].strip()
        if not chosen:
            return None
        if "://" not in chosen:
            chosen = f"http://{chosen}"
        try:
            u = urlparse(chosen)
            if (u.scheme or "").lower() not in ("http", "https"):
                return None
            if u.hostname:
                return u.hostname, int(u.port or 8080)
        except Exception:
            return None
        return None

    @classmethod
    def _get_configured_https_proxy(cls):
        """Return (proxy_tuple_or_None, has_pac_bool) from env vars and OS proxy settings."""
        has_pac = False
        try:
            for k in (
                "HTTPS_PROXY",
                "https_proxy",
                "ALL_PROXY",
                "all_proxy",
                "HTTP_PROXY",
                "http_proxy",
            ):
                val = os.environ.get(k)
                if val:
                    parsed = cls._parse_proxy_host_port(val)
                    if parsed:
                        return parsed, False

            from .suspicious_proxy import SuspiciousProxyAudit

            sys_name = platform.system()
            proxy_audit = SuspiciousProxyAudit()
            if sys_name == "Windows":
                wininet = proxy_audit._collect_wininet()
                if wininet.get("pac"):
                    has_pac = True
                if wininet.get("raw_manual"):
                    parsed = cls._parse_proxy_host_port(wininet["raw_manual"])
                    if parsed:
                        return parsed, has_pac
                winhttp_res = proxy_audit._collect_winhttp()
                winhttp_raw = winhttp_res[1] if len(winhttp_res) > 1 else ""
                winhttp_pac = winhttp_res[2] if len(winhttp_res) > 2 else ""
                if winhttp_pac:
                    has_pac = True
                if winhttp_raw:
                    parsed = cls._parse_proxy_host_port(winhttp_raw)
                    if parsed:
                        return parsed, has_pac
            elif sys_name == "Darwin":
                mac_proxy = proxy_audit._collect_macos_system_proxy()
                if mac_proxy.get("pac"):
                    has_pac = True
                if mac_proxy.get("raw_manual"):
                    parsed = cls._parse_proxy_host_port(mac_proxy["raw_manual"])
                    if parsed:
                        return parsed, has_pac
            elif sys_name == "Linux":
                lin_proxy = proxy_audit._collect_linux_system_proxy()
                if lin_proxy.get("pac"):
                    has_pac = True
                if lin_proxy.get("raw_manual"):
                    parsed = cls._parse_proxy_host_port(lin_proxy["raw_manual"])
                    if parsed:
                        return parsed, has_pac
        except Exception:
            pass
        return None, has_pac

    def _open_tls_socket(
        self,
        host: str,
        port: int,
        connect_host: str | None = None,
        proxy: tuple[str, int] | None = None,
    ):
        """Open a direct TCP socket or HTTP CONNECT tunnel through an unauthenticated proxy."""
        if not proxy:
            target = connect_host or host
            sock = socket.create_connection((target, port), timeout=self.timeout)
            try:
                peer_ip = sock.getpeername()[0]
            except OSError:
                peer_ip = None
            return sock, peer_ip

        p_host, p_port = proxy
        sock = socket.create_connection((p_host, p_port), timeout=self.timeout)
        try:
            host_hdr = f"[{host}]" if ":" in host and not host.startswith("[") else host
            req = (
                f"CONNECT {host_hdr}:{port} HTTP/1.1\r\n"
                f"Host: {host_hdr}:{port}\r\n"
                f"Proxy-Connection: Keep-Alive\r\n\r\n"
            )
            sock.sendall(req.encode("ascii", errors="ignore"))
            resp = b""
            while b"\r\n\r\n" not in resp and len(resp) < 8192:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                resp += chunk
            first_line = resp.split(b"\r\n", 1)[0].decode(
                "latin-1", errors="replace"
            )
            status_match = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b", first_line)
            status_code = int(status_match.group(1)) if status_match else None
            if status_code == 407:
                sock.close()
                raise self._ProxyAuthRequiredError(
                    "HTTPS proxy requires authentication (HTTP 407)"
                )
            if status_code != 200 or b"\r\n\r\n" not in resp:
                sock.close()
                raise OSError(
                    f"Proxy CONNECT failed: {first_line.strip() or 'no response'}"
                )
            return sock, None
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            raise

    def _fetch_peer_cert(
        self,
        host: str,
        port: int,
        context: ssl.SSLContext,
        connect_host: str | None = None,
        proxy: tuple[str, int] | None = None,
    ):
        """Connect (directly or via HTTP CONNECT proxy), perform TLS handshake, and return (DER, TLS version, peer IP)."""
        sock, peer_ip = self._open_tls_socket(
            host, port, connect_host=connect_host, proxy=proxy
        )
        with sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.getpeercert(binary_form=True), ssock.version(), peer_ip

    @staticmethod
    def _unpack_fetch_result(result):
        """Support both (der, tls_version, peer_ip) and legacy 2-tuple mocks."""
        if len(result) == 3:
            return result[0], result[1], result[2]
        return result[0], result[1], None

    @staticmethod
    def _verify_macos_keychain_trust(der_bytes: bytes, target_host: str) -> bool:
        """Evaluate certificate trust via macOS Security framework (`security verify-cert`)."""
        if platform.system() != "Darwin" or not der_bytes or not shutil.which("security"):
            return False
        pem_path = None
        try:
            pem_data = ssl.DER_cert_to_PEM_cert(der_bytes)
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".pem", encoding="utf-8", delete=False
            ) as tmp:
                tmp.write(pem_data)
                pem_path = tmp.name
            res = run_command_result(
                ["security", "verify-cert", "-c", pem_path, "-p", "ssl", "-s", target_host],
                timeout=5.0,
            )
            return res is not None and res[0] == 0
        except Exception:
            return False
        finally:
            if pem_path:
                try:
                    os.unlink(pem_path)
                except OSError:
                    pass

    def _verify_public_chain(
        self,
        host: str,
        port: int,
        connect_host: str | None = None,
        expected_fingerprint: str | None = None,
        proxy: tuple[str, int] | None = None,
    ) -> bool | None:
        """Verify certificate chain against public WebPKI roots (certifi).

        Pins Stage 2 to the Stage-1 peer IP (or proxy) and compares the leaf certificate
        SHA-256 fingerprint to prevent CDN/anycast or race-condition mismatches.
        """
        if certifi is None:
            return None
        try:
            public_ctx = ssl.create_default_context(cafile=certifi.where())
            public_ctx.check_hostname = True
            public_ctx.verify_mode = ssl.CERT_REQUIRED
            if proxy is not None:
                raw_res = self._fetch_peer_cert(
                    host, port, public_ctx, connect_host=connect_host, proxy=proxy
                )
            else:
                raw_res = self._fetch_peer_cert(
                    host, port, public_ctx, connect_host=connect_host
                )
            der, _tls_version, _peer_ip = self._unpack_fetch_result(raw_res)
            if expected_fingerprint and der:
                stage2_fp = hashlib.sha256(der).hexdigest()
                if stage2_fp != expected_fingerprint:
                    return None
            return True
        except ssl.SSLCertVerificationError:
            return False
        except Exception:
            return None

    def check_ssl_inspection(self, host=None, port=None):
        """Perform the 2-stage TLS certificate inspection against host:port."""
        target_host = str(host if host is not None else self.host).strip()
        target_port = int(port if port is not None else self.port)

        try:
            if not target_host or any(ord(ch) < 32 for ch in target_host):
                raise ValueError("Invalid target host")
            if not (1 <= target_port <= 65535):
                raise ValueError("Invalid target port")

            # Stage 1: Verify against the OS certificate trust store (with HTTP CONNECT proxy fallback).
            os_ctx = ssl.create_default_context()
            os_ctx.check_hostname = True
            os_ctx.verify_mode = ssl.CERT_REQUIRED

            os_trusted = True
            verify_error = None
            peer_ip = None
            active_proxy = None

            def _stage1_fetch(proxy_arg=None):
                nonlocal os_trusted, verify_error
                os_trusted = True
                verify_error = None
                try:
                    if proxy_arg is not None:
                        return self._unpack_fetch_result(
                            self._fetch_peer_cert(
                                target_host, target_port, os_ctx, proxy=proxy_arg
                            )
                        )
                    return self._unpack_fetch_result(
                        self._fetch_peer_cert(target_host, target_port, os_ctx)
                    )
                except ssl.SSLCertVerificationError as verify_exc:
                    os_trusted = False
                    verify_error = (
                        getattr(verify_exc, "verify_message", None)
                        or str(verify_exc)
                    )
                    # Fallback unverified fetch only to extract certificate metadata for reporting.
                    raw_ctx = ssl.create_default_context()
                    raw_ctx.check_hostname = False
                    raw_ctx.verify_mode = ssl.CERT_NONE
                    if proxy_arg is not None:
                        return self._unpack_fetch_result(
                            self._fetch_peer_cert(
                                target_host, target_port, raw_ctx, proxy=proxy_arg
                            )
                        )
                    return self._unpack_fetch_result(
                        self._fetch_peer_cert(target_host, target_port, raw_ctx)
                    )

            configured_proxy, has_pac = self._get_configured_https_proxy()
            if configured_proxy:
                active_proxy = configured_proxy
                try:
                    der, tls_version, peer_ip = _stage1_fetch(
                        proxy_arg=active_proxy
                    )
                except self._ProxyAuthRequiredError as auth_err:
                    return {
                        "host": target_host,
                        "error": str(auth_err),
                        "ssl_interception_detected": False,
                        "interception_legit": False,
                        "interception_reason": str(auth_err),
                        "verdict": "Unknown",
                    }
                except (OSError, TimeoutError):
                    active_proxy = None
                    der, tls_version, peer_ip = _stage1_fetch(proxy_arg=None)
            else:
                try:
                    der, tls_version, peer_ip = _stage1_fetch(proxy_arg=None)
                except (OSError, TimeoutError) as direct_err:
                    if has_pac:
                        return {
                            "host": target_host,
                            "error": f"Direct TLS blocked (PAC proxy configured): {direct_err}",
                            "ssl_interception_detected": False,
                            "interception_legit": False,
                            "interception_reason": "Direct TLS unreachable (PAC proxy configured)",
                            "verdict": "Unknown",
                        }
                    raise

            fingerprint_stage1 = hashlib.sha256(der).hexdigest() if der else None

            # Stage 2: Always check against public WebPKI roots (certifi).
            # Handles fresh/air-gapped hosts where OS root CTL hasn't cached a public root yet.
            public_trusted = self._verify_public_chain(
                target_host,
                target_port,
                connect_host=peer_ip,
                expected_fingerprint=fingerprint_stage1,
                proxy=active_proxy,
            )

            # On macOS, Python's OpenSSL context ignores System.keychain; fall back to
            # Apple's native `security verify-cert` when a non-public CA failed Stage 1.
            if (
                not os_trusted
                and not public_trusted
                and der
                and platform.system() == "Darwin"
                and self._verify_macos_keychain_trust(der, target_host)
            ):
                os_trusted = True
                verify_error = None

            cert = x509.load_der_x509_certificate(der)
            issuer = cert.issuer.rfc4514_string()
            subject = cert.subject.rfc4514_string()
            cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            common_name = cn_attrs[0].value if cn_attrs else ""

            try:
                san_ext = cert.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                ).value
                san = list(san_ext.get_values_for_type(x509.DNSName))
                san.extend(str(ip) for ip in san_ext.get_values_for_type(x509.IPAddress))
            except x509.ExtensionNotFound:
                san = []

            not_before = getattr(
                cert, "not_valid_before_utc", None
            ) or cert.not_valid_before
            not_after = getattr(
                cert, "not_valid_after_utc", None
            ) or cert.not_valid_after

            fingerprint = cert.fingerprint(hashes.SHA256()).hex()
            sig_hash_algo = cert.signature_hash_algorithm
            if sig_hash_algo is not None:
                sig_algo = sig_hash_algo.name.lower()
            else:
                sig_algo = cert.signature_algorithm_oid._name.lower()

            key_type = "Unknown"
            key_bits = None
            key_strength = "Unknown"

            try:
                public_key = cert.public_key()

                if isinstance(public_key, rsa.RSAPublicKey):
                    key_type = "RSA"
                    key_bits = public_key.key_size
                    if key_bits < 2048:
                        key_strength = "Weak"
                    elif key_bits < 4096:
                        key_strength = "Moderate"
                    else:
                        key_strength = "Strong"

                elif isinstance(public_key, ec.EllipticCurvePublicKey):
                    key_type = "ECC"
                    key_bits = public_key.key_size
                    if key_bits < 256:
                        key_strength = "Weak"
                    elif key_bits < 384:
                        key_strength = "Moderate"
                    else:
                        key_strength = "Strong"

                elif isinstance(public_key, ed25519.Ed25519PublicKey):
                    key_type = "Ed25519"
                    key_bits = 256
                    key_strength = "Strong"

                elif isinstance(public_key, ed448.Ed448PublicKey):
                    key_type = "Ed448"
                    key_bits = 456
                    key_strength = "Strong"

                else:
                    key_type = type(public_key).__name__

            except Exception:
                pass

            # Detection & classification.
            issuer_fields = self._extract_issuer_fields(cert)
            matched_legit_vendor = self._matches_issuer_list(
                issuer_fields, LEGIT_ISSUERS
            )

            triggers = []
            trust_mismatch = False
            public_check_inconclusive = False
            os_root_uncached = False

            if not os_trusted:
                if public_trusted is True:
                    # Genuine public WebPKI cert (verified via certifi), but OS root store hasn't cached root yet
                    os_root_uncached = True
                else:
                    trust_mismatch = True
                    triggers.append(
                        f"Untrusted certificate ({verify_error})"
                        if verify_error
                        else "Untrusted certificate"
                    )
            elif public_trusted is False:
                trust_mismatch = True
                triggers.append("Non-public root CA")
            elif public_trusted is None:
                public_check_inconclusive = True

            validity_days = (not_after - not_before).days
            unusual_lifetime = validity_days <= 0 or validity_days > 825
            if unusual_lifetime:
                triggers.append("Unusual certificate lifetime")

            if san:
                host_matched = any(
                    self._host_matches_pattern(target_host, s) for s in san
                )
            else:
                host_matched = bool(common_name) and self._host_matches_pattern(
                    target_host, common_name
                )
            if not host_matched:
                triggers.append("CN/SAN mismatch")

            weak_sig = sig_algo in ("md5", "sha1")
            if weak_sig:
                triggers.append("Weak signature algorithm")

            inspected = trust_mismatch or (not host_matched)
            legit = False
            reason = None

            if inspected:
                if (
                    (not os_trusted and not os_root_uncached)
                    or not host_matched
                    or weak_sig
                    or unusual_lifetime
                ):
                    verdict = "Suspicious"
                    reason = ", ".join(triggers)
                elif (
                    os_trusted
                    and public_trusted is False
                    and matched_legit_vendor
                ):
                    legit = True
                    verdict = "Likely Legitimate"
                    reason = (
                        f"OS-trusted non-public CA matching "
                        f"{matched_legit_vendor} (name match)"
                    )
                else:
                    verdict = "Suspicious"
                    reason = ", ".join(triggers)
            elif triggers:
                verdict = "Suspicious"
                reason = ", ".join(triggers)
            elif public_check_inconclusive:
                verdict = "Unknown"
                reason = "Public CA verification unavailable"
            elif os_root_uncached:
                verdict = "Not Detected"
                reason = (
                    "Verified via public WebPKI roots (OS root store uncached)"
                )
            else:
                verdict = "Not Detected"

            return {
                "host": target_host,
                "subject": subject,
                "issuer": issuer,
                "common_name": common_name or "N/A",
                "san": san,
                "valid_from": not_before.isoformat(),
                "valid_to": not_after.isoformat(),
                "fingerprint_sha256": fingerprint,
                "signature_algo": sig_algo,
                "tls_version": tls_version,
                "key_type": key_type,
                "key_bits": key_bits,
                "key_strength": key_strength,
                "ssl_interception_detected": inspected,
                "interception_legit": legit,
                "interception_reason": reason,
                "verdict": verdict,
            }

        except Exception as exc:
            return {
                "host": target_host,
                "error": str(exc),
                "ssl_interception_detected": False,
                "interception_legit": False,
                "interception_reason": str(exc),
                "verdict": "Unknown",
            }

    def audit(self, host=None, port=None):
        """Run the SSL interception audit and return a structured report."""
        return self.check_ssl_inspection(host=host, port=port)


SSLInterception = SSLInterceptionAudit
SSLInspection = SSLInterceptionAudit

if __name__ == "__main__":
    import json

    print(json.dumps(
        SSLInterceptionAudit().audit(),
        indent=2,
        ensure_ascii=False,
    ))
