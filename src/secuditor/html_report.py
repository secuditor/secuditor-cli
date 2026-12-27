# Secuditor CLI – Copyright (c) 2026 Menahem Levinski

"""Cross-platform self-contained offline HTML report generator for Secuditor CLI."""

from datetime import datetime
import html
import platform
import re
import socket

from . import __version__
from .summary_report import MITRE_MAP

__all__ = ["build_html_report"]

_SUMMARY_SECTION_MAP = {
    "Endpoint Protection": "endpoint_security",
    "Host-based Firewall": "endpoint_security",
    "Network Gateway": "gateway_discovery",
    "Auto Screen Lock": "endpoint_security",
    "Elevation Prompt": "endpoint_security",
    "Access Control (MAC)": "endpoint_security",
    "Memory Integrity": "endpoint_security",
    "Boot Security Layer": "endpoint_security",
    "System Restore": "endpoint_security",
    "Disk Encryption": "endpoint_security",
    "LAPS Protection": "domain_settings",
    "Credential Integrity": "credential_integrity",
    "Domain Settings": "domain_settings",
    "Password Policy": "password_policy",
    "Bluetooth Component": "remote_access",
    "PowerShell Remoting": "remote_access",
    "RPC Print Spooler": "remote_access",
    "SMBv1 Protocol": "remote_access",
    "SMBv2 Protocol": "remote_access",
    "FTP Service": "remote_access",
    "DCOM Service": "remote_access",
    "WinRM Service": "remote_access",
    "Remote Desktop": "remote_access",
    "SSH Service": "remote_access",
    "SMB / File Sharing": "remote_access",
    "NFS Server": "remote_access",
    "Print Service (CUPS)": "remote_access",
    "Telnet Service": "remote_access",
    "Shared Folders": "shared_folders",
    "Sensitive Paths": "sensitive_paths",
    "NTLM Configuration": "domain_settings",
    "Proxy Configuration": "suspicious_proxy",
    "SSL/TLS Interception": "ssl_interception",
    "Suspicious Activity": "suspicious_processes",
}

_ALERT_VALUE_RE = re.compile(
    r"(\b(?:Suspicious|At Risk|High Risk|Exposed|Critical)\b|(?<=Risk:\s)High\b)",
    re.IGNORECASE,
)

_NEGATION_PREFIX_RE = re.compile(r"(?:^|[\s(\[/,:])(?:not|no|none|0)$", re.IGNORECASE)


def _html_section_anchor_id(section_key: str) -> str:
    safe = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(section_key or "section")).strip("-").lower()
    return f"node-{safe or 'item'}"


def _highlight_html_section_body(section_key: str, raw_text: str) -> tuple[str, bool]:
    """Escape section output safely and apply red alert highlights matching Secuditor Lite."""
    has_alert = False
    rendered_lines = []
    for line in str(raw_text or "").split("\n"):
        if "[!]" in line:
            has_alert = True
            parts = line.split("[!]")
            rendered_lines.append(
                '<span class="alert-mark">[!]</span>'.join(
                    html.escape(part, quote=True) for part in parts
                )
            )
        elif "\u26a0" in line:
            has_alert = True
            out = []
            last = 0
            for m_warn in re.finditer(r"\u26a0\ufe0f?", line):
                out.append(html.escape(line[last : m_warn.start()], quote=True))
                out.append(
                    f'<span class="alert-mark">{html.escape(m_warn.group(0), quote=True)}</span>'
                )
                last = m_warn.end()
            out.append(html.escape(line[last:], quote=True))
            rendered_lines.append("".join(out))
        elif (
            section_key == "gateway_discovery"
            and line.lstrip().lower().startswith("management ports:")
            and ":" in line
        ):
            colon_idx = line.find(":")
            prefix = html.escape(line[: colon_idx + 1], quote=True)
            val_part = line[colon_idx + 1 :]
            chunks = []
            for idx_e, entry in enumerate(val_part.split(",")):
                sep_txt = "," if idx_e > 0 else ""
                stripped = entry.strip()
                if stripped and "exposed" in stripped.lower():
                    has_alert = True
                    lead_len = len(entry) - len(entry.lstrip())
                    trail_len = len(entry) - len(entry.rstrip())
                    lead = html.escape(entry[:lead_len], quote=True)
                    core = html.escape(stripped, quote=True)
                    trail = html.escape(
                        entry[len(entry) - trail_len :] if trail_len else "",
                        quote=True,
                    )
                    chunks.append(
                        f'{sep_txt}{lead}<span class="alert-mark">{core}</span>{trail}'
                    )
                else:
                    chunks.append(sep_txt + html.escape(entry, quote=True))
            rendered_lines.append(prefix + "".join(chunks))
        elif (
            section_key
            in (
                "sensitive_paths",
                "suspicious_processes",
                "suspicious_proxy",
                "ssl_interception",
                "credential_integrity",
                "shared_folders",
                "remote_access",
                "endpoint_security",
            )
            and _ALERT_VALUE_RE.search(line)
        ):
            # When a line is formatted as "Label: Value", only scan the value side so
            # labels like "Exposed Count: 0" or "Suspicious Processes: (none)" never false-alarm.
            val_start = (line.find(":") + 1) if ":" in line else 0
            out = []
            last = 0
            matched_any = False
            for m_hit in _ALERT_VALUE_RE.finditer(line, val_start):
                prefix_ctx = line[val_start : m_hit.start()].rstrip()
                if _NEGATION_PREFIX_RE.search(prefix_ctx):
                    continue
                matched_any = True
                out.append(html.escape(line[last : m_hit.start()], quote=True))
                out.append(
                    f'<span class="alert-mark">{html.escape(m_hit.group(0), quote=True)}</span>'
                )
                last = m_hit.end()
            if matched_any:
                has_alert = True
                out.append(html.escape(line[last:], quote=True))
                rendered_lines.append("".join(out))
            else:
                rendered_lines.append(html.escape(line, quote=True))
        else:
            rendered_lines.append(html.escape(line, quote=True))
    return "\n".join(rendered_lines), has_alert


def _structured_section_has_alert(section_key: str, raw_result) -> bool:
    """Detect structured high-risk / suspicious findings in a module's raw result dict."""
    if not isinstance(raw_result, dict):
        return False
    if "error" in raw_result:
        return True
    if section_key == "ssl_interception":
        return str(raw_result.get("verdict") or "").lower() == "suspicious"
    if section_key == "suspicious_proxy":
        analysis = raw_result.get("analysis") or {}
        return str(analysis.get("verdict") or "").lower() == "suspicious"
    if section_key == "suspicious_processes":
        return bool(raw_result.get("findings") or raw_result.get("suspicious_processes"))
    if section_key == "sensitive_paths":
        summary = raw_result.get("summary") or {}
        return int(summary.get("high") or 0) > 0
    if section_key == "shared_folders":
        return int(raw_result.get("exposed_count") or 0) > 0
    if section_key == "credential_integrity":
        cred_summary = raw_result.get("summary") or raw_result.get("overall") or {}
        return str(cred_summary.get("status") or "").lower() in ("at risk", "exposed")
    return False


def _resolve_device_name(hostname: str | None = None, sections=None) -> str:
    if hostname:
        return str(hostname)
    if sections:
        for _k, _t, _body, raw in sections:
            if isinstance(raw, dict):
                h = raw.get("hostname")
                if not h and isinstance(raw.get("system"), dict):
                    h = raw["system"].get("hostname")
                if h:
                    return str(h)
    try:
        fqdn = socket.getfqdn()
        if fqdn and fqdn.lower() not in ("localhost", "localhost.localdomain"):
            return fqdn
    except Exception:
        pass
    return platform.node() or socket.gethostname() or "Unknown Host"


def _resolve_platform_display(platform_name: str | None = None, sections=None) -> str:
    raw_plat = platform_name
    if not raw_plat and sections:
        for _k, _t, _body, raw in sections:
            if isinstance(raw, dict):
                p = raw.get("platform")
                if not p and isinstance(raw.get("system"), dict):
                    p = raw["system"].get("platform")
                if p:
                    raw_plat = str(p)
                    break
    if not raw_plat:
        raw_plat = platform.system() or "Unknown"
    low = str(raw_plat).strip().lower()
    if low == "darwin":
        return "macOS"
    if low == "windows":
        return "Windows"
    if low == "linux":
        return "Linux"
    return str(raw_plat).strip() or "Unknown"


def build_html_report(
    sections: list[tuple[str, str, str, dict | None]],
    *,
    summary: dict | None = None,
    theme: str = "dark",
    app_name: str = "Secuditor CLI",
    version: str | None = None,
    hostname: str | None = None,
    platform_name: str | None = None,
    directory_label: str | None = None,
    timestamp: datetime | str | None = None,
) -> str:
    """Build a self-contained, offline, XSS-safe HTML security report with Dark/Light theme."""
    active_theme = str(theme or "dark").strip().lower()
    if active_theme not in ("dark", "light"):
        active_theme = "dark"

    ver_str = str(version or __version__)
    device_name = _resolve_device_name(hostname=hostname, sections=sections)
    plat_display = _resolve_platform_display(platform_name=platform_name, sections=sections)

    if timestamp is None and isinstance(summary, dict) and summary.get("timestamp"):
        ts_str = str(summary["timestamp"])
    elif isinstance(timestamp, datetime):
        ts_str = timestamp.replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
    elif timestamp:
        ts_str = str(timestamp)
    else:
        ts_str = datetime.now().replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")

    rows = summary.get("rows") if isinstance(summary, dict) else None
    rows = rows if isinstance(rows, list) else []
    has_summary = len(rows) > 0

    pass_cnt = sum(1 for r in rows if r.get("result") == "Pass")
    fail_cnt = sum(1 for r in rows if r.get("result") == "Fail")
    na_cnt = sum(1 for r in rows if r.get("result") == "N/A")
    total_cnt = len(rows)
    eval_cnt = pass_cnt + fail_cnt
    pass_rate_pct = round((pass_cnt / eval_cnt) * 100) if eval_cnt > 0 else 0

    bar_denom = max(1, pass_cnt + fail_cnt + na_cnt)
    pass_w = round((pass_cnt / bar_denom) * 100, 2)
    fail_w = round((fail_cnt / bar_denom) * 100, 2)
    na_w = round(max(0.0, 100.0 - pass_w - fail_w), 2) if na_cnt > 0 else 0.0
    cov_summary_html = (
        f"<strong>{pass_cnt}</strong> of <strong>{eval_cnt}</strong> evaluated controls passed "
        f"(<strong>{pass_rate_pct}%</strong>)"
        if eval_cnt > 0
        else "No evaluated controls"
    )

    dir_val = directory_label
    if not dir_val:
        for r in rows:
            if r.get("element") == "Domain Settings" and r.get("reference") not in (
                None,
                "",
                "N/A",
            ):
                dir_val = str(r.get("reference"))
                break
    if not dir_val:
        for sec_key, _t, _b, raw in sections:
            if sec_key == "domain_settings" and isinstance(raw, dict):
                aff = raw.get("affiliation")
                if isinstance(aff, dict) and isinstance(aff.get("value"), dict):
                    atype = aff["value"].get("type")
                    if atype:
                        dir_val = str(atype)
                        break

    included_keys = {sec_key for sec_key, _t, _b, _raw in sections}
    failed_sections = set()
    for r in rows:
        if r.get("result") == "Fail":
            mapped = _SUMMARY_SECTION_MAP.get(str(r.get("element") or ""))
            if mapped:
                failed_sections.add(mapped)

    # Build Summary Table HTML rows (only when summary rows are present)
    summary_section_html = ""
    kpi_strip_html = ""
    if has_summary:
        summary_rows_html = []
        for r in rows:
            elem = str(r.get("element") or "Unknown")
            stat = str(r.get("status") or "Unknown")
            ref = str(r.get("reference") or "Default")
            res = str(r.get("result") or "Unknown")
            mitre = (
                str(r.get("mitre") or MITRE_MAP.get(elem, "-"))
                if res == "Fail"
                else "-"
            )
            mitre_html = (
                "&ndash;"
                if mitre in ("-", "–", "\u2013")
                else html.escape(mitre, quote=True)
            )

            res_key = res.lower() if res in ("Pass", "Fail") else "na"
            row_cls = (
                "row-fail"
                if res == "Fail"
                else ("row-na" if res_key == "na" else "row-pass")
            )
            badge_cls = (
                "badge-fail"
                if res == "Fail"
                else ("badge-pass" if res == "Pass" else "badge-na")
            )

            sec_key = _SUMMARY_SECTION_MAP.get(elem)
            elem_esc = html.escape(elem, quote=True)
            if sec_key and sec_key in included_keys:
                anchor_id = _html_section_anchor_id(sec_key)
                elem_cell = f'<a class="jump-link" href="#{anchor_id}">{elem_esc}</a>'
            else:
                elem_cell = f'<span class="elem-name">{elem_esc}</span>'

            stat_cls = (
                "status-fail"
                if res == "Fail"
                else ("status-na" if res_key == "na" else "")
            )

            summary_rows_html.append(
                f'<tr class="{row_cls}" data-res="{res_key}">'
                f"<td>{elem_cell}</td>"
                f'<td class="{stat_cls}">{html.escape(stat, quote=True)}</td>'
                f'<td class="muted">{html.escape(ref, quote=True)}</td>'
                f'<td><span class="pill {badge_cls}">{html.escape(res, quote=True)}</span></td>'
                f'<td class="muted mitre-cell">{mitre_html}</td>'
                f"</tr>"
            )

        seg_pass = f'<div class="seg-pass" style="width: {pass_w}%"></div>' if pass_cnt > 0 else ""
        seg_fail = f'<div class="seg-fail" style="width: {fail_w}%"></div>' if fail_cnt > 0 else ""
        seg_na = f'<div class="seg-na" style="width: {na_w}%"></div>' if na_cnt > 0 else ""
        kpi_strip_html = (
            '<div class="kpi-strip">'
            '<div class="cov-head">'
            '<span class="cov-title">Audit Results Breakdown</span>'
            f"<span>{cov_summary_html}</span>"
            "</div>"
            f'<div class="cov-bar" aria-label="Passed {pass_cnt}, Failed {fail_cnt}, N/A {na_cnt}">'
            f"{seg_pass}{seg_fail}{seg_na}"
            "</div>"
            '<div class="kpi-grid">'
            '<div class="kpi-card">'
            f'<div class="kpi-num">{total_cnt}</div>'
            '<div class="kpi-lbl">Total Controls</div>'
            "</div>"
            '<div class="kpi-card kpi-pass">'
            f'<div class="kpi-num">{pass_cnt}</div>'
            '<div class="kpi-lbl">Passed</div>'
            "</div>"
            '<div class="kpi-card kpi-fail">'
            f'<div class="kpi-num">{fail_cnt}</div>'
            '<div class="kpi-lbl">Failed</div>'
            "</div>"
            '<div class="kpi-card kpi-na">'
            f'<div class="kpi-num">{na_cnt}</div>'
            '<div class="kpi-lbl">N/A</div>'
            "</div>"
            "</div>"
            "</div>"
        )

        summary_section_html = (
            '<section class="card">'
            '<div class="card-head">'
            "<h2>Summary Report</h2>"
            '<div class="filter-bar no-print">'
            '<input id="summary-search" class="search-input" type="text" '
            'placeholder="Filter element, reference, MITRE..." oninput="applySummaryFilter()" />'
            '<button type="button" id="flt-all" class="ctl-btn active" onclick="setSummaryFilter(\'all\')">All</button>'
            f'<button type="button" id="flt-fail" class="ctl-btn" onclick="setSummaryFilter(\'fail\')">Fail ({fail_cnt})</button>'
            f'<button type="button" id="flt-pass" class="ctl-btn" onclick="setSummaryFilter(\'pass\')">Pass ({pass_cnt})</button>'
            "</div>"
            "</div>"
            '<div class="table-wrap">'
            '<table class="summary-table">'
            "<thead><tr>"
            "<th>Security Element</th>"
            "<th>Status</th>"
            "<th>Reference</th>"
            "<th>Result</th>"
            "<th>MITRE ATT&amp;CK (Related Scenarios)</th>"
            "</tr></thead>"
            f'<tbody id="summary-tbody">{"".join(summary_rows_html)}</tbody>'
            "</table></div>"
            "</section>"
        )

    # Build Detailed Module Sections + Quick Jump Navigation
    nav_pills_html = []
    detail_cards_html = []
    multi_section = len(sections) > 1
    for sec_key, disp_title, body_plain, raw_result in sections:
        anchor_id = _html_section_anchor_id(sec_key)
        body_html, text_has_alert = _highlight_html_section_body(
            sec_key, str(body_plain or "").strip("\n")
        )
        has_alert = (
            text_has_alert
            or (sec_key in failed_sections)
            or _structured_section_has_alert(sec_key, raw_result)
        )
        dot_html = (
            '<span class="nav-dot alert"></span>'
            if has_alert
            else '<span class="nav-dot ok"></span>'
        )
        nav_pills_html.append(
            f'<a class="nav-pill" href="#{anchor_id}">{dot_html}'
            f"{html.escape(disp_title, quote=True)}</a>"
        )
        status_chip = (
            '<span class="pill badge-fail">Alert Detected</span>'
            if has_alert
            else '<span class="pill badge-neutral">Reviewed</span>'
        )
        top_link_html = (
            '<a class="top-link no-print" href="#top" onclick="event.stopPropagation()">&#8593; Top</a>'
            if multi_section
            else ""
        )
        detail_cards_html.append(
            f'<details id="{anchor_id}" open class="card node-card">'
            '<summary class="node-summary">'
            '<div class="node-title-wrap">'
            '<span class="chev">&#9662;</span>'
            f'<span class="node-title">{html.escape(disp_title, quote=True)}</span>'
            "</div>"
            '<div class="node-meta">'
            f"{status_chip}"
            f"{top_link_html}"
            "</div>"
            "</summary>"
            f'<pre class="node-pre">{body_html}</pre>'
            "</details>"
        )

    quick_nav_html = ""
    if multi_section and nav_pills_html:
        quick_nav_html = (
            '<section class="card quick-nav no-print">'
            '<div class="quick-nav-label">Included Audit Sections</div>'
            f'<div class="quick-nav-pills">{"".join(nav_pills_html)}</div>'
            "</section>"
        )

    details_block_html = ""
    if detail_cards_html:
        section_bar_html = ""
        if multi_section:
            section_bar_html = (
                '<div class="section-bar">'
                "<h2>Detailed Audit Modules</h2>"
                '<div class="section-actions no-print">'
                '<button type="button" class="ctl-btn" onclick="toggleAllDetails(true)">Expand All</button>'
                '<button type="button" class="ctl-btn" onclick="toggleAllDetails(false)">Collapse All</button>'
                "</div>"
                "</div>"
            )
        details_block_html = (
            '<section class="details-stack">'
            f"{section_bar_html}"
            f'{"".join(detail_cards_html)}'
            "</section>"
        )

    app_name_esc = html.escape(str(app_name), quote=True)
    ver_esc = html.escape(ver_str, quote=True)
    device_esc = html.escape(device_name, quote=True)
    plat_esc = html.escape(plat_display, quote=True)
    ts_esc = html.escape(ts_str, quote=True)
    dir_meta_html = (
        f'<div><span class="lbl">Directory:</span> <span>{html.escape(str(dir_val), quote=True)}</span></div>'
        if dir_val
        else ""
    )
    subtitle_esc = html.escape(
        "Extended Security Audit Report"
        if multi_section
        else (sections[0][1] if sections else "Security Audit Report"),
        quote=True,
    )
    toggle_label = "Light Mode" if active_theme == "dark" else "Dark Mode"

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="{active_theme}">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';" />
  <title>{app_name_esc} {ver_esc} &mdash; Security Report ({device_esc})</title>
  <style>
    :root {{
      --teal: #00b2a9;
    }}
    :root[data-theme="dark"] {{
      --bg-page: #0d1117;
      --bg-card: #161b22;
      --bg-card-alt: #1b2028;
      --bg-pre: #11161d;
      --bg-hover: #1f2937;
      --bg-fail-row: rgba(248, 113, 113, 0.08);
      --border: #2e3746;
      --fg-primary: #e6edf3;
      --fg-muted: #9aa5b4;
      --fg-link: #60a5fa;
      --fg-pass: #4ade80;
      --bg-pass: rgba(74, 222, 128, 0.14);
      --border-pass: rgba(74, 222, 128, 0.35);
      --fg-fail: #f87171;
      --bg-fail: rgba(248, 113, 113, 0.15);
      --border-fail: rgba(248, 113, 113, 0.38);
      --fg-na: #94a3b8;
      --bg-na: rgba(148, 163, 184, 0.14);
      --border-na: rgba(148, 163, 184, 0.28);
      --header-bg: linear-gradient(135deg, #0d2233 0%, #0f3649 55%, #006663 100%);
      --ring-track: #263040;
      --shadow: 0 4px 20px rgba(0, 0, 0, 0.35);
    }}
    :root[data-theme="light"] {{
      --bg-page: #f1f5f9;
      --bg-card: #ffffff;
      --bg-card-alt: #f8fafc;
      --bg-pre: #f8fafc;
      --bg-hover: #f1f5f9;
      --bg-fail-row: rgba(225, 29, 72, 0.05);
      --border: #cbd5e1;
      --fg-primary: #0f172a;
      --fg-muted: #475569;
      --fg-link: #0369a1;
      --fg-pass: #15803d;
      --bg-pass: #dcfce7;
      --border-pass: #86efac;
      --fg-fail: #dc2626;
      --bg-fail: #ffe4e6;
      --border-fail: #fda4af;
      --fg-na: #475569;
      --bg-na: #e2e8f0;
      --border-na: #cbd5e1;
      --header-bg: linear-gradient(135deg, #0b3954 0%, #0e4d64 55%, #008c87 100%);
      --ring-track: #e2e8f0;
      --shadow: 0 2px 10px rgba(15, 23, 42, 0.08);
    }}
    * {{ box-sizing: border-box; }}
    html {{ scroll-behavior: smooth; }}
    body {{
      margin: 0;
      padding: 20px 16px 40px;
      background: var(--bg-page);
      color: var(--fg-primary);
      font-family: "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, "Liberation Sans", sans-serif;
      font-size: 13px;
      line-height: 1.5;
    }}
    .wrap {{
      max-width: 1120px;
      margin: 0 auto;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }}
    .card {{
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: 12px;
      box-shadow: var(--shadow);
      overflow: hidden;
    }}
    .banner {{
      background: var(--header-bg);
      color: #ffffff;
      padding: 18px 22px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 12px;
    }}
    .logo-box {{
      width: 44px;
      height: 44px;
      border-radius: 10px;
      background: rgba(255, 255, 255, 0.14);
      border: 1px solid rgba(255, 255, 255, 0.25);
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }}
    .brand h1 {{
      margin: 0;
      font-size: 18px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }}
    .brand-sub {{
      font-size: 12px;
      color: rgba(255, 255, 255, 0.82);
      margin-top: 2px;
    }}
    .banner-right {{
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 6px;
    }}
    .host-meta {{
      font-size: 12px;
      text-align: right;
      color: rgba(255, 255, 255, 0.9);
      line-height: 1.45;
    }}
    .host-meta span.lbl {{ color: rgba(255, 255, 255, 0.68); }}
    .mono {{ font-family: Consolas, "Cascadia Mono", ui-monospace, SFMono-Regular, Menlo, "Liberation Mono", monospace; }}
    .banner-actions {{
      display: flex;
      gap: 8px;
      margin-top: 2px;
    }}
    .hdr-btn {{
      background: rgba(255, 255, 255, 0.16);
      color: #ffffff;
      border: 1px solid rgba(255, 255, 255, 0.3);
      border-radius: 6px;
      padding: 4px 10px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }}
    .hdr-btn:hover {{ background: rgba(255, 255, 255, 0.26); }}
    .kpi-strip {{
      padding: 16px 22px;
      background: var(--bg-card);
    }}
    .cov-head {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 8px;
      font-size: 12px;
    }}
    .cov-title {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--fg-muted);
      font-weight: 700;
    }}
    .cov-bar {{
      height: 10px;
      border-radius: 999px;
      overflow: hidden;
      background: var(--ring-track);
      display: flex;
      gap: 2px;
      margin-bottom: 14px;
    }}
    .seg-pass {{ background: #22c55e; }}
    .seg-fail {{ background: #ef4444; }}
    .seg-na {{ background: #64748b; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(90px, 1fr));
      gap: 12px;
    }}
    .kpi-card {{
      border-radius: 9px;
      padding: 10px 12px;
      text-align: center;
      border: 1px solid var(--border);
      background: var(--bg-card-alt);
    }}
    .kpi-pass {{ background: var(--bg-pass); border-color: var(--border-pass); color: var(--fg-pass); }}
    .kpi-fail {{ background: var(--bg-fail); border-color: var(--border-fail); color: var(--fg-fail); }}
    .kpi-na {{ background: var(--bg-na); border-color: var(--border-na); color: var(--fg-na); }}
    .kpi-num {{ font-size: 20px; font-weight: 700; line-height: 1.15; }}
    .kpi-lbl {{ font-size: 11px; font-weight: 600; margin-top: 2px; opacity: 0.92; }}
    .card-head {{
      padding: 12px 18px;
      background: var(--bg-card-alt);
      border-bottom: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }}
    .card-head h2 {{ margin: 0; font-size: 14px; font-weight: 700; }}
    .filter-bar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
    }}
    .search-input {{
      background: var(--bg-pre);
      color: var(--fg-primary);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 5px 10px;
      font-size: 12px;
      width: 210px;
    }}
    .search-input:focus {{ outline: none; border-color: var(--teal); }}
    .ctl-btn {{
      background: var(--bg-card);
      color: var(--fg-primary);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 5px 10px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }}
    .ctl-btn:hover {{ background: var(--bg-hover); }}
    .ctl-btn.active {{
      background: var(--teal);
      border-color: var(--teal);
      color: #ffffff;
    }}
    .table-wrap {{ overflow-x: auto; }}
    .summary-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 12px;
    }}
    .summary-table th {{
      text-align: left;
      padding: 10px 14px;
      background: var(--bg-card-alt);
      color: var(--fg-muted);
      font-weight: 600;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }}
    .summary-table td {{
      padding: 9px 14px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }}
    .summary-table tr:last-child td {{ border-bottom: none; }}
    .summary-table tbody tr:hover {{ background: var(--bg-hover); }}
    .summary-table tbody tr.row-fail {{ background: var(--bg-fail-row); }}
    .summary-table tbody tr.row-na {{ opacity: 0.78; }}
    .elem-name {{ font-weight: 600; }}
    .jump-link {{
      color: var(--fg-link);
      font-weight: 600;
      text-decoration: none;
    }}
    .jump-link:hover {{ text-decoration: underline; }}
    .status-fail {{ color: var(--fg-fail); font-weight: 600; }}
    .status-na, .muted {{ color: var(--fg-muted); }}
    .mitre-cell {{ font-family: Consolas, ui-monospace, SFMono-Regular, Menlo, "Liberation Mono", monospace; font-size: 11.5px; }}
    .pill {{
      display: inline-block;
      padding: 2px 9px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      white-space: nowrap;
      border: 1px solid transparent;
    }}
    .badge-pass {{ background: var(--bg-pass); color: var(--fg-pass); border-color: var(--border-pass); }}
    .badge-fail {{ background: var(--bg-fail); color: var(--fg-fail); border-color: var(--border-fail); }}
    .badge-na, .badge-neutral {{ background: var(--bg-na); color: var(--fg-na); border-color: var(--border-na); }}
    .quick-nav {{
      padding: 12px 18px;
    }}
    .quick-nav-label {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--fg-muted);
      font-weight: 700;
      margin-bottom: 8px;
    }}
    .quick-nav-pills {{
      display: flex;
      flex-wrap: wrap;
      gap: 7px;
    }}
    .nav-pill {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      background: var(--bg-card-alt);
      border: 1px solid var(--border);
      color: var(--fg-primary);
      text-decoration: none;
      font-size: 12px;
      font-weight: 500;
    }}
    .nav-pill:hover {{ border-color: var(--teal); color: var(--fg-link); }}
    .nav-dot {{ width: 7px; height: 7px; border-radius: 50%; display: inline-block; }}
    .nav-dot.alert {{ background: var(--fg-fail); }}
    .nav-dot.ok {{ background: var(--fg-pass); }}
    .details-stack {{
      display: flex;
      flex-direction: column;
      gap: 12px;
    }}
    .section-bar {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 2px 4px;
    }}
    .section-bar h2 {{ margin: 0; font-size: 15px; font-weight: 700; }}
    .section-actions {{ display: flex; gap: 6px; }}
    .node-card > summary {{ list-style: none; }}
    .node-card > summary::-webkit-details-marker {{ display: none; }}
    .node-summary {{
      padding: 11px 16px;
      background: var(--bg-card-alt);
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      cursor: pointer;
      user-select: none;
    }}
    .node-card:not([open]) .node-summary {{ border-bottom: none; }}
    .node-card:not([open]) .chev {{ transform: rotate(-90deg); }}
    .node-title-wrap {{ display: flex; align-items: center; gap: 8px; }}
    .chev {{
      display: inline-block;
      transition: transform 0.15s ease;
      color: var(--fg-muted);
      font-size: 12px;
    }}
    .node-title {{ font-size: 13.5px; font-weight: 700; }}
    .node-meta {{ display: flex; align-items: center; gap: 10px; }}
    .top-link {{
      color: var(--fg-muted);
      text-decoration: none;
      font-size: 11.5px;
      font-weight: 600;
    }}
    .top-link:hover {{ color: var(--fg-link); }}
    .node-pre {{
      margin: 0;
      padding: 14px 16px;
      background: var(--bg-pre);
      color: var(--fg-primary);
      font-family: Consolas, "Cascadia Mono", ui-monospace, SFMono-Regular, Menlo, "Liberation Mono", monospace;
      font-size: 12px;
      line-height: 1.48;
      overflow-x: auto;
      white-space: pre;
    }}
    .alert-mark {{
      color: var(--fg-fail);
      font-weight: 700;
    }}
    footer {{
      text-align: center;
      font-size: 11.5px;
      color: var(--fg-muted);
      padding-top: 6px;
    }}
    @media (max-width: 720px) {{
      .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }}
      .banner-right {{ align-items: flex-start; }}
      .host-meta {{ text-align: left; }}
      .search-input {{ width: 100%; }}
    }}
    @media print {{
      :root, :root[data-theme="dark"], :root[data-theme="light"] {{
        --bg-page: #ffffff;
        --bg-card: #ffffff;
        --bg-card-alt: #f8fafc;
        --bg-pre: #f8fafc;
        --border: #cbd5e1;
        --fg-primary: #0f172a;
        --fg-muted: #475569;
        --fg-link: #0369a1;
        --fg-pass: #15803d;
        --bg-pass: #dcfce7;
        --border-pass: #86efac;
        --fg-fail: #dc2626;
        --bg-fail: #ffe4e6;
        --border-fail: #fda4af;
        --fg-na: #475569;
        --bg-na: #e2e8f0;
        --border-na: #cbd5e1;
        --shadow: none;
      }}
      body {{ padding: 0; background: #ffffff; }}
      .no-print {{ display: none !important; }}
      .card {{ break-inside: avoid; }}
      .node-pre {{ white-space: pre-wrap; word-break: break-word; font-size: 10.5px; }}
    }}
  </style>
</head>
<body>
  <div id="top" class="wrap">
    <header class="card">
      <div class="banner">
        <div class="brand">
          <div class="logo-box" aria-hidden="true">
            <svg viewBox="0 0 36 36" width="28" height="28" fill="none">
              <path d="M18 3L5 8.5V17.5C5 25.4 10.6 31.6 18 34C25.4 31.6 31 25.4 31 17.5V8.5L18 3Z" fill="#00c4bc" stroke="#ffffff" stroke-width="1.5"/>
              <rect x="13" y="16" width="10" height="8.5" rx="2" fill="#0b3954"/>
              <path d="M15 16V13.5C15 11.8 16.3 10.5 18 10.5C19.7 10.5 21 11.8 21 13.5V16" stroke="#0b3954" stroke-width="2.2" stroke-linecap="round"/>
              <circle cx="18" cy="19.8" r="1.3" fill="#ffffff"/>
            </svg>
          </div>
          <div>
            <h1>{app_name_esc} {ver_esc}</h1>
            <div class="brand-sub">{subtitle_esc}</div>
          </div>
        </div>
        <div class="banner-right">
          <div class="host-meta">
            <div><span class="lbl">Device:</span> <strong class="mono">{device_esc}</strong></div>
            <div><span class="lbl">Platform:</span> <span>{plat_esc}</span></div>
            <div><span class="lbl">Generated:</span> <span class="mono">{ts_esc}</span></div>
            {dir_meta_html}
          </div>
          <div class="banner-actions no-print">
            <button type="button" id="theme-toggle-btn" class="hdr-btn" onclick="toggleTheme()">{toggle_label}</button>
            <button type="button" class="hdr-btn" onclick="window.print()">Print / PDF</button>
          </div>
        </div>
      </div>
      {kpi_strip_html}
    </header>

    {summary_section_html}
    {quick_nav_html}
    {details_block_html}

    <footer>Generated offline by {app_name_esc} {ver_esc} for {device_esc} ({plat_esc}) on {ts_esc}</footer>
  </div>

  <script>
    var currentFilter = "all";
    function setSummaryFilter(mode) {{
      currentFilter = mode;
      ["all", "fail", "pass"].forEach(function(m) {{
        var btn = document.getElementById("flt-" + m);
        if (btn) btn.className = (m === mode) ? "ctl-btn active" : "ctl-btn";
      }});
      applySummaryFilter();
    }}
    function applySummaryFilter() {{
      var qEl = document.getElementById("summary-search");
      var q = qEl ? (qEl.value || "").toLowerCase() : "";
      var rows = document.querySelectorAll("#summary-tbody tr");
      rows.forEach(function(tr) {{
        var res = tr.getAttribute("data-res") || "";
        var modeOk = (currentFilter === "all") || (res === currentFilter);
        var textOk = !q || (tr.textContent || "").toLowerCase().indexOf(q) !== -1;
        tr.style.display = (modeOk && textOk) ? "" : "none";
      }});
    }}
    function toggleAllDetails(openState) {{
      document.querySelectorAll("details.node-card").forEach(function(d) {{
        d.open = !!openState;
      }});
    }}
    function toggleTheme() {{
      var root = document.documentElement;
      var next = (root.getAttribute("data-theme") === "dark") ? "light" : "dark";
      root.setAttribute("data-theme", next);
      var btn = document.getElementById("theme-toggle-btn");
      if (btn) btn.textContent = (next === "dark") ? "Light Mode" : "Dark Mode";
    }}
  </script>
</body>
</html>
"""
