"""
cards.py — KPI metric card renderer using HTML/CSS injection
"""

import streamlit as st
from config import COLORS, SEVERITY_COLORS


def _trend_arrow(delta):
    if delta is None:
        return ""
    if delta > 0:
        return f'<span style="color:#ef4444;font-size:0.8em">▲ {delta:+.1f}</span>'
    elif delta < 0:
        return f'<span style="color:#00ff88;font-size:0.8em">▼ {delta:.1f}</span>'
    return ""


def render_kpi_card(label, value, icon="📊", delta=None, accent=None,
                    unit="", sublabel=""):
    if accent is None:
        accent = COLORS["accent_cyan"]
    trend_html = _trend_arrow(delta)
    sub_html = f'<div class="kpi-sub">{sublabel}</div>' if sublabel else ""
    html = f"""
    <div class="kpi-card" style="border-left: 3px solid {accent};">
        <div class="kpi-icon" style="color:{accent}">{icon}</div>
        <div class="kpi-label">{label}</div>
        <div class="kpi-value" style="color:{accent}">{value}<span class="kpi-unit">{unit}</span></div>
        {trend_html}
        {sub_html}
    </div>
    """
    st.markdown(html, unsafe_allow_html=True)


def render_status_indicator(label, status, detail=""):
    color = "#00ff88" if status == "ONLINE" else "#ef4444" if status == "OFFLINE" else "#f59e0b"
    dot_anim = 'class="pulse-dot"' if status == "ONLINE" else ""
    html = f"""
    <div class="status-card">
        <span {dot_anim} style="display:inline-block;width:10px;height:10px;
              border-radius:50%;background:{color};margin-right:8px;"></span>
        <span class="status-label">{label}</span>
        <span class="status-badge" style="background:{color}22;color:{color};
              border:1px solid {color}44;">{status}</span>
        {'<div class="status-detail">' + detail + '</div>' if detail else ''}
    </div>
    """
    st.markdown(html, unsafe_allow_html=True)


def render_alert_badge(severity):
    color = SEVERITY_COLORS.get(severity, "#888")
    html = f'<span style="background:{color}22;color:{color};border:1px solid {color}55;padding:2px 8px;border-radius:4px;font-size:0.75em;font-weight:600;">{severity}</span>'
    return html


def render_section_header(title, subtitle=""):
    html = f"""
    <div class="section-header">
        <h3 class="section-title">{title}</h3>
        {'<p class="section-subtitle">' + subtitle + '</p>' if subtitle else ''}
    </div>
    """
    st.markdown(html, unsafe_allow_html=True)
