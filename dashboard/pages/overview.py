"""
overview.py — Overview Dashboard page
"""

import streamlit as st
import pandas as pd
import numpy as np
from datetime import datetime

from config import COLORS, SEVERITY_COLORS, PROTOCOL_COLORS, PROTOCOLS, SEVERITY_LEVELS
from components.cards import render_kpi_card, render_section_header
from components.charts import (
    make_traffic_timeline, make_attack_timeline,
    make_pie_chart, make_severity_bar, make_bar_chart,
    make_stacked_area,
)


def render():
    # ── Banner ────────────────────────────────────────────────────────────────
    st.markdown("""
    <div style="display:flex;align-items:center;justify-content:space-between;
                margin-bottom:20px;">
      <div>
        <div style="font-size:1.4em;font-weight:700;color:#00d4ff;">
          🛡️ ICS Intrusion Detection System
        </div>
        <div style="font-size:0.78em;color:#94a3b8;letter-spacing:0.08em;
                    text-transform:uppercase;">
          Overview Dashboard · Industrial Protocol Security Monitor
        </div>
      </div>
      <div class="live-badge">● LIVE</div>
    </div>
    """, unsafe_allow_html=True)

    # ── KPI Metrics ───────────────────────────────────────────────────────────
    total_pkts   = st.session_state.get("total_packets", 0)
    total_atks   = st.session_state.get("total_attacks", 0)
    active_alerts= st.session_state.get("active_alerts", 0)
    refresh_cnt  = st.session_state.get("refresh_count", 1)

    accuracy     = 96.4
    avg_rt       = round(12.3 + (refresh_cnt % 5) * 0.2, 1)
    traffic_rate = round(total_pkts / max(refresh_cnt * 2, 1), 1)

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    with c1:
        render_kpi_card("Total Packets", f"{total_pkts:,}", "📦",
                        accent=COLORS["accent_cyan"])
    with c2:
        render_kpi_card("Attacks Detected", f"{total_atks:,}", "⚔️",
                        accent=COLORS["accent_red"])
    with c3:
        render_kpi_card("Active Alerts", f"{active_alerts}", "🚨",
                        accent=COLORS["accent_orange"])
    with c4:
        render_kpi_card("Detection Accuracy", f"{accuracy}%", "🎯",
                        accent=COLORS["accent_green"])
    with c5:
        render_kpi_card("Avg Response Time", f"{avg_rt}", "⏱️",
                        unit="ms", accent=COLORS["accent_purple"])
    with c6:
        render_kpi_card("Traffic Rate", f"{traffic_rate:.1f}", "📡",
                        unit="pkt/s", accent=COLORS["accent_cyan"])

    st.markdown("---")

    # ── Row 1: Traffic + Protocol Distribution ────────────────────────────────
    col_left, col_right = st.columns([2, 1])

    with col_left:
        render_section_header("📈 Real-Time Network Traffic")
        fig = make_traffic_timeline(st.session_state.get("traffic_ts", []), height=280)
        st.plotly_chart(fig, key="ov_traffic", use_container_width=True, config={"displayModeBar": False})

    with col_right:
        render_section_header("🌐 Protocol Distribution")
        df = st.session_state.get("packets_df", pd.DataFrame())
        if not df.empty:
            proto_counts = df["protocol"].value_counts()
            labels = list(proto_counts.index)
            values = list(proto_counts.values)
        else:
            labels = PROTOCOLS
            values = [1, 1, 1]
        fig2 = make_pie_chart(labels, values, height=280)
        st.plotly_chart(fig2, key="ov_proto_dist", use_container_width=True, config={"displayModeBar": False})

    # ── Row 2: Per-Protocol Traffic Breakdown ─────────────────────────────────
    render_section_header("📊 Traffic by Protocol")
    _ts_m = st.session_state.get("traffic_modbus_ts", [])
    _ts_d = st.session_state.get("traffic_dnp3_ts", [])
    _ts_i = st.session_state.get("traffic_iec104_ts", [])
    if _ts_m or _ts_d or _ts_i:
        ts_data = {}
        for label, ts in [("Modbus", _ts_m), ("DNP3", _ts_d), ("IEC104", _ts_i)]:
            if ts:
                t, v = zip(*ts)
                ts_data[label] = dict(zip(t, v))
        ordered = pd.DataFrame(ts_data, columns=["Modbus", "DNP3", "IEC104"]).fillna(0)
        fig_stacked = make_stacked_area(ordered, title="", height=260)
        st.plotly_chart(fig_stacked, key="ov_proto_traffic", use_container_width=True, config={"displayModeBar": False})
    else:
        st.info("Collecting per-protocol traffic data…")

    # ── Row 3: Attack Timeline + Severity ─────────────────────────────────────
    col_l2, col_r2 = st.columns([2, 1])

    with col_l2:
        render_section_header("⚔️ Attack Frequency Over Time")
        fig3 = make_attack_timeline(st.session_state.get("attack_ts", []), height=280)
        st.plotly_chart(fig3, key="ov_attack_ts", use_container_width=True, config={"displayModeBar": False})

    with col_r2:
        render_section_header("🎯 Severity Distribution")
        df = st.session_state.get("alerts_df", pd.DataFrame())
        if not df.empty:
            sev_counts = df["severity"].value_counts()
            sev_dict = {s: int(sev_counts.get(s, 0)) for s in SEVERITY_LEVELS}
        else:
            sev_dict = {s: 0 for s in SEVERITY_LEVELS}
        fig4 = make_severity_bar(sev_dict, height=280)
        st.plotly_chart(fig4, key="ov_severity", use_container_width=True, config={"displayModeBar": False})

    st.markdown("---")

    # ── Row 3: Top Attackers + Targets + Attack Types ─────────────────────────
    col_a, col_b, col_c = st.columns(3)

    df = st.session_state.get("alerts_df", pd.DataFrame())

    with col_a:
        render_section_header("🥷 Top Attacker IPs")
        if not df.empty and "src_ip" in df.columns:
            top_atk = df["src_ip"].value_counts().head(6)
            fig5 = make_bar_chart(
                list(top_atk.index), list(top_atk.values),
                title="", color=COLORS["accent_red"],
                height=260, horizontal=True
            )
            st.plotly_chart(fig5, key="ov_top_attacker", use_container_width=True, config={"displayModeBar": False})
        else:
            st.info("Collecting data…")

    with col_b:
        render_section_header("🏭 Most Targeted Devices")
        if not df.empty and "dst_ip" in df.columns:
            top_tgt = df["dst_ip"].value_counts().head(6)
            fig6 = make_bar_chart(
                list(top_tgt.index), list(top_tgt.values),
                title="", color=COLORS["accent_orange"],
                height=260, horizontal=True
            )
            st.plotly_chart(fig6, key="ov_top_target", use_container_width=True, config={"displayModeBar": False})
        else:
            st.info("Collecting data…")

    with col_c:
        render_section_header("🔥 Most Common Attacks")
        if not df.empty and "attack_type" in df.columns:
            top_type = df["attack_type"].value_counts().head(6)
            fig7 = make_bar_chart(
                list(top_type.index), list(top_type.values),
                title="", color=COLORS["accent_purple"],
                height=260, horizontal=True
            )
            st.plotly_chart(fig7, key="ov_top_attack_type", use_container_width=True, config={"displayModeBar": False})
        else:
            st.info("Collecting data…")
