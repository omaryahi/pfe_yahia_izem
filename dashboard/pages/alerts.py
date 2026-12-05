"""
alerts.py — SIEM-style Alerts & Events Page
"""

import streamlit as st
import pandas as pd
from datetime import datetime, timedelta

from config import COLORS, SEVERITY_COLORS, SEVERITY_LEVELS, PROTOCOLS
from components.cards import render_kpi_card, render_section_header, render_alert_badge
from components.charts import make_bar_chart, make_severity_bar
from components.tables import render_alert_table


def render():
    st.markdown("""
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:20px;">
      <div style="font-size:2em;">🚨</div>
      <div>
        <div style="font-size:1.3em;font-weight:700;color:#ef4444;">Alerts & Events</div>
        <div style="font-size:0.78em;color:#94a3b8;">
          SIEM-Style Alert Management · Real-Time Threat Intelligence
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    alerts_df = st.session_state.get("alerts_df", pd.DataFrame())

    # ── Summary KPIs ──────────────────────────────────────────────────────────
    total_alerts = len(alerts_df)
    new_alerts   = int((alerts_df["status"] == "New").sum()) if not alerts_df.empty else 0
    critical_a   = int((alerts_df["severity"] == "CRITICAL").sum()) if not alerts_df.empty else 0
    high_a       = int((alerts_df["severity"] == "HIGH").sum()) if not alerts_df.empty else 0

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Total Alerts", f"{total_alerts:,}", "📋",
                        accent=COLORS["accent_cyan"])
    with c2:
        render_kpi_card("New / Unresolved", f"{new_alerts}", "🆕",
                        accent=COLORS["accent_orange"])
    with c3:
        render_kpi_card("Critical", f"{critical_a}", "🔴",
                        accent=COLORS["accent_red"])
    with c4:
        render_kpi_card("High Severity", f"{high_a}", "🟠",
                        accent="#f97316")

    st.markdown("---")

    # ── Severity summary bar ───────────────────────────────────────────────────
    if not alerts_df.empty:
        col_chart, col_proto = st.columns(2)
        with col_chart:
            render_section_header("🎯 Alerts by Severity")
            sev_counts = {
                s: int((alerts_df["severity"] == s).sum())
                for s in SEVERITY_LEVELS
            }
            fig = make_severity_bar(sev_counts, height=220)
            st.plotly_chart(fig, key="al_sev", use_container_width=True, config={"displayModeBar": False})
        with col_proto:
            render_section_header("🌐 Alerts by Protocol")
            proto_counts = alerts_df["protocol"].value_counts()
            fig2 = make_bar_chart(
                list(proto_counts.index), list(proto_counts.values),
                color=COLORS["accent_purple"], height=220
            )
            st.plotly_chart(fig2, key="al_proto", use_container_width=True, config={"displayModeBar": False})
        st.markdown("---")

    # ── Filters ───────────────────────────────────────────────────────────────
    render_section_header("🔍 Filter & Search Alerts")
    f1, f2, f3, f4 = st.columns([2, 1, 1, 1])
    with f1:
        search_q = st.text_input("🔎 Search", placeholder="IP, attack type…", key="alert_search")
    with f2:
        sev_filter = st.multiselect("Severity", SEVERITY_LEVELS,
                                    default=SEVERITY_LEVELS, key="alert_sev")
    with f3:
        proto_filter = st.multiselect("Protocol", PROTOCOLS,
                                      default=PROTOCOLS, key="alert_proto")
    with f4:
        time_window = st.selectbox("Time Window",
                                   ["Last 5 min", "Last 15 min", "Last 1 hour", "All"],
                                   key="alert_time")

    # Apply filters
    filtered = alerts_df.copy() if not alerts_df.empty else pd.DataFrame()
    if not filtered.empty:
        if sev_filter:
            filtered = filtered[filtered["severity"].isin(sev_filter)]
        if proto_filter:
            filtered = filtered[filtered["protocol"].isin(proto_filter)]
        if time_window != "All":
            mins = {"Last 5 min": 5, "Last 15 min": 15, "Last 1 hour": 60}[time_window]
            cutoff = datetime.now() - timedelta(minutes=mins)
            filtered = filtered[pd.to_datetime(filtered["timestamp"]) >= cutoff]
        if search_q:
            mask = filtered.astype(str).apply(
                lambda col: col.str.contains(search_q, case=False, na=False)
            ).any(axis=1)
            filtered = filtered[mask]

    st.markdown(f"**Showing {len(filtered):,} alerts**")

    # ── Alert Table ───────────────────────────────────────────────────────────
    render_alert_table(filtered, max_rows=200)

    st.markdown("---")

    # ── Expandable alert details ───────────────────────────────────────────────
    render_section_header("🔬 Alert Detail Viewer",
                          "Expand any recent alert to inspect the full event")
    if not filtered.empty:
        recent = filtered.tail(15).sort_values("timestamp", ascending=False)
        for idx, (_, row) in enumerate(recent.iterrows()):
            sev = row.get("severity", "LOW")
            color = SEVERITY_COLORS.get(sev, "#888")
            badge = render_alert_badge(sev)
            ts_str = str(row.get("timestamp", ""))[:19]
            title = (
                f"[{ts_str}] {row.get('protocol','?')} · "
                f"{row.get('attack_type','?')} · "
                f"{row.get('src_ip','?')} → {row.get('dst_ip','?')}"
            )
            with st.expander(f"{badge} {title}", expanded=(idx == 0 and sev in ["CRITICAL","HIGH"])):
                ca, cb, cc = st.columns(3)
                with ca:
                    st.markdown("**Event Details**")
                    st.write(f"🕒 Time: `{ts_str}`")
                    st.write(f"🌐 Protocol: `{row.get('protocol','?')}`")
                    st.write(f"⚔️ Attack: `{row.get('attack_type','?')}`")
                    st.write(f"🎯 Severity: `{sev}`")
                with cb:
                    st.markdown("**Network Details**")
                    st.write(f"🥷 Source IP: `{row.get('src_ip','?')}`")
                    st.write(f"🏭 Dest IP: `{row.get('dst_ip','?')}`")
                    st.write(f"📊 Status: `{row.get('status','?')}`")
                with cc:
                    st.markdown("**Detection Info**")
                    conf = float(row.get("confidence", 0))
                    st.write(f"🎰 Confidence: `{conf:.1%}`")
                    st.progress(conf)
                    st.markdown(f"**Severity level indicator:**")
                    st.markdown(
                        f'<div style="width:100%;height:8px;border-radius:4px;'
                        f'background:{color};opacity:0.8;"></div>',
                        unsafe_allow_html=True
                    )
                # Raw payload
                payload = row.get("payload", "N/A")
                st.markdown("**📦 Raw Packet Payload**")
                st.markdown(f'<div class="hex-viewer">{payload}</div>',
                            unsafe_allow_html=True)
    else:
        st.info("No alerts match current filters.")
