"""
dnp3.py — DNP3 Protocol Monitoring Page
"""

import streamlit as st
import pandas as pd
import numpy as np
import random

from config import COLORS, DNP3_FUNCTION_CODES, DNP3_ATTACKS, SEVERITY_COLORS
from components.cards import render_kpi_card, render_section_header, render_alert_badge
from components.charts import (
    make_bar_chart, make_scatter, make_attack_timeline, make_donut
)
from components.tables import render_packet_table


def render():
    st.markdown("""
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:20px;">
      <div style="font-size:2em;">🔷</div>
      <div>
        <div style="font-size:1.3em;font-weight:700;color:#00d4ff;">DNP3 Protocol Monitor</div>
        <div style="font-size:0.78em;color:#94a3b8;">
          Distributed Network Protocol 3 · SCADA/ICS Security Analysis
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    df = st.session_state.get("dnp3_df", pd.DataFrame())

    # ── KPIs ──────────────────────────────────────────────────────────────────
    total = len(df)
    attacks = int(df["is_attack"].sum()) if not df.empty else 0
    unique_src = df["src_ip"].nunique() if not df.empty else 0
    critical = int((df["severity"] == "CRITICAL").sum()) if not df.empty else 0

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("DNP3 Packets", f"{total:,}", "📦", accent=COLORS["accent_cyan"])
    with c2:
        render_kpi_card("Attacks Detected", f"{attacks:,}", "⚔️", accent=COLORS["accent_red"])
    with c3:
        render_kpi_card("Unique Sources", f"{unique_src}", "🌐", accent=COLORS["accent_orange"])
    with c4:
        render_kpi_card("Critical Events", f"{critical}", "🚨", accent=COLORS["accent_red"])

    st.markdown("---")

    # ── Row 1: FC histogram + Attack type donut ────────────────────────────────
    col1, col2 = st.columns([3, 2])

    with col1:
        render_section_header("📊 Function Code Frequency")
        if not df.empty:
            fc_counts = df["function_code"].value_counts().head(10)
            fc_labels = [
                f"{k} ({DNP3_FUNCTION_CODES.get(int(k), 'UNK')})"
                for k in fc_counts.index
            ]
            fig = make_bar_chart(fc_labels, list(fc_counts.values),
                                 color=COLORS["accent_cyan"], height=300)
        else:
            fig = make_bar_chart(["No data"], [0], height=300)
        st.plotly_chart(fig, key="dnp_fc", use_container_width=True, config={"displayModeBar": False})

    with col2:
        render_section_header("🎯 Attack Type Distribution")
        if not df.empty:
            atk_counts = df[df["is_attack"]]["attack_type"].value_counts()
            if not atk_counts.empty:
                fig2 = make_donut(list(atk_counts.index), list(atk_counts.values),
                                  height=300)
                st.plotly_chart(fig2, key="dnp_atk_type", use_container_width=True,
                                config={"displayModeBar": False})
            else:
                st.info("No attacks recorded yet.")
        else:
            st.info("No data yet.")

    # ── Row 2: Sequence anomaly + Attack timeline ──────────────────────────────
    col3, col4 = st.columns(2)

    with col3:
        render_section_header("🔢 Sequence Number Anomaly Detection")
        if not df.empty:
            fig3 = make_scatter(
                df.tail(200), "timestamp", "seq_number",
                color_col="severity",
                title="Sequence # vs Time (color = severity)",
                height=280
            )
            st.plotly_chart(fig3, key="dnp_seq", use_container_width=True,
                            config={"displayModeBar": False})
        else:
            st.info("Awaiting packets…")

    with col4:
        render_section_header("📈 DNP3 Attack Timeline")
        atk_ts = [
            (row["timestamp"], "DNP3", 1)
            for _, row in df[df["is_attack"]].tail(100).iterrows()
        ] if not df.empty else []
        fig4 = make_attack_timeline(atk_ts, height=280)
        st.plotly_chart(fig4, key="dnp_timeline", use_container_width=True, config={"displayModeBar": False})

    st.markdown("---")

    # ── Row 3: FC Timeline + Master/Slave Ratio + Duration vs Packets ────────
    col5, col6, col7 = st.columns(3)

    with col5:
        render_section_header("📈 Function Code Timeline")
        if not df.empty:
            fig5 = make_scatter(df.tail(500), "timestamp", "function_code",
                                color_col="severity", title="", height=260)
        else:
            fig5 = make_scatter(pd.DataFrame(), "x", "y", height=260)
        st.plotly_chart(fig5, key="dnp_fc_ts", use_container_width=True, config={"displayModeBar": False})

    with col6:
        render_section_header("⚖️ Master vs Slave Ratio")
        if not df.empty and "is_master" in df.columns:
            m_cnt = int(df["is_master"].sum())
            s_cnt = int((~df["is_master"]).sum())
            fig6 = make_donut(
                ["Master", "Slave"], [m_cnt, s_cnt],
                height=260,
                colors=[COLORS["accent_cyan"], COLORS["accent_orange"]]
            )
        else:
            fig6 = make_donut(["Master", "Slave"], [1, 1], height=260)
        st.plotly_chart(fig6, key="dnp_ms_ratio", use_container_width=True, config={"displayModeBar": False})

    with col7:
        render_section_header("⏱️ Flow Duration vs Packets")
        if not df.empty and "flow_duration" in df.columns:
            df_flows = df[["flow_duration", "num_packets", "attack_type"]].drop_duplicates() \
                         .dropna(subset=["flow_duration", "num_packets"]).head(200)
            if not df_flows.empty:
                fig7 = make_scatter(
                    df_flows, "flow_duration", "num_packets",
                    color_col="attack_type", title="", height=260
                )
            else:
                fig7 = make_scatter(pd.DataFrame(), "x", "y", height=260)
        else:
            fig7 = make_scatter(pd.DataFrame(), "x", "y", height=260)
        st.plotly_chart(fig7, key="dnp_dur_pkts", use_container_width=True, config={"displayModeBar": False})

    st.markdown("---")

    # ── Tabs: Packet Table + Alerts + Payload ─────────────────────────────────
    tab1, tab2, tab3 = st.tabs(["📋 Packet Table", "🚨 Real-Time Alerts", "🔍 Packet Inspector"])

    with tab1:
        render_packet_table(df, cols=[
            "timestamp", "src_ip", "dst_ip", "function_code", "fc_name",
            "obj_group", "seq_number", "attack_type", "severity", "confidence"
        ])

    with tab2:
        if not df.empty:
            attack_df = df[df["is_attack"]].tail(50).sort_values(
                "timestamp", ascending=False)
            for _, row in attack_df.iterrows():
                sev = row.get("severity", "LOW")
                color = SEVERITY_COLORS.get(sev, "#888")
                badge = render_alert_badge(sev)
                with st.expander(
                    f"⚠️ {row.get('attack_type','?')} | {row.get('src_ip','?')} → {row.get('dst_ip','?')} | {badge}",
                    expanded=False
                ):
                    c_a, c_b = st.columns(2)
                    with c_a:
                        st.write(f"**Time:** {str(row.get('timestamp',''))[:19]}")
                        st.write(f"**FC:** {row.get('function_code','')} — {row.get('fc_name','')}")
                        st.write(f"**Object Group:** {row.get('obj_group','')}")
                        st.write(f"**Seq#:** {row.get('seq_number','')}")
                    with c_b:
                        st.write(f"**Severity:** {sev}")
                        st.write(f"**Confidence:** {row.get('confidence', 0):.1%}")
                        st.progress(float(row.get("confidence", 0)))
        else:
            st.info("No attacks yet.")

    with tab3:
        render_section_header("🔍 Raw Packet Payload Inspector")
        if not df.empty:
            pkt = df.tail(1).iloc[0]
            st.markdown(f"""
            **Source:** `{pkt.get('src_ip','?')}:{pkt.get('src_port','?')}`  
            **Destination:** `{pkt.get('dst_ip','?')}:20000`  
            **Length:** `{pkt.get('length','?')} bytes`  
            **Attack:** `{pkt.get('attack_type','?')}`  
            """)
            st.markdown(f'<div class="hex-viewer">{pkt.get("payload","N/A")}</div>',
                        unsafe_allow_html=True)
        else:
            st.info("No packets captured yet.")
