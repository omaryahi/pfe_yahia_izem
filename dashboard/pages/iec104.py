"""
iec104.py — IEC 60870-5-104 Protocol Monitoring Page
"""

import streamlit as st
import pandas as pd

from config import COLORS, IEC104_ASDU_TYPES, IEC104_COT, IEC104_FRAME_TYPES, SEVERITY_COLORS
from components.cards import render_kpi_card, render_section_header, render_alert_badge
from components.charts import (
    make_bar_chart, make_donut, make_scatter, make_attack_timeline,
    make_stacked_area, make_gauge
)
from components.tables import render_packet_table


def render():
    st.markdown("""
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:20px;">
      <div style="font-size:2em;">🟣</div>
      <div>
        <div style="font-size:1.3em;font-weight:700;color:#8b5cf6;">IEC 60870-5-104 Monitor</div>
        <div style="font-size:0.78em;color:#94a3b8;">
          IEC104 · APDU Analysis · Sequence Integrity · Substation Security
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    df = st.session_state.get("iec104_df", pd.DataFrame())

    # ── KPIs ──────────────────────────────────────────────────────────────────
    total   = len(df)
    attacks = int(df["is_attack"].sum()) if not df.empty else 0
    i_frames = int((df["frame_type"] == "I-Frame").sum()) if not df.empty else 0
    replay   = int((df["attack_type"] == "Replay_Attack").sum()) if not df.empty else 0

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("IEC104 Packets", f"{total:,}", "📦", accent=COLORS["accent_purple"])
    with c2:
        render_kpi_card("Attacks", f"{attacks:,}", "⚔️", accent=COLORS["accent_red"])
    with c3:
        render_kpi_card("I-Frames", f"{i_frames:,}", "📤", accent=COLORS["accent_cyan"])
    with c4:
        render_kpi_card("Replay Attacks", f"{replay}", "🔄", accent=COLORS["accent_orange"])

    st.markdown("---")

    # ── Row 1: Frame distribution + ASDU type frequency ───────────────────────
    col1, col2 = st.columns([1, 2])

    with col1:
        render_section_header("🖼️ Frame Type Distribution")
        if not df.empty:
            ft_counts = df["frame_type"].value_counts()
            fig = make_donut(
                list(ft_counts.index), list(ft_counts.values),
                height=300,
                colors=[COLORS["accent_purple"], COLORS["accent_cyan"], COLORS["accent_orange"]]
            )
        else:
            fig = make_donut(IEC104_FRAME_TYPES, [1, 1, 1], height=300)
        st.plotly_chart(fig, key="iec_frame", use_container_width=True, config={"displayModeBar": False})

    with col2:
        render_section_header("📋 ASDU Type ID Frequency")
        if not df.empty:
            asdu_vc = df["asdu_type"].value_counts().head(8)
            asdu_labels = [
                IEC104_ASDU_TYPES.get(int(k), f"Type {k}")[:35]
                for k in asdu_vc.index
            ]
            fig2 = make_bar_chart(asdu_labels, list(asdu_vc.values),
                                  color=COLORS["accent_purple"], height=300)
        else:
            fig2 = make_bar_chart(["No data"], [0], height=300)
        st.plotly_chart(fig2, key="iec_asdu", use_container_width=True, config={"displayModeBar": False})

    # ── Row 2: Sequence anomaly + Cause of Transmission ───────────────────────
    col3, col4 = st.columns(2)

    with col3:
        render_section_header("🔢 Sequence Number Anomaly Detection")
        if not df.empty:
            fig3 = make_scatter(
                df.tail(200), "timestamp", "send_seq",
                color_col="severity",
                title="Send Sequence # vs Time",
                height=280
            )
        else:
            fig3 = make_scatter(pd.DataFrame(), "x", "y", height=280)
        st.plotly_chart(fig3, key="iec_seq", use_container_width=True, config={"displayModeBar": False})

    with col4:
        render_section_header("📡 Cause of Transmission (COT)")
        if not df.empty:
            cot_vc = df["cot"].value_counts().head(8)
            cot_labels = [
                IEC104_COT.get(int(k), f"COT-{k}")
                for k in cot_vc.index
            ]
            fig4 = make_bar_chart(cot_labels, list(cot_vc.values),
                                  color=COLORS["accent_cyan"], height=280)
        else:
            fig4 = make_bar_chart(["No data"], [0], height=280)
        st.plotly_chart(fig4, key="iec_cot", use_container_width=True, config={"displayModeBar": False})

    st.markdown("---")

    # ── Row 3: Frame Type Timeline + COT Density + APDU Length ───────────────
    col5, col6, col7 = st.columns(3)

    with col5:
        render_section_header("📊 Frame Type Timeline")
        if not df.empty and "frame_type" in df.columns:
            ft_pivot = df[["timestamp", "frame_type"]].copy()
            ft_pivot["ts_bin"] = ft_pivot["timestamp"].dt.floor("10s")
            ft_binned = ft_pivot.groupby(["ts_bin", "frame_type"]).size().unstack(fill_value=0)
            ft_binned = ft_binned[["I", "S", "U"]] if all(c in ft_binned.columns for c in ["I","S","U"]) else ft_binned
            fig5 = make_stacked_area(ft_binned, title="", height=260)
        else:
            fig5 = make_stacked_area(pd.DataFrame({"I":[],"S":[],"U":[]}), height=260)
        st.plotly_chart(fig5, key="iec_ft_ts", use_container_width=True, config={"displayModeBar": False})

    with col6:
        render_section_header("🎯 COT-3 Density (Spontaneous)")
        if not df.empty and "cot" in df.columns:
            total_apdus = len(df)
            cot3_count = int((df["cot"] == 3).sum())
            density = round((cot3_count / max(total_apdus, 1)) * 100, 1)
            fig6 = make_gauge(density, title="% COT=3", max_val=100,
                              color=COLORS["accent_purple"], height=260)
        else:
            fig6 = make_gauge(0, title="% COT=3", max_val=100, height=260)
        st.plotly_chart(fig6, key="iec_cot3", use_container_width=True, config={"displayModeBar": False})

    with col7:
        render_section_header("📏 APDU Length Distribution")
        if not df.empty and "length" in df.columns:
            len_counts = df["length"].value_counts().sort_index().head(20)
            fig7 = make_bar_chart(
                [str(l) for l in len_counts.index],
                list(len_counts.values),
                title="", color=COLORS["accent_purple"], height=260
            )
        else:
            fig7 = make_bar_chart(["—"], [0], height=260)
        st.plotly_chart(fig7, key="iec_apdu_len", use_container_width=True, config={"displayModeBar": False})

    st.markdown("---")

    # ── Tabs ──────────────────────────────────────────────────────────────────
    tab1, tab2, tab3 = st.tabs(
        ["📋 Packet Table", "📜 Event Log", "🔍 Packet Inspector"]
    )

    with tab1:
        render_packet_table(df, cols=[
            "timestamp", "src_ip", "dst_ip", "frame_type",
            "asdu_type", "asdu_name", "cot_name", "send_seq",
            "recv_seq", "attack_type", "severity", "confidence"
        ])

    with tab2:
        render_section_header("📜 Real-Time Event Log",
                              "Latest IEC104 security events")
        if not df.empty:
            events = df[df["is_attack"]].tail(40).sort_values(
                "timestamp", ascending=False)
            if not events.empty:
                for _, row in events.iterrows():
                    sev = row.get("severity", "LOW")
                    color = SEVERITY_COLORS.get(sev, "#888")
                    ts = str(row.get("timestamp", ""))[:19]
                    badge = render_alert_badge(sev)
                    st.markdown(
                        f'<div style="padding:8px 12px;margin:4px 0;'
                        f'border-left:3px solid {color};'
                        f'background:rgba(0,0,0,0.3);border-radius:4px;'
                        f'font-size:0.82em;">'
                        f'<code>{ts}</code> &nbsp; {badge} &nbsp; '
                        f'<b>{row.get("attack_type","?")}</b> &nbsp;|&nbsp; '
                        f'{row.get("src_ip","?")} → {row.get("dst_ip","?")} &nbsp;|&nbsp; '
                        f'{row.get("frame_type","?")} &nbsp;|&nbsp; '
                        f'Confidence: {row.get("confidence",0):.1%}'
                        f'</div>',
                        unsafe_allow_html=True
                    )
            else:
                st.success("✅ No attack events in recent window.")
        else:
            st.info("No data yet.")

    with tab3:
        render_section_header("🔍 Raw APDU Payload")
        if not df.empty:
            pkt = df.tail(1).iloc[0]
            st.markdown(f"""
            **Source:** `{pkt.get('src_ip','?')}:{pkt.get('src_port','?')}`  
            **Destination:** `{pkt.get('dst_ip','?')}:2404`  
            **Frame Type:** `{pkt.get('frame_type','?')}`  
            **ASDU:** `{pkt.get('asdu_name','?')}`  
            **COT:** `{pkt.get('cot_name','?')}`  
            **Send Seq:** `{pkt.get('send_seq','?')}`  
            **Recv Seq:** `{pkt.get('recv_seq','?')}`  
            **Attack:** `{pkt.get('attack_type','?')}`  
            """)
            st.markdown(
                f'<div class="hex-viewer">{pkt.get("payload","N/A")}</div>',
                unsafe_allow_html=True
            )
        else:
            st.info("No packets yet.")
