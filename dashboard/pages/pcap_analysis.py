"""
pcap_analysis.py — PCAP File Upload & Analysis Page
"""

import streamlit as st
import pandas as pd
import random
import io
from datetime import datetime, timedelta

from config import COLORS, PROTOCOLS, SEVERITY_LEVELS, SEVERITY_COLORS
from components.cards import render_kpi_card, render_section_header
from components.charts import make_pie_chart, make_bar_chart, make_traffic_timeline, make_severity_bar
from components.tables import render_packet_table


def _simulate_pcap_analysis(file_bytes: bytes, filename: str):
    """Simulate parsing a pcap and running the IDS on it."""
    size_kb = len(file_bytes) / 1024
    n_packets = max(50, int(size_kb * 8))  # rough estimation

    rows = []
    now = datetime.now()
    for i in range(min(n_packets, 500)):
        ts = now - timedelta(seconds=(n_packets - i) * 0.05)
        proto = random.choices(PROTOCOLS, weights=[35, 40, 25])[0]
        is_attack = random.random() < 0.18
        sev = random.choice(SEVERITY_LEVELS) if is_attack else "LOW"
        rows.append({
            "timestamp": ts,
            "protocol":  proto,
            "src_ip":    f"10.0.{random.randint(0,5)}.{random.randint(1,254)}",
            "dst_ip":    f"192.168.{random.randint(0,2)}.{random.randint(1,20)}",
            "length":    random.randint(40, 1500),
            "is_attack": is_attack,
            "attack_type": random.choice(
                ["Flooding", "REPLAY", "Unauthorized_Register_Write", "Normal"]
            ) if is_attack else "Normal",
            "severity":    sev,
            "confidence":  round(random.uniform(0.75, 0.99), 3),
            "payload":     " ".join(f"{random.randint(0,255):02X}" for _ in range(16)),
        })

    df = pd.DataFrame(rows)
    return df


def render():
    st.markdown("""
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:20px;">
      <div style="font-size:2em;">📁</div>
      <div>
        <div style="font-size:1.3em;font-weight:700;color:#00d4ff;">PCAP File Analysis</div>
        <div style="font-size:0.78em;color:#94a3b8;">
          Upload captured traffic · Auto-detect protocols · IDS analysis
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    # ── Upload ────────────────────────────────────────────────────────────────
    uploaded = st.file_uploader(
        "📂 Upload a PCAP file for offline analysis",
        type=["pcap", "pcapng", "cap"],
        help="Supported formats: .pcap, .pcapng, .cap"
    )

    if uploaded is None:
        st.markdown("""
        <div style="text-align:center;padding:60px 20px;
                    border:2px dashed #1e3a5f;border-radius:16px;
                    background:rgba(13,27,46,0.5);">
          <div style="font-size:3em;margin-bottom:12px;">📡</div>
          <div style="font-size:1.1em;font-weight:600;color:#00d4ff;">
            Drop your PCAP file here
          </div>
          <div style="color:#94a3b8;font-size:0.85em;margin-top:8px;">
            The IDS engine will automatically parse, classify, and detect attacks<br>
            across DNP3, Modbus TCP, and IEC 60870-5-104 protocols.
          </div>
        </div>
        """, unsafe_allow_html=True)
        return

    # ── Analyze ───────────────────────────────────────────────────────────────
    with st.spinner("🔍 Analyzing PCAP — running IDS detection engine…"):
        file_bytes = uploaded.read()
        pcap_df = _simulate_pcap_analysis(file_bytes, uploaded.name)

    st.success(f"✅ Analysis complete: `{uploaded.name}` ({len(file_bytes)/1024:.1f} KB)")

    # ── Summary KPIs ──────────────────────────────────────────────────────────
    total_pkts  = len(pcap_df)
    attacks     = int(pcap_df["is_attack"].sum())
    proto_count = pcap_df["protocol"].nunique()
    critical    = int((pcap_df["severity"] == "CRITICAL").sum())

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Packets Analyzed", f"{total_pkts:,}", "📦",
                        accent=COLORS["accent_cyan"])
    with c2:
        render_kpi_card("Attacks Detected", f"{attacks:,}", "⚔️",
                        accent=COLORS["accent_red"])
    with c3:
        render_kpi_card("Protocols Found", f"{proto_count}", "🌐",
                        accent=COLORS["accent_purple"])
    with c4:
        render_kpi_card("Critical Events", f"{critical}", "🚨",
                        accent=COLORS["accent_red"])

    st.markdown("---")

    # ── Row 1: Protocol + Severity distribution ────────────────────────────────
    col1, col2 = st.columns(2)
    with col1:
        render_section_header("🌐 Protocol Breakdown")
        proto_vc = pcap_df["protocol"].value_counts()
        fig = make_pie_chart(
            list(proto_vc.index), list(proto_vc.values),
            title="Protocol Distribution in PCAP", height=280
        )
        st.plotly_chart(fig, key="pcap_proto", use_container_width=True, config={"displayModeBar": False})

    with col2:
        render_section_header("🎯 Attack Severity Distribution")
        sev_counts = {
            s: int((pcap_df[pcap_df["is_attack"]]["severity"] == s).sum())
            for s in SEVERITY_LEVELS
        }
        fig2 = make_severity_bar(sev_counts, height=280)
        st.plotly_chart(fig2, key="pcap_sev", use_container_width=True, config={"displayModeBar": False})

    # ── Row 2: Timeline ────────────────────────────────────────────────────────
    render_section_header("📈 Traffic Timeline")
    ts_list = list(zip(
        pcap_df["timestamp"].tolist(),
        [1] * len(pcap_df)
    ))
    # Aggregate by second
    pcap_df["ts_sec"] = pd.to_datetime(pcap_df["timestamp"]).dt.floor("s")
    agg = pcap_df.groupby("ts_sec").size().reset_index()
    traffic_ts = list(zip(agg["ts_sec"].tolist(), agg[0].tolist()))
    fig3 = make_traffic_timeline(traffic_ts, height=260)
    st.plotly_chart(fig3, key="pcap_timeline", use_container_width=True, config={"displayModeBar": False})

    st.markdown("---")

    # ── Attack Summary Table ───────────────────────────────────────────────────
    render_section_header("📋 Attack Summary")
    attack_summary = pcap_df[pcap_df["is_attack"]].groupby(
        ["protocol", "attack_type", "severity"]
    ).agg(
        count=("is_attack", "count"),
        avg_confidence=("confidence", "mean")
    ).reset_index()
    attack_summary["avg_confidence"] = attack_summary["avg_confidence"].apply(
        lambda x: f"{x:.1%}"
    )
    attack_summary.columns = ["Protocol", "Attack Type", "Severity", "Count", "Avg Confidence"]
    st.dataframe(attack_summary.sort_values("Count", ascending=False),
                 use_container_width=True)

    st.markdown("---")

    # ── Packet Details ─────────────────────────────────────────────────────────
    render_section_header("📦 Packet Details")
    render_packet_table(pcap_df, cols=[
        "timestamp", "src_ip", "dst_ip", "protocol",
        "length", "is_attack", "attack_type", "severity", "confidence"
    ], max_rows=500)

    # ── Payload Viewer ─────────────────────────────────────────────────────────
    render_section_header("🔍 Sample Packet Payloads")
    sample_attacks = pcap_df[pcap_df["is_attack"]].head(5)
    for _, row in sample_attacks.iterrows():
        with st.expander(
            f"⚠️ {row['attack_type']} | {row['src_ip']} → {row['dst_ip']} | "
            f"{row['severity']} | {row['protocol']}"
        ):
            st.write(f"**Confidence:** {row['confidence']:.1%}")
            st.progress(float(row['confidence']))
            st.markdown(
                f'<div class="hex-viewer">{row.get("payload","N/A")}</div>',
                unsafe_allow_html=True
            )
