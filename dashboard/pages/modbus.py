"""
modbus.py — Modbus TCP Protocol Monitoring Page
"""

import streamlit as st
import pandas as pd
import numpy as np

from config import COLORS, MODBUS_FUNCTION_CODES, SEVERITY_COLORS
from components.cards import render_kpi_card, render_section_header, render_alert_badge
from components.charts import make_bar_chart, make_donut, make_heatmap, make_scatter
from components.tables import render_packet_table


def render():
    st.markdown("""
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:20px;">
      <div style="font-size:2em;">🟢</div>
      <div>
        <div style="font-size:1.3em;font-weight:700;color:#00ff88;">Modbus TCP Monitor</div>
        <div style="font-size:0.78em;color:#94a3b8;">
          Modbus/TCP · Register & Coil Access Monitoring · PLC Security
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    df = st.session_state.get("modbus_df", pd.DataFrame())

    # ── KPIs ──────────────────────────────────────────────────────────────────
    total = len(df)
    attacks = int(df["is_attack"].sum()) if not df.empty else 0
    writes  = int(df["is_write"].sum()) if not df.empty else 0
    unauth  = int((df["attack_type"] == "Unauthorized_Register_Write").sum()) if not df.empty else 0

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Modbus Packets", f"{total:,}", "📦", accent=COLORS["accent_green"])
    with c2:
        render_kpi_card("Attacks Detected", f"{attacks:,}", "⚔️", accent=COLORS["accent_red"])
    with c3:
        render_kpi_card("Write Operations", f"{writes:,}", "✏️", accent=COLORS["accent_orange"])
    with c4:
        render_kpi_card("Unauthorized Writes", f"{unauth}", "🚫", accent=COLORS["accent_red"])

    st.markdown("---")

    # ── Row 1: Function code + Read/Write donut ────────────────────────────────
    col1, col2 = st.columns([3, 2])

    with col1:
        render_section_header("📊 Function Code Histogram")
        if not df.empty:
            fc_vc = df["function_code"].value_counts().head(10)
            fc_labels = [
                f"FC{k}: {MODBUS_FUNCTION_CODES.get(int(k), 'UNKNOWN')[:20]}"
                for k in fc_vc.index
            ]
            fig = make_bar_chart(fc_labels, list(fc_vc.values),
                                 color=COLORS["accent_green"], height=300)
        else:
            fig = make_bar_chart(["No data"], [0], height=300)
        st.plotly_chart(fig, key="mb_fc", use_container_width=True, config={"displayModeBar": False})

    with col2:
        render_section_header("📖 Read vs Write Ratio")
        if not df.empty:
            reads  = int((~df["is_write"]).sum())
            writes_ = int(df["is_write"].sum())
            fig2 = make_donut(
                ["Read Ops", "Write Ops"],
                [reads, writes_],
                height=300,
                colors=[COLORS["accent_cyan"], COLORS["accent_orange"]]
            )
        else:
            fig2 = make_donut(["Read", "Write"], [1, 1], height=300)
        st.plotly_chart(fig2, key="mb_rw", use_container_width=True, config={"displayModeBar": False})

    # ── Row 2: Register Heatmap + Attack scatter ───────────────────────────────
    col3, col4 = st.columns(2)

    with col3:
        render_section_header("🗺️ Register Access Heatmap")
        if not df.empty and len(df) >= 10:
            # Bin registers into buckets
            df_tmp = df.copy()
            df_tmp["reg_bucket"] = (df_tmp["register_addr"] // 1000) * 1000
            df_tmp["unit_str"] = "Unit " + df_tmp["unit_id"].astype(str)
            pivot = df_tmp.groupby(["unit_str", "reg_bucket"]).size().unstack(fill_value=0)
            z = pivot.values.tolist()
            x = [f"R{c}" for c in pivot.columns]
            y = list(pivot.index)
            fig3 = make_heatmap(z, x, y, title="", height=300,
                                colorscale=[[0,"rgba(0,0,0,0)"], [1,"#00ff88"]])
        else:
            fig3 = make_heatmap([[0]], ["—"], ["—"], height=300)
        st.plotly_chart(fig3, key="mb_heatmap", use_container_width=True, config={"displayModeBar": False})

    with col4:
        render_section_header("🔍 Device Communication Analysis")
        if not df.empty:
            fig4 = make_scatter(
                df.tail(300), "register_addr", "unit_id",
                color_col="severity",
                title="Register Addr vs Unit ID",
                height=300
            )
        else:
            fig4 = make_scatter(pd.DataFrame(), "x", "y", height=300)
        st.plotly_chart(fig4, key="mb_scatter", use_container_width=True, config={"displayModeBar": False})

    st.markdown("---")

    # ── Row 3: FC Timeline + Unit ID + Source IP ──────────────────────────────
    col5, col6, col7 = st.columns(3)

    with col5:
        render_section_header("📈 Function Code Timeline")
        if not df.empty:
            fig5 = make_scatter(df.tail(500), "timestamp", "function_code",
                                color_col="severity", title="", height=260)
        else:
            fig5 = make_scatter(pd.DataFrame(), "x", "y", height=260)
        st.plotly_chart(fig5, key="mb_fc_ts", use_container_width=True, config={"displayModeBar": False})

    with col6:
        render_section_header("🏭 Unit ID Distribution")
        if not df.empty:
            uid_vc = df["unit_id"].value_counts().sort_index().head(15)
            fig6 = make_bar_chart(
                [f"Unit {int(u)}" for u in uid_vc.index],
                list(uid_vc.values),
                title="", color=COLORS["accent_green"], height=260
            )
        else:
            fig6 = make_bar_chart(["—"], [0], height=260)
        st.plotly_chart(fig6, key="mb_unit_id", use_container_width=True, config={"displayModeBar": False})

    with col7:
        render_section_header("🌐 Top Source IPs")
        if not df.empty:
            sip_vc = df["src_ip"].value_counts().head(8)
            fig7 = make_bar_chart(
                list(sip_vc.index), list(sip_vc.values),
                title="", color=COLORS["accent_cyan"], height=260, horizontal=True
            )
        else:
            fig7 = make_bar_chart(["—"], [0], height=260, horizontal=True)
        st.plotly_chart(fig7, key="mb_src_ip", use_container_width=True, config={"displayModeBar": False})

    st.markdown("---")

    # ── Tabs ──────────────────────────────────────────────────────────────────
    tab1, tab2, tab3 = st.tabs(
        ["📋 Live Traffic", "🚨 Critical Alerts", "🔍 Packet Inspector"]
    )

    with tab1:
        render_packet_table(df, cols=[
            "timestamp", "src_ip", "dst_ip", "function_code", "fc_name",
            "unit_id", "register_addr", "is_write", "attack_type", "severity"
        ])

    with tab2:
        render_section_header("🚨 Critical & High Severity Alerts",
                              "Unauthorized writes and flooding events")
        if not df.empty:
            crit = df[df["severity"].isin(["CRITICAL", "HIGH"]) & df["is_attack"]] \
                      .tail(30).sort_values("timestamp", ascending=False)
            if not crit.empty:
                for _, row in crit.iterrows():
                    sev = row.get("severity", "HIGH")
                    color = SEVERITY_COLORS.get(sev, "#f97316")
                    with st.expander(
                        f"🔴 {row.get('attack_type','?')} | "
                        f"Unit {row.get('unit_id','?')} | "
                        f"Reg {row.get('register_addr','?')} | "
                        f"Src: {row.get('src_ip','?')}"
                    ):
                        c_a, c_b = st.columns(2)
                        with c_a:
                            st.write(f"**Time:** {str(row.get('timestamp',''))[:19]}")
                            st.write(f"**FC:** {row.get('function_code','')} — {row.get('fc_name','')}")
                            st.write(f"**Unit ID:** {row.get('unit_id','')}")
                            st.write(f"**Register:** {row.get('register_addr','')}")
                            st.write(f"**Count:** {row.get('register_count','')}")
                        with c_b:
                            st.write(f"**Severity:** {sev}")
                            st.write(f"**Is Write:** {row.get('is_write','')}")
                            st.write(f"**Exception:** {row.get('exception_code','None')}")
                            st.write(f"**Confidence:** {row.get('confidence',0):.1%}")
                            st.progress(float(row.get("confidence", 0)))
            else:
                st.success("✅ No critical alerts in recent window.")
        else:
            st.info("No data yet.")

    with tab3:
        render_section_header("🔍 Raw Packet Payload")
        if not df.empty:
            pkt = df.tail(1).iloc[0]
            st.markdown(f"""
            **Source:** `{pkt.get('src_ip','?')}:{pkt.get('src_port','?')}`  
            **Destination:** `{pkt.get('dst_ip','?')}:502`  
            **Function Code:** `{pkt.get('function_code','?')} — {pkt.get('fc_name','?')}`  
            **Unit ID:** `{pkt.get('unit_id','?')}`  
            **Attack:** `{pkt.get('attack_type','?')}`  
            """)
            st.markdown(
                f'<div class="hex-viewer">{pkt.get("payload","N/A")}</div>',
                unsafe_allow_html=True
            )
        else:
            st.info("No packets yet.")
