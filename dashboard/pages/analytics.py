"""
analytics.py — Analytics & Statistics Page
"""

import streamlit as st
import pandas as pd
import numpy as np

from config import COLORS, SEVERITY_LEVELS, PROTOCOLS, SEVERITY_COLORS
from components.cards import render_kpi_card, render_section_header
from components.charts import (
    make_bar_chart, make_confusion_matrix, make_stacked_area,
    make_gauge, make_pie_chart
)


# ── Simulated model performance (stable per session) ──────────────────────────
_METRICS = {
    "Precision":     0.964,
    "Recall":        0.948,
    "F1-Score":      0.956,
    "Accuracy":      0.968,
    "False Positive Rate": 0.031,
    "False Negative Rate": 0.052,
}

_CLASSES = ["Normal", "DNP3 Attack", "Modbus Attack", "IEC104 Attack"]
_CONF_MATRIX = np.array([
    [2843, 12,  8,   5],
    [18,  412,  3,   2],
    [9,    4,  398,  6],
    [7,    3,   5,  387],
])


def render():
    st.markdown("""
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:20px;">
      <div style="font-size:2em;">📊</div>
      <div>
        <div style="font-size:1.3em;font-weight:700;color:#00d4ff;">Analytics & Statistics</div>
        <div style="font-size:0.78em;color:#94a3b8;">
          ML Model Performance · Detection Metrics · Historical Analysis
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    # ── Model Performance KPIs ────────────────────────────────────────────────
    render_section_header("🤖 ML Model Performance Metrics")
    cols = st.columns(6)
    metric_icons = {
        "Precision": "🎯",
        "Recall": "📡",
        "F1-Score": "⚖️",
        "Accuracy": "✅",
        "False Positive Rate": "🟡",
        "False Negative Rate": "🔴",
    }
    metric_accents = {
        "Precision": COLORS["accent_cyan"],
        "Recall": COLORS["accent_green"],
        "F1-Score": COLORS["accent_purple"],
        "Accuracy": COLORS["accent_cyan"],
        "False Positive Rate": COLORS["accent_orange"],
        "False Negative Rate": COLORS["accent_red"],
    }
    for col, (name, val) in zip(cols, _METRICS.items()):
        with col:
            render_kpi_card(
                name, f"{val:.1%}", metric_icons[name],
                accent=metric_accents[name]
            )

    st.markdown("---")

    # ── Row 1: Gauges ─────────────────────────────────────────────────────────
    col_g1, col_g2, col_g3 = st.columns(3)
    with col_g1:
        render_section_header("🎯 Accuracy")
        fig = make_gauge(_METRICS["Accuracy"] * 100, "Model Accuracy %",
                         color=COLORS["accent_green"], height=220)
        st.plotly_chart(fig, key="an_acc", use_container_width=True, config={"displayModeBar": False})
    with col_g2:
        render_section_header("🟡 False Positive Rate")
        fig2 = make_gauge(_METRICS["False Positive Rate"] * 100, "FPR %",
                          color=COLORS["accent_orange"], height=220)
        st.plotly_chart(fig2, key="an_fpr", use_container_width=True, config={"displayModeBar": False})
    with col_g3:
        render_section_header("🔴 False Negative Rate")
        fig3 = make_gauge(_METRICS["False Negative Rate"] * 100, "FNR %",
                          color=COLORS["accent_red"], height=220)
        st.plotly_chart(fig3, key="an_fnr", use_container_width=True, config={"displayModeBar": False})

    st.markdown("---")

    # ── Row 2: Confusion Matrix + Protocol comparison ─────────────────────────
    col_cm, col_proto = st.columns([1, 1])

    with col_cm:
        render_section_header("🔢 Confusion Matrix")
        fig4 = make_confusion_matrix(_CLASSES, _CONF_MATRIX.tolist(), height=360)
        st.plotly_chart(fig4, key="an_cm", use_container_width=True, config={"displayModeBar": False})

    with col_proto:
        render_section_header("📊 Protocol Detection Performance")
        proto_metrics = {
            "DNP3":   {"Precision": 0.972, "Recall": 0.951, "F1": 0.961},
            "Modbus": {"Precision": 0.958, "Recall": 0.963, "F1": 0.960},
            "IEC104": {"Precision": 0.961, "Recall": 0.929, "F1": 0.944},
        }
        import plotly.graph_objects as go
        from components.charts import BASE_LAYOUT, GRID_STYLE
        fig5 = go.Figure()
        metric_names = ["Precision", "Recall", "F1"]
        bar_colors = [COLORS["accent_cyan"], COLORS["accent_green"], COLORS["accent_purple"]]
        for i, mname in enumerate(metric_names):
            fig5.add_trace(go.Bar(
                name=mname,
                x=PROTOCOLS,
                y=[proto_metrics[p][mname] for p in PROTOCOLS],
                marker_color=bar_colors[i],
            ))
        fig5.update_layout(
            **BASE_LAYOUT,
            barmode="group", height=360,
            title=dict(text="Per-Protocol Metrics",
                       font=dict(size=14, color=COLORS["accent_cyan"]), x=0.01),
            yaxis=dict(range=[0.9, 1.0], **GRID_STYLE),
            xaxis=dict(showgrid=False),
        )
        st.plotly_chart(fig5, key="an_proto_perf", use_container_width=True, config={"displayModeBar": False})

    st.markdown("---")

    # ── Row 3: Historical attack distribution (stacked area) ──────────────────
    render_section_header("📈 Historical Attack Distribution",
                          "Attack count over time by protocol")
    attack_ts = st.session_state.get("attack_ts", [])
    if attack_ts:
        ts_df = pd.DataFrame(attack_ts, columns=["timestamp", "protocol", "count"])
        ts_df["timestamp"] = pd.to_datetime(ts_df["timestamp"])
        ts_df["minute"] = ts_df["timestamp"].dt.floor("min")
        pivot = ts_df.groupby(["minute", "protocol"])["count"].sum().unstack(fill_value=0)
        for p in PROTOCOLS:
            if p not in pivot.columns:
                pivot[p] = 0
        fig6 = make_stacked_area(pivot[PROTOCOLS], "Attack Events by Protocol", height=300)
        st.plotly_chart(fig6, key="an_hist_atk", use_container_width=True, config={"displayModeBar": False})
    else:
        st.info("Waiting for enough data to plot historical trends…")

    st.markdown("---")

    # ── Attack type per-protocol table ────────────────────────────────────────
    render_section_header("📋 Top Attack Types by Protocol")
    df_all = st.session_state.get("packets_df", pd.DataFrame())
    if not df_all.empty:
        attack_df = df_all[df_all["is_attack"]]
        if not attack_df.empty:
            tab_dnp3, tab_mod, tab_iec = st.tabs(["DNP3", "Modbus", "IEC104"])
            for tab, proto in zip([tab_dnp3, tab_mod, tab_iec], PROTOCOLS):
                with tab:
                    sub = attack_df[attack_df["protocol"] == proto]
                    if not sub.empty:
                        vc = sub["attack_type"].value_counts().reset_index()
                        vc.columns = ["Attack Type", "Count"]
                        vc["% of Total"] = (vc["Count"] / vc["Count"].sum() * 100).round(1)
                        st.dataframe(vc, use_container_width=True)
                    else:
                        st.info("No attacks for this protocol yet.")
    else:
        st.info("No data yet.")
