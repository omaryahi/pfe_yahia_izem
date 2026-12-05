"""
tables.py — Styled dataframe helpers
"""

import streamlit as st
import pandas as pd
from config import SEVERITY_COLORS


def _severity_color(val):
    c = SEVERITY_COLORS.get(val, "#888")
    return f"background-color:{c}22;color:{c};font-weight:600;"


def render_alert_table(df: pd.DataFrame, max_rows=100):
    """Render alerts dataframe with color-coded severity column."""
    if df.empty:
        st.info("No alerts yet.")
        return
    display_cols = ["timestamp", "protocol", "attack_type", "severity",
                    "src_ip", "dst_ip", "confidence", "status"]
    existing = [c for c in display_cols if c in df.columns]
    sub = df[existing].tail(max_rows).sort_values("timestamp", ascending=False)

    # Format
    if "timestamp" in sub.columns:
        sub = sub.copy()
        sub["timestamp"] = pd.to_datetime(sub["timestamp"]).dt.strftime("%H:%M:%S")
    if "confidence" in sub.columns:
        sub["confidence"] = sub["confidence"].apply(lambda x: f"{x:.1%}")

    styled = sub.style.applymap(
        _severity_color, subset=["severity"]
    ) if "severity" in sub.columns else sub.style

    st.dataframe(
        styled,
        use_container_width=True,
        height=400,
        column_config={
            "timestamp": st.column_config.TextColumn("Time", width="small"),
            "protocol":  st.column_config.TextColumn("Protocol", width="small"),
            "attack_type": st.column_config.TextColumn("Attack", width="medium"),
            "severity":  st.column_config.TextColumn("Severity", width="small"),
            "src_ip":    st.column_config.TextColumn("Source IP", width="medium"),
            "dst_ip":    st.column_config.TextColumn("Dest IP", width="medium"),
            "confidence":st.column_config.TextColumn("Confidence", width="small"),
            "status":    st.column_config.TextColumn("Status", width="small"),
        }
    )


def render_packet_table(df: pd.DataFrame, cols=None, max_rows=200):
    if df.empty:
        st.info("No packets yet.")
        return
    if cols is None:
        cols = ["timestamp", "src_ip", "dst_ip", "protocol",
                "function_code", "attack_type", "severity", "length"]
    existing = [c for c in cols if c in df.columns]
    sub = df[existing].tail(max_rows).sort_values("timestamp", ascending=False)
    if "timestamp" in sub.columns:
        sub = sub.copy()
        sub["timestamp"] = pd.to_datetime(sub["timestamp"]).dt.strftime("%H:%M:%S.%f").str[:-3]
    st.dataframe(sub, use_container_width=True, height=350)
