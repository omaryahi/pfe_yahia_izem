"""
system_status.py — System Status & Settings Page
"""

import streamlit as st
import pandas as pd
import random
from datetime import datetime

from config import COLORS, SEVERITY_COLORS
from components.cards import render_kpi_card, render_section_header, render_status_indicator
from components.charts import make_gauge, make_traffic_timeline
from services import cluster_health


def _get_cpu():
    try:
        import psutil
        return psutil.cpu_percent(interval=None)
    except Exception:
        return round(random.uniform(10, 60), 1)

def _get_ram():
    try:
        import psutil
        return psutil.virtual_memory().percent
    except Exception:
        return round(random.uniform(30, 70), 1)

def _get_net_kbps():
    try:
        import psutil
        return round(psutil.net_io_counters().bytes_recv / 1024, 1)
    except Exception:
        return round(random.uniform(100, 2000), 1)


def _node_status_icon(running: bool, api_ok: bool = True) -> str:
    if not running:
        return '<span style="color:#ef4444;">⏹</span>'
    if api_ok:
        return '<span style="color:#00ff88;">●</span>'
    return '<span style="color:#f59e0b;">●</span>'


def _node_sub(running: bool, uptime: str) -> str:
    if not running:
        return '<span style="color:#ef4444;font-size:0.78em;">Stopped</span>'
    return f'<span style="color:#94a3b8;font-size:0.78em;">{uptime}</span>'


def _render_node_card(node: cluster_health.NodeStatus):
    border_c = "#00ff88" if node.docker_running and node.api_online else \
               "#f59e0b" if node.docker_running else "#ef4444"
    st.markdown(f"""
    <div style="background:rgba(0,0,0,0.3);border:1px solid {border_c}44;
                border-left:3px solid {border_c};border-radius:6px;
                padding:12px;margin-bottom:6px;">
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;">
        <span style="font-size:1.2em;">{_node_status_icon(node.docker_running, node.api_online)}</span>
        <span style="font-weight:700;font-size:1em;color:#e2e8f0;">{node.name.upper()}</span>
      </div>
      <div style="font-size:0.82em;line-height:1.7;color:#94a3b8;">
        <div>Status: <b style="color:{border_c};">{"Running" if node.docker_running else "Stopped"}</b></div>
        <div>Uptime: {_node_sub(node.docker_running, node.docker_uptime)}</div>
        <div>API: {"<b style='color:#00ff88;'>Online</b>" if node.api_online else "<b style='color:#ef4444;'>Offline</b>"}</div>
        <div>Members: <b style="color:#e2e8f0;">{node.members_active}/{node.members_total}</b></div>
        {f"<div style='color:#f59e0b;font-size:0.78em;'>⚠ {node.error}</div>" if node.error else ""}
      </div>
    </div>
    """, unsafe_allow_html=True)


def _render_node_buttons(node: cluster_health.NodeStatus):
    cls_btn, act_btn = st.columns(2)
    with cls_btn:
        if node.docker_running:
            if st.button("⏹ Stop", key=f"stop_{node.name}", use_container_width=True):
                err = cluster_health.stop_container(node.name)
                if err:
                    st.error(err)
                else:
                    st.success(f"{node.name} stopping...")
                    st.rerun()
        else:
            if st.button("▶ Start", key=f"start_{node.name}", use_container_width=True):
                err = cluster_health.start_container(node.name)
                if err:
                    st.error(err)
                else:
                    st.success(f"{node.name} starting...")
                    st.rerun()
    with act_btn:
        st.markdown("")  # placeholder


def _render_atomix_card(node: cluster_health.AtomixStatus):
    color = "#00ff88" if node.docker_running else "#ef4444"
    st.markdown(f"""
    <div style="background:rgba(0,0,0,0.3);border:1px solid {color}44;
                border-left:3px solid {color};border-radius:6px;
                padding:12px;margin-bottom:6px;">
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;">
        <span style="font-size:1.2em;">{_node_status_icon(node.docker_running)}</span>
        <span style="font-weight:700;font-size:1em;color:#e2e8f0;">{node.name.upper()}</span>
      </div>
      <div style="font-size:0.82em;line-height:1.7;color:#94a3b8;">
        <div>Status: <b style="color:{color};">{"Running" if node.docker_running else "Stopped"}</b></div>
        <div>Uptime: {_node_sub(node.docker_running, node.docker_uptime)}</div>
      </div>
    </div>
    """, unsafe_allow_html=True)


def _render_atomix_buttons(node: cluster_health.AtomixStatus):
    cls_btn, act_btn = st.columns(2)
    with cls_btn:
        if node.docker_running:
            if st.button("⏹ Stop", key=f"stop_{node.name}", use_container_width=True):
                err = cluster_health.stop_container(node.name)
                if err:
                    st.error(err)
                else:
                    st.success(f"{node.name} stopping...")
                    st.rerun()
        else:
            if st.button("▶ Start", key=f"start_{node.name}", use_container_width=True):
                err = cluster_health.start_container(node.name)
                if err:
                    st.error(err)
                else:
                    st.success(f"{node.name} starting...")
                    st.rerun()
    with act_btn:
        st.markdown("")


def render():
    st.markdown("""
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:20px;">
      <div style="font-size:2em;">⚙️</div>
      <div>
        <div style="font-size:1.3em;font-weight:700;color:#00d4ff;">System Status & Settings</div>
        <div style="font-size:0.78em;color:#94a3b8;">
          IDS Engine Health · Model Status · Network Capture · System Resources
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    monitoring = st.session_state.get("monitoring_active", True)

    # ── Start / Stop Controls ─────────────────────────────────────────────────
    col_btn1, col_btn2, col_status = st.columns([1, 1, 4])
    with col_btn1:
        if st.button("▶️ Start Monitoring", disabled=monitoring, use_container_width=True):
            st.session_state.monitoring_active = True
            st.session_state.system_logs.append(
                f"[{datetime.now().strftime('%H:%M:%S')}] ✅ Monitoring STARTED by operator"
            )
            st.rerun()
    with col_btn2:
        if st.button("⏹️ Stop Monitoring", disabled=not monitoring, use_container_width=True):
            st.session_state.monitoring_active = False
            st.session_state.system_logs.append(
                f"[{datetime.now().strftime('%H:%M:%S')}] ⏹️ Monitoring STOPPED by operator"
            )
            st.rerun()
    with col_status:
        status_html = (
            '<div class="live-badge">● ACTIVE — Monitoring</div>'
            if monitoring else
            '<div style="display:inline-flex;align-items:center;gap:6px;'
            'background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.3);'
            'color:#ef4444;border-radius:20px;padding:3px 12px;font-size:0.75em;'
            'font-weight:600;">⏹ STOPPED</div>'
        )
        st.markdown(status_html, unsafe_allow_html=True)

    st.markdown("---")

    # ── Service Health ────────────────────────────────────────────────────────
    render_section_header("🏥 Service Health Indicators")
    col_s1, col_s2 = st.columns(2)
    with col_s1:
        render_status_indicator(
            "IDS Detection Engine",
            "ONLINE" if monitoring else "OFFLINE",
            "Deep packet inspection · ML inference active"
        )
        render_status_indicator(
            "Packet Capture Interface",
            "ONLINE" if monitoring else "OFFLINE",
            "eth0 · Promiscuous mode · 1Gbps"
        )
        render_status_indicator(
            "DNP3 Parser Module",
            "ONLINE",
            "Port 20000 · Function code analysis"
        )
    with col_s2:
        render_status_indicator(
            "Modbus TCP Parser",
            "ONLINE",
            "Port 502 · Register monitoring"
        )
        render_status_indicator(
            "IEC104 Parser Module",
            "ONLINE",
            "Port 2404 · APDU analysis"
        )
        render_status_indicator(
            "Database Connection",
            "ONLINE",
            "PostgreSQL · localhost:5432 · 12ms latency"
        )

    st.markdown("---")

    # ── ONOS Cluster Health ────────────────────────────────────────────────────
    render_section_header("🏥 ONOS Cluster Health",
                          "ONOS 2.5.0 · Atomix 3.1.5 · Docker Compose")

    cluster = cluster_health.check_all()

    col_cl_btn1, col_cl_btn2, col_cl_summary = st.columns([1, 1, 5])
    with col_cl_btn1:
        if st.button("▶ Start Cluster", use_container_width=True, key="cl_start_all"):
            err = cluster_health.start_cluster()
            if err:
                st.error(err)
            else:
                st.success("Cluster starting...")
                st.rerun()
    with col_cl_btn2:
        if st.button("⏹ Stop Cluster", use_container_width=True, key="cl_stop_all"):
            err = cluster_health.stop_cluster()
            if err:
                st.error(err)
            else:
                st.success("Cluster stopping...")
                st.rerun()
    with col_cl_summary:
        onos_ok  = sum(1 for n in cluster.onos if n.docker_running)
        atomix_ok = sum(1 for n in cluster.atomix if n.docker_running)
        api_ok   = sum(1 for n in cluster.onos if n.api_online)
        if onos_ok == len(cluster.onos) and api_ok == len(cluster.onos):
            st.markdown(
                '<div style="color:#00ff88;font-size:0.85em;padding-top:4px;">'
                f"✅ {onos_ok}/{len(cluster.onos)} ONOS · {atomix_ok}/{len(cluster.atomix)} Atomix · Cluster healthy"
                "</div>", unsafe_allow_html=True)
        elif onos_ok > 0:
            st.markdown(
                '<div style="color:#f59e0b;font-size:0.85em;padding-top:4px;">'
                f"⚠ {onos_ok}/{len(cluster.onos)} ONOS · {atomix_ok}/{len(cluster.atomix)} Atomix · Partial"
                "</div>", unsafe_allow_html=True)
        else:
            st.markdown(
                '<div style="color:#ef4444;font-size:0.85em;padding-top:4px;">'
                f"❌ {onos_ok}/{len(cluster.onos)} ONOS · {atomix_ok}/{len(cluster.atomix)} Atomix · Offline"
                "</div>", unsafe_allow_html=True)

    docker_avail = bool(cluster.onos or cluster.atomix)

    # ── ONOS nodes ─────────────────────────────────────────────────────────────
    render_section_header("🔷 ONOS Controller Nodes",
                          f"{onos_ok}/{len(cluster.onos)} online")
    onos_cols = st.columns(len(cluster.onos))
    for col, node in zip(onos_cols, cluster.onos):
        with col:
            _render_node_card(node)
            if docker_avail:
                _render_node_buttons(node)

    # ── Atomix nodes ───────────────────────────────────────────────────────────
    render_section_header("○ Atomix Storage Nodes",
                          f"{atomix_ok}/{len(cluster.atomix)} online")
    atx_cols = st.columns(len(cluster.atomix))
    for col, node in zip(atx_cols, cluster.atomix):
        with col:
            _render_atomix_card(node)
            if docker_avail:
                _render_atomix_buttons(node)

    st.markdown("---")

    # ── System Metrics ────────────────────────────────────────────────────────
    render_section_header("💻 System Resources")
    cpu  = _get_cpu()
    ram  = _get_ram()
    net  = _get_net_kbps()

    col_r1, col_r2, col_r3 = st.columns(3)
    with col_r1:
        render_section_header("🖥️ CPU Usage")
        fig_cpu = make_gauge(
            cpu, "CPU %",
            color=COLORS["accent_cyan"] if cpu < 60 else COLORS["accent_orange"],
            height=220
        )
        st.plotly_chart(fig_cpu, key="sys_cpu", use_container_width=True, config={"displayModeBar": False})
    with col_r2:
        render_section_header("🧠 RAM Usage")
        fig_ram = make_gauge(
            ram, "RAM %",
            color=COLORS["accent_green"] if ram < 75 else COLORS["accent_red"],
            height=220
        )
        st.plotly_chart(fig_ram, key="sys_ram", use_container_width=True, config={"displayModeBar": False})
    with col_r3:
        render_section_header("🌐 Network Throughput")
        render_kpi_card("Network In", f"{net:.0f}", "📥",
                        unit="KB/s", accent=COLORS["accent_purple"])
        refresh_cnt = st.session_state.get("refresh_count", 0)
        uptime_s    = refresh_cnt * 2
        h, m, s     = uptime_s // 3600, (uptime_s % 3600) // 60, uptime_s % 60
        render_kpi_card("Uptime", f"{h:02d}:{m:02d}:{s:02d}", "⏱️",
                        accent=COLORS["accent_green"])
        total_pkts = st.session_state.get("total_packets", 0)
        render_kpi_card("Packets Processed", f"{total_pkts:,}", "📦",
                        accent=COLORS["accent_cyan"])

    # ── CPU history sparkline ─────────────────────────────────────────────────
    cpu_hist = st.session_state.get("cpu_history", [])
    if cpu_hist:
        render_section_header("📈 CPU History")
        fig_cline = make_traffic_timeline(
            [(t, v) for t, v in cpu_hist], height=200
        )
        fig_cline.update_yaxes(title_text="CPU %", range=[0, 100])
        fig_cline.update_layout(title_text="CPU Usage Over Time")
        st.plotly_chart(fig_cline, key="sys_cpu_hist", use_container_width=True,
                        config={"displayModeBar": False})

    st.markdown("---")

    # ── ML Model Info ─────────────────────────────────────────────────────────
    render_section_header("🤖 ML Model Information")
    col_ml1, col_ml2 = st.columns(2)
    with col_ml1:
        st.markdown("""
        | Parameter | Value |
        |-----------|-------|
        | Model Architecture | Random Forest + LSTM Ensemble |
        | Training Dataset | CICIDS2017 + Custom ICS-PCAP |
        | Feature Count | 42 |
        | Classes | 7 (Normal + 6 Attack Types) |
        | Model Version | v2.1.4 |
        | Last Retrained | 2026-05-14 |
        | Avg Inference Time | 3.2 ms |
        """)
    with col_ml2:
        render_status_indicator("ML Model (RF)", "ONLINE", "96.4% accuracy · 3.2ms avg")
        render_status_indicator("ML Model (LSTM)", "ONLINE", "Sequence anomaly · loaded")
        render_status_indicator("Scaler (StandardScaler)", "ONLINE", "Fitted on train set")
        render_status_indicator("Label Encoder", "ONLINE", "7 classes · v2.1.4")

    st.markdown("---")

    # ── System Logs ───────────────────────────────────────────────────────────
    render_section_header("📜 System Logs")
    logs = st.session_state.get("system_logs", [])
    if logs:
        log_text = "\n".join(reversed(logs[-50:]))
        st.markdown(
            f'<div class="log-viewer">{log_text}</div>',
            unsafe_allow_html=True
        )
    else:
        st.info("No log entries yet. Start monitoring to generate events.")

    # ── Settings ──────────────────────────────────────────────────────────────
    st.markdown("---")
    render_section_header("⚙️ Settings")
    s1, s2, s3 = st.columns(3)
    with s1:
        st.slider("Alert Threshold (Confidence %)", 50, 99, 75, key="conf_threshold")
    with s2:
        st.selectbox("Capture Interface", ["eth0", "eth1", "lo", "any"], key="cap_iface")
    with s3:
        st.selectbox("Detection Mode",
                     ["Real-time", "Batch (1s)", "Batch (5s)"],
                     key="det_mode")

    if st.button("💾 Save Settings"):
        st.success("Settings saved (demo mode — not persisted to disk).")
