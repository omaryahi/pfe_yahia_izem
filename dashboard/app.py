"""
app.py — ICS IDS Dashboard
Main Streamlit entry point.

Run with:
    streamlit run app.py
"""

import os
import sys
import logging
import atexit
import subprocess
import signal
import streamlit as st
from streamlit_autorefresh import st_autorefresh

# ── Ensure project root is on sys.path ────────────────────────────────────────
sys.path.insert(0, os.path.dirname(__file__))

from config import REFRESH_INTERVAL_MS, CAPTURE_INTERFACE, CAPTURE_ENABLED, PCAP_MODE, PCAP_DIR
from services.capture_engine import list_interfaces
from data.simulator import (
    init_session_state, tick,
    set_event_bus, set_capture_active, is_capture_active,
)

# ── PCAP mode: auto-start recive.sh ───────────────────────────────────────────
_pcap_proc: subprocess.Popen | None = None

if PCAP_MODE:
    recive_script = os.path.join(PCAP_DIR, "recive.sh")
    if os.path.isfile(recive_script):
        # Check if already running (ports 9996, 9998, 9999)
        try:
            result = subprocess.run(
                ["ss", "-tlnp"], capture_output=True, text=True, timeout=5
            )
            ports_open = all(
                f":{port}" in result.stdout for port in ("9999", "9998", "9996")
            )
        except Exception:
            ports_open = False

        if not ports_open:
            try:
                _pcap_proc = subprocess.Popen(
                    ["bash", "recive.sh"],
                    cwd=PCAP_DIR,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    preexec_fn=os.setsid,
                )
                logging.info("Started recive.sh (pid=%d)", _pcap_proc.pid)
            except Exception as e:
                logging.warning("Failed to start recive.sh: %s", e)

        def _cleanup_pcap():
            global _pcap_proc
            if _pcap_proc is not None and _pcap_proc.poll() is None:
                pgid = os.getpgid(_pcap_proc.pid)
                os.killpg(pgid, signal.SIGTERM)
                try:
                    _pcap_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(pgid, signal.SIGKILL)
                logging.info("recive.sh terminated")

        atexit.register(_cleanup_pcap)

# ── Start Background Capture Service (once per session) ───────────────────────
if "capture_started" not in st.session_state:
    st.session_state.capture_started = False
    st.session_state.capture_status = "inactive"
    st.session_state.capture_interface = CAPTURE_INTERFACE

_enable = PCAP_MODE or CAPTURE_ENABLED

if not st.session_state.capture_started and _enable:
    try:
        from services.event_bus import EventBus
        from services.traffic_processor import TrafficProcessor

        event_bus = EventBus()
        set_event_bus(event_bus)

        if PCAP_MODE:
            processor = TrafficProcessor(event_bus, pcap_dir=PCAP_DIR)
        else:
            processor = TrafficProcessor(event_bus, interface=CAPTURE_INTERFACE)

        st.session_state.processor = processor
        if processor.is_available():
            processor.start()
            set_capture_active(True)
            st.session_state.capture_status = "pcap" if PCAP_MODE else "live"
            logging.info("Capture engine started (%s)", "pcap" if PCAP_MODE else "live")
        else:
            st.session_state.capture_status = "unavailable"
            logging.info("Capture engine unavailable")
    except Exception as e:
        st.session_state.capture_status = f"error: {e}"
        logging.warning(f"Failed to start capture engine: {e}")

    st.session_state.capture_started = True

# ─── Page Config ─────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="ICS IDS Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── Inject Global CSS ────────────────────────────────────────────────────────
_CSS_PATH = os.path.join(os.path.dirname(__file__), "styles", "theme.css")
with open(_CSS_PATH) as f:
    st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)

# Additional inline CSS overrides for Streamlit internals
st.markdown("""
<style>
/* Hide Streamlit default header/footer */
#MainMenu {visibility: hidden;}
footer {visibility: hidden;}
header {visibility: hidden;}

/* Main content area background */
.main .block-container {
    padding-top: 20px !important;
    max-width: 100% !important;
    background-color: #0a0e1a !important;
}

/* Sidebar width */
[data-testid="stSidebar"] {
    min-width: 240px !important;
    max-width: 240px !important;
}

/* Radio buttons in sidebar */
[data-testid="stSidebar"] .stRadio label {
    padding: 8px 12px !important;
    border-radius: 6px !important;
    transition: all 0.2s !important;
    cursor: pointer !important;
    font-size: 0.88em !important;
}
[data-testid="stSidebar"] .stRadio label:hover {
    background: rgba(0,212,255,0.1) !important;
    color: #00d4ff !important;
}
</style>
""", unsafe_allow_html=True)

# ─── Session State ─────────────────────────────────────────────────────────────
init_session_state()

# Auto-refresh every 2 seconds
count = st_autorefresh(interval=REFRESH_INTERVAL_MS, key="autorefresh_main")

# Generate new data on each refresh
tick()

# ─── Sidebar Navigation ───────────────────────────────────────────────────────
with st.sidebar:
    # Logo / branding
    st.markdown("""
    <div style="padding:16px 8px 8px 8px;text-align:center;
                border-bottom:1px solid #1e3a5f;margin-bottom:16px;">
      <div style="font-size:2em;">🛡️</div>
      <div style="font-size:0.9em;font-weight:700;color:#00d4ff;
                  letter-spacing:0.05em;">ICS IDS</div>
      <div style="font-size:0.65em;color:#475569;text-transform:uppercase;
                  letter-spacing:0.1em;">Industrial IDS Dashboard</div>
    </div>
    """, unsafe_allow_html=True)

    # Navigation
    pages = {
        "🏠  Overview":         "Overview",
        "🔷  DNP3 Monitor":     "DNP3",
        "🟢  Modbus Monitor":   "Modbus",
        "🟣  IEC104 Monitor":   "IEC104",
        "🚨  Alerts & Events":  "Alerts",
        "📊  Analytics":        "Analytics",
        "📁  PCAP Analysis":    "PCAP",
        "⚙️  System Status":    "System",
    }

    page_keys = list(pages.keys())
    selected_label = st.radio(
        "Navigation",
        page_keys,
        label_visibility="collapsed",
        key="nav_selection",
    )
    selected_page = pages[selected_label]

    # ── Sidebar footer stats ───────────────────────────────────────────────────
    st.markdown("---")
    st.markdown("""
    <div style="font-size:0.7em;color:#475569;text-transform:uppercase;
                letter-spacing:0.08em;margin-bottom:8px;">Live Stats</div>
    """, unsafe_allow_html=True)

    total_pkts    = st.session_state.get("total_packets", 0)
    total_atks    = st.session_state.get("total_attacks", 0)
    active_alerts = st.session_state.get("active_alerts", 0)
    cap_status    = st.session_state.get("capture_status", "inactive")
    monitoring    = st.session_state.get("monitoring_active", True)

    status_badge = ""
    if cap_status == "pcap":
        status_badge = '<div style="color:#8b5cf6;font-size:0.75em;margin-top:8px;">📁 PCAP MODE</div>'
    elif cap_status == "live":
        status_badge = '<div class="live-badge" style="margin-top:8px;">● LIVE CAPTURE</div>'
    elif cap_status == "unavailable":
        status_badge = '<div style="color:#f59e0b;font-size:0.75em;margin-top:8px;">⚠ SIMULATED (no capture)</div>'
    elif not monitoring:
        status_badge = '<div style="color:#ef4444;font-size:0.85em;margin-top:8px;">⏹ STOPPED</div>'
    else:
        status_badge = '<div style="color:#f59e0b;font-size:0.75em;margin-top:8px;">⚠ SIMULATED</div>'

    st.markdown(f"""
    <div style="font-size:0.78em;color:#94a3b8;line-height:2;">
      📦 Packets: <b style="color:#00d4ff;">{total_pkts:,}</b><br>
      ⚔️ Attacks: <b style="color:#ef4444;">{total_atks:,}</b><br>
      🚨 Alerts: <b style="color:#f97316;">{active_alerts}</b><br>
      {status_badge}
    </div>
    """, unsafe_allow_html=True)

    # ── Capture interface selector (hidden in PCAP mode) ───────────────────
    processor = st.session_state.get("processor")
    if processor is not None and processor.is_available() and not PCAP_MODE:
        interfaces = list_interfaces()
        current_iface = st.session_state.get("capture_interface", processor.capture_engine.interface)
        idx = interfaces.index(current_iface) if current_iface in interfaces else 0
        selected_iface = st.selectbox(
            "Capture Interface",
            interfaces,
            index=idx,
            key="capture_interface_select",
            label_visibility="collapsed",
        )
        if selected_iface != current_iface:
            st.session_state.capture_interface = selected_iface
            processor.restart(selected_iface)
            st.rerun()

    st.markdown("---")
    st.markdown("""
    <div style="font-size:0.65em;color:#475569;text-align:center;">
      ICS IDS v2.1 · Research Platform<br>
      Industrial SOC Dashboard
    </div>
    """, unsafe_allow_html=True)

# ─── Page Router ─────────────────────────────────────────────────────────────
if selected_page == "Overview":
    from pages import overview
    overview.render()

elif selected_page == "DNP3":
    from pages import dnp3
    dnp3.render()

elif selected_page == "Modbus":
    from pages import modbus
    modbus.render()

elif selected_page == "IEC104":
    from pages import iec104
    iec104.render()

elif selected_page == "Alerts":
    from pages import alerts
    alerts.render()

elif selected_page == "Analytics":
    from pages import analytics
    analytics.render()

elif selected_page == "PCAP":
    from pages import pcap_analysis
    pcap_analysis.render()

elif selected_page == "System":
    from pages import system_status
    system_status.render()
