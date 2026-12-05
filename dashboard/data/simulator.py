"""
simulator.py — Real-time ICS traffic & attack data simulator
Generates realistic fake packet streams for DNP3, Modbus, IEC104

When the live capture engine is active, this module reads processed events
from the event bus instead of generating simulated data. Falls back to
simulation when capture is unavailable or disabled.
"""

import random
import time
import logging
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
import streamlit as st

logger = logging.getLogger(__name__)

from config import (
    ATTACKER_IPS, PLC_IPS, PROTOCOLS, SEVERITY_LEVELS,
    DNP3_ATTACKS, MODBUS_ATTACKS, IEC104_ATTACKS,
    DNP3_FUNCTION_CODES, DNP3_OBJECT_GROUPS,
    MODBUS_FUNCTION_CODES, MODBUS_EXCEPTION_CODES,
    IEC104_FRAME_TYPES, IEC104_ASDU_TYPES, IEC104_COT,
    SEVERITY_COLORS, MODBUS_FUNCTION_CODES as MB_FC_MAP,
    IEC104_ASDU_TYPES as IEC104_ASDU_MAP, IEC104_COT as IEC104_COT_MAP,
)

# ─── Event Bus (set by app.py when capture is started) ─────────────────────────
_event_bus = None
_capture_active = False


def set_event_bus(bus):
    global _event_bus
    _event_bus = bus


def set_capture_active(active: bool):
    global _capture_active
    _capture_active = active


def is_capture_active() -> bool:
    return _capture_active

# ─── Session State Init ───────────────────────────────────────────────────────

def init_session_state():
    """Initialize all session state buffers on first load."""
    defaults = {
        "packets_df":       pd.DataFrame(),
        "alerts_df":        pd.DataFrame(),
        "dnp3_df":          pd.DataFrame(),
        "modbus_df":        pd.DataFrame(),
        "iec104_df":        pd.DataFrame(),
        "traffic_ts":       [],   # [(timestamp, count)]
        "traffic_modbus_ts":[],   # [(timestamp, count)]
        "traffic_dnp3_ts":  [],   # [(timestamp, count)]
        "traffic_iec104_ts":[],   # [(timestamp, count)]
        "attack_ts":        [],   # [(timestamp, protocol, count)]
        "total_packets":    0,
        "total_attacks":    0,
        "active_alerts":    0,
        "monitoring_active": True,
        "start_time":       datetime.now(),
        "system_logs":      [],
        "refresh_count":    0,
        "cpu_history":      [],
        "net_history":      [],
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _rand_ip(pool=None):
    if pool:
        return random.choice(pool)
    return f"192.168.{random.randint(0,10)}.{random.randint(1,254)}"

def _rand_severity(attack_type):
    if "Normal" in attack_type:
        return "LOW"
    weights = {"LOW": 10, "MEDIUM": 35, "HIGH": 35, "CRITICAL": 20}
    if any(x in attack_type for x in ["RESTART", "STOP", "Unauthorized", "Flooding"]):
        weights = {"LOW": 5, "MEDIUM": 15, "HIGH": 40, "CRITICAL": 40}
    return random.choices(list(weights.keys()), weights=list(weights.values()))[0]

def _rand_confidence():
    return round(random.uniform(0.70, 0.99), 3)

def _fake_hex_payload(length=24):
    return " ".join(f"{random.randint(0,255):02X}" for _ in range(length))

def _ts_now():
    return datetime.now()


# ─── DNP3 Packet Generator ────────────────────────────────────────────────────

def generate_dnp3_packets(n=5):
    rows = []
    fc_codes = list(DNP3_FUNCTION_CODES.keys())
    for _ in range(n):
        attack = random.choices(
            DNP3_ATTACKS,
            weights=[5, 5, 5, 5, 5, 5, 70],
            k=1
        )[0]
        fc = random.choice(fc_codes)
        rows.append({
            "timestamp":    _ts_now(),
            "src_ip":       _rand_ip(ATTACKER_IPS if attack != "Normal" else PLC_IPS),
            "dst_ip":       _rand_ip(PLC_IPS),
            "src_port":     random.randint(1024, 65535),
            "dst_port":     20000,
            "protocol":     "DNP3",
            "function_code": fc,
            "fc_name":      DNP3_FUNCTION_CODES.get(fc, "UNKNOWN"),
            "obj_group":    random.choice(DNP3_OBJECT_GROUPS),
            "variation":    random.randint(0, 3),
            "seq_number":   random.randint(0, 255),
            "length":       random.randint(10, 260),
            "attack_type":  attack,
            "severity":     _rand_severity(attack),
            "confidence":   _rand_confidence(),
            "is_attack":    attack != "Normal",
            "payload":      _fake_hex_payload(),
        })
    return pd.DataFrame(rows)


# ─── Modbus Packet Generator ──────────────────────────────────────────────────

def generate_modbus_packets(n=5):
    rows = []
    fc_codes = list(MODBUS_FUNCTION_CODES.keys())
    for _ in range(n):
        attack = random.choices(
            MODBUS_ATTACKS,
            weights=[5, 5, 5, 5, 5, 5, 70],
            k=1
        )[0]
        fc = random.choice(fc_codes)
        is_write = fc in [5, 6, 15, 16, 22, 23]
        rows.append({
            "timestamp":     _ts_now(),
            "src_ip":        _rand_ip(ATTACKER_IPS if attack != "Normal" else PLC_IPS),
            "dst_ip":        _rand_ip(PLC_IPS),
            "src_port":      random.randint(1024, 65535),
            "dst_port":      502,
            "protocol":      "Modbus",
            "function_code": fc,
            "fc_name":       MODBUS_FUNCTION_CODES.get(fc, "UNKNOWN"),
            "unit_id":       random.randint(1, 10),
            "register_addr": random.randint(0, 9999),
            "register_count":random.randint(1, 100),
            "is_write":      is_write,
            "coil_value":    random.randint(0, 1) if fc in [5, 15] else None,
            "exception_code":random.choice(list(MODBUS_EXCEPTION_CODES.keys())) if random.random() < 0.05 else None,
            "length":        random.randint(6, 260),
            "attack_type":   attack,
            "severity":      _rand_severity(attack),
            "confidence":    _rand_confidence(),
            "is_attack":     attack != "Normal",
            "payload":       _fake_hex_payload(),
        })
    return pd.DataFrame(rows)


# ─── IEC104 Packet Generator ──────────────────────────────────────────────────

def generate_iec104_packets(n=5):
    rows = []
    asdu_ids = list(IEC104_ASDU_TYPES.keys())
    cot_ids  = list(IEC104_COT.keys())
    for _ in range(n):
        attack = random.choices(
            IEC104_ATTACKS,
            weights=[5, 5, 5, 5, 5, 75],
            k=1
        )[0]
        frame_type = random.choices(
            IEC104_FRAME_TYPES,
            weights=[70, 20, 10],
            k=1
        )[0]
        asdu_type = random.choice(asdu_ids)
        cot       = random.choice(cot_ids)
        rows.append({
            "timestamp":   _ts_now(),
            "src_ip":      _rand_ip(ATTACKER_IPS if attack != "Normal" else PLC_IPS),
            "dst_ip":      _rand_ip(PLC_IPS),
            "src_port":    random.randint(1024, 65535),
            "dst_port":    2404,
            "protocol":    "IEC104",
            "frame_type":  frame_type,
            "asdu_type":   asdu_type,
            "asdu_name":   IEC104_ASDU_TYPES.get(asdu_type, "Unknown"),
            "cot":         cot,
            "cot_name":    IEC104_COT.get(cot, "Unknown"),
            "send_seq":    random.randint(0, 32767),
            "recv_seq":    random.randint(0, 32767),
            "ioa":         random.randint(0, 16777215),
            "length":      random.randint(4, 255),
            "attack_type": attack,
            "severity":    _rand_severity(attack),
            "confidence":  _rand_confidence(),
            "is_attack":   attack != "Normal",
            "payload":     _fake_hex_payload(),
        })
    return pd.DataFrame(rows)


# ─── Alert Generator ─────────────────────────────────────────────────────────

def generate_alerts_from_packets(packets_df: pd.DataFrame) -> pd.DataFrame:
    if packets_df.empty:
        return pd.DataFrame()
    attack_pkts = packets_df[packets_df["is_attack"] == True].copy()
    if attack_pkts.empty:
        return pd.DataFrame()
    attack_pkts["status"] = random.choices(
        ["New", "Investigating", "Resolved"],
        weights=[60, 30, 10],
        k=len(attack_pkts)
    )
    return attack_pkts[[
        "timestamp", "protocol", "attack_type", "severity",
        "src_ip", "dst_ip", "confidence", "status", "payload"
    ]].copy()


# ─── Event Bus Processing ────────────────────────────────────────────────────

MAX_ROWS = 5000

def _clean_analyzing_rows():
    """Drop analyzing rows older than 130s (flow never expired, e.g. capture stopped)."""
    now = datetime.now()
    for key in ("dnp3_df", "iec104_df"):
        df = st.session_state.get(key)
        if df is not None and not df.empty and "prediction" in df.columns and "timestamp" in df.columns:
            stale = (df["prediction"] == "Analyzing...") & \
                    (now - df["timestamp"] > timedelta(seconds=130))
            if stale.any():
                st.session_state[key] = df[~stale]


def _modbus_event_to_row(event) -> dict:
    return {
        "timestamp":     event.timestamp,
        "src_ip":        event.src_ip,
        "dst_ip":        event.dst_ip,
        "src_port":      event.src_port,
        "dst_port":      event.dst_port,
        "protocol":      "Modbus",
        "function_code": event.function_code,
        "fc_name":       event.fc_name or "",
        "unit_id":       event.unit_id,
        "register_addr": event.register_addr,
        "register_count": event.register_count,
        "is_write":      event.is_write,
        "coil_value":    event.coil_value,
        "exception_code": event.exception_code,
        "length":        event.length,
        "attack_type":   event.attack_type,
        "severity":      event.severity,
        "confidence":    event.confidence,
        "is_attack":     event.is_attack,
        "payload":       event.payload,
    }


def _flow_aggregate_row(event) -> dict:
    """Single aggregate row for a flow event with protocol fields set to None."""
    proto = event.protocol
    base = {
        "timestamp":   event.timestamp,
        "src_ip":      event.src_ip,
        "dst_ip":      event.dst_ip,
        "src_port":    event.src_port,
        "dst_port":    event.dst_port,
        "protocol":    proto,
        "attack_type": event.attack_type,
        "severity":    event.severity,
        "confidence":  event.confidence,
        "is_attack":   event.is_attack,
        "payload":     "",
        "length":      0,
    }
    if proto == "DNP3":
        base.update({
            "function_code":   None,
            "fc_name":         "",
            "obj_group":       None,
            "variation":       None,
            "seq_number":      None,
            "length":          0,
        })
    elif proto == "IEC104":
        base.update({
            "frame_type":  None,
            "asdu_type":   None,
            "asdu_name":   "",
            "cot":         None,
            "cot_name":    "",
            "send_seq":    None,
            "recv_seq":    None,
            "ioa":         None,
            "length":      0,
        })
    return base


def _flow_event_to_rows(event) -> list[dict]:
    """
    Convert a flow event into one or more DataFrame rows.

    For DNP3 and IEC104, if event.packets contains per-frame/per-APDU records,
    emit one row per frame/APDU with protocol-specific fields filled in.
    """
    proto = event.protocol
    if not getattr(event, "packets", None):
        return [_flow_aggregate_row(event)]

    rows = []
    if proto == "DNP3":
        for ts, direction, eth_src, eth_dst, frame in event.packets:
            fc = frame.get("func_code")
            ctrl = frame.get("control", 0)
            rows.append({
                "timestamp":      datetime.fromtimestamp(ts),
                "src_ip":         event.src_ip,
                "dst_ip":         event.dst_ip,
                "src_port":       event.src_port,
                "dst_port":       event.dst_port,
                "protocol":       "DNP3",
                "function_code":  fc,
                "fc_name":        DNP3_FUNCTION_CODES.get(fc, "UNKNOWN") if fc is not None else "",
                "obj_group":      None,
                "variation":      None,
                "seq_number":     None,
                "length":         frame.get("length", 0),
                "attack_type":    event.attack_type,
                "severity":       event.severity,
                "confidence":     event.confidence,
                "is_attack":      event.is_attack,
                "payload":        "",
                "direction":      direction,
                "is_master":      bool(ctrl & 0x80),
                "flow_duration":  event.flow_duration,
                "num_packets":    event.num_packets,
                "prediction":     event.prediction,
                "flow_key":       event.flow_key,
            })
    elif proto == "IEC104":
        for ts, direction, tcp_flags, tcp_window, apdus in event.packets:
            if not apdus:
                continue
            for apdu in apdus:
                tid = apdu.get("type_id")
                cot = apdu.get("cot")
                rows.append({
                    "timestamp":    datetime.fromtimestamp(ts),
                    "src_ip":       event.src_ip,
                    "dst_ip":       event.dst_ip,
                    "src_port":     event.src_port,
                    "dst_port":     event.dst_port,
                    "protocol":     "IEC104",
                    "frame_type":   apdu.get("frame_type"),
                    "asdu_type":    tid,
                    "asdu_name":    IEC104_ASDU_TYPES.get(tid, "Unknown") if tid is not None else "",
                    "cot":          cot,
                    "cot_name":     IEC104_COT.get(cot, "Unknown") if cot is not None else "",
                    "send_seq":     apdu.get("send_seq"),
                    "recv_seq":     apdu.get("recv_seq"),
                    "ioa":          None,
                    "length":       apdu.get("apdu_len", 0),
                    "attack_type":  event.attack_type,
                    "severity":     event.severity,
                    "confidence":   event.confidence,
                    "is_attack":    event.is_attack,
                    "payload":      "",
                    "direction":    direction,
                    "flow_duration": event.flow_duration,
                    "num_packets":  event.num_packets,
                    "prediction":   event.prediction,
                    "flow_key":     event.flow_key,
                })

    return rows if rows else [_flow_aggregate_row(event)]


def _packet_to_alert_row(pkt: dict) -> dict:
    return {
        "timestamp":   pkt["timestamp"],
        "protocol":    pkt["protocol"],
        "attack_type": pkt["attack_type"],
        "severity":    pkt["severity"],
        "src_ip":      pkt["src_ip"],
        "dst_ip":      pkt["dst_ip"],
        "confidence":  pkt["confidence"],
        "status":      "New",
        "payload":     pkt.get("payload", ""),
    }


def process_events_from_bus() -> bool:
    """Drain the event bus and update session state. Returns True if events processed."""
    global _event_bus
    if _event_bus is None:
        return False

    events = _event_bus.drain_all()
    logger.warning("process_events_from_bus called, drained %d events", len(events))
    if not events:
        return False

    new_packets = []
    new_alerts = []
    now = datetime.now()
    attack_proto_counts = {}
    proto_pkt_counts = {"Modbus": 0, "DNP3": 0, "IEC104": 0}

    from services.event_bus import ClassifiedPacketEvent, ClassifiedFlowEvent

    for ev in events:
        if isinstance(ev, ClassifiedPacketEvent):
            row = _modbus_event_to_row(ev)
            new_packets.append(row)
            proto_pkt_counts["Modbus"] += 1
            if ev.is_attack:
                new_alerts.append(_packet_to_alert_row(row))
                attack_proto_counts["Modbus"] = attack_proto_counts.get("Modbus", 0) + 1

        elif isinstance(ev, ClassifiedFlowEvent):
            # Replace analyzing rows when the flow finally classifies
            if ev.flow_key and ev.prediction != "Analyzing...":
                proto_key = f"{ev.protocol.lower()}_df"
                df = st.session_state.get(proto_key)
                if df is not None and not df.empty and "flow_key" in df.columns:
                    mask = (df["flow_key"] == ev.flow_key) & (df["prediction"] == "Analyzing...")
                    if mask.any():
                        st.session_state[proto_key] = df[~mask]

            rows = _flow_event_to_rows(ev)
            if rows:
                new_packets.extend(rows)
                proto_pkt_counts[ev.protocol] = proto_pkt_counts.get(ev.protocol, 0) + len(rows)
                if ev.is_attack:
                    new_alerts.append(_packet_to_alert_row(rows[-1]))
                    attack_proto_counts[ev.protocol] = attack_proto_counts.get(ev.protocol, 0) + 1

    # Clean stale analyzing rows (flow never expired)
    _clean_analyzing_rows()

    if not new_packets:
        return True

    all_new = pd.DataFrame(new_packets)
    if all_new.empty:
        return True

    # Split by protocol
    dnp3_new   = all_new[all_new["protocol"] == "DNP3"].copy() if "DNP3" in all_new["protocol"].values else pd.DataFrame()
    modbus_new = all_new[all_new["protocol"] == "Modbus"].copy() if "Modbus" in all_new["protocol"].values else pd.DataFrame()
    iec104_new = all_new[all_new["protocol"] == "IEC104"].copy() if "IEC104" in all_new["protocol"].values else pd.DataFrame()

    # Append & cap
    st.session_state.packets_df = pd.concat(
        [st.session_state.packets_df, all_new], ignore_index=True
    ).tail(MAX_ROWS)

    for proto_df, key in [(dnp3_new, "dnp3_df"), (modbus_new, "modbus_df"), (iec104_new, "iec104_df")]:
        if not proto_df.empty:
            st.session_state[key] = pd.concat(
                [st.session_state[key], proto_df], ignore_index=True
            ).tail(MAX_ROWS)

    # Alerts
    if new_alerts:
        alerts_df = pd.DataFrame(new_alerts)
        st.session_state.alerts_df = pd.concat(
            [st.session_state.alerts_df, alerts_df], ignore_index=True
        ).tail(MAX_ROWS)

    # Counters
    st.session_state.total_packets += len(all_new)
    attack_count = int(all_new["is_attack"].sum())
    st.session_state.total_attacks += attack_count
    st.session_state.active_alerts  = len(
        st.session_state.alerts_df[
            st.session_state.alerts_df["status"] == "New"
        ]
    ) if not st.session_state.alerts_df.empty else 0

    # Time series — total
    st.session_state.traffic_ts.append((now, len(all_new)))
    if len(st.session_state.traffic_ts) > 120:
        st.session_state.traffic_ts = st.session_state.traffic_ts[-120:]

    # Time series — per protocol
    for p in ("Modbus", "DNP3", "IEC104"):
        key = f"traffic_{p.lower()}_ts"
        st.session_state[key].append((now, proto_pkt_counts.get(p, 0)))
        if len(st.session_state[key]) > 120:
            st.session_state[key] = st.session_state[key][-120:]

    for proto, cnt in attack_proto_counts.items():
        st.session_state.attack_ts.append((now, proto, cnt))
    if len(st.session_state.attack_ts) > 360:
        st.session_state.attack_ts = st.session_state.attack_ts[-360:]

    # System metrics
    _update_system_metrics(now)

    # Logs
    if attack_count > 0:
        msg = f"[{now.strftime('%H:%M:%S')}] ⚠  {attack_count} attack(s) detected — {attack_proto_counts}"
        st.session_state.system_logs.append(msg)
        if len(st.session_state.system_logs) > 200:
            st.session_state.system_logs = st.session_state.system_logs[-200:]

    st.session_state.refresh_count += 1
    return True


def _update_system_metrics(now: datetime):
    try:
        import psutil
        cpu = psutil.cpu_percent(interval=None)
        net = psutil.net_io_counters()
        st.session_state.cpu_history.append((now, cpu))
        st.session_state.net_history.append((now, net.bytes_recv / 1024))
        if len(st.session_state.cpu_history) > 120:
            st.session_state.cpu_history = st.session_state.cpu_history[-120:]
        if len(st.session_state.net_history) > 120:
            st.session_state.net_history = st.session_state.net_history[-120:]
    except Exception:
        pass


# ─── Main Tick ───────────────────────────────────────────────────────────────

def tick():
    """Called every refresh. Reads from event bus only — no simulation fallback."""
    if not st.session_state.get("monitoring_active", True):
        return

    if _capture_active and _event_bus is not None:
        process_events_from_bus()
        st.session_state.refresh_count += 1
