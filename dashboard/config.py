"""
config.py — Central configuration for ICS IDS Dashboard
"""

import os

_PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))

# ─── Refresh ──────────────────────────────────────────────────────────────────
REFRESH_INTERVAL_MS = 2000  # 2 seconds

# ─── Color Palette ───────────────────────────────────────────────────────────
COLORS = {
    "bg_primary":    "#0a0e1a",
    "bg_secondary":  "#111827",
    "bg_card":       "#0d1b2e",
    "border":        "#1e3a5f",
    "accent_cyan":   "#00d4ff",
    "accent_green":  "#00ff88",
    "accent_orange": "#ff6b35",
    "accent_red":    "#ff2d55",
    "accent_purple": "#8b5cf6",
    "text_primary":  "#e2e8f0",
    "text_secondary":"#94a3b8",
    "text_dim":      "#475569",
}

SEVERITY_COLORS = {
    "LOW":      "#3b82f6",   # blue
    "MEDIUM":   "#f59e0b",   # yellow/amber
    "HIGH":     "#f97316",   # orange
    "CRITICAL": "#ef4444",   # red
}

SEVERITY_LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

PROTOCOL_COLORS = {
    "DNP3":    "#00d4ff",
    "Modbus":  "#00ff88",
    "IEC104":  "#8b5cf6",
    "Unknown": "#64748b",
}

# ─── Protocols ────────────────────────────────────────────────────────────────
PROTOCOLS = ["DNP3", "Modbus", "IEC104"]

# ─── Attack Types ─────────────────────────────────────────────────────────────
DNP3_ATTACKS = [
    "RESTART",
    "DISABLE_UNSOLICITED",
    "INIT_DATA",
    "STOP_APP",
    "REPLAY",
    "RECONNAISSANCE",
    "Normal",
]

MODBUS_ATTACKS = [
    "Unauthorized_Register_Write",
    "Write_Multiple_Registers",
    "Replay_Attack",
    "Flooding",
    "Scanning",
    "Invalid_Function_Code",
    "Normal",
]

IEC104_ATTACKS = [
    "Replay_Attack",
    "Flooding",
    "Sequence_Manipulation",
    "Test_Command_Abuse",
    "Unauthorized_Control",
    "Normal",
]

# ─── IPs ─────────────────────────────────────────────────────────────────────
ATTACKER_IPS = [
    "192.168.1.105", "10.0.2.33", "172.16.0.99",
    "192.168.10.44", "10.10.1.200", "192.168.50.77",
    "172.31.0.15",   "10.0.0.250",  "192.168.100.3",
]

PLC_IPS = [
    "192.168.0.10", "192.168.0.11", "192.168.0.12",
    "10.0.1.50",    "10.0.1.51",    "10.0.1.52",
    "172.16.0.20",  "172.16.0.21",
]

# ─── DNP3 ─────────────────────────────────────────────────────────────────────
DNP3_FUNCTION_CODES = {
    0:  "CONFIRM",        1:  "READ",
    2:  "WRITE",          3:  "SELECT",
    4:  "OPERATE",        5:  "DIRECT_OPERATE",
    13: "COLD_RESTART",   14: "WARM_RESTART",
    20: "ENABLE_UNSOL",   21: "DISABLE_UNSOL",
    129:"RESPONSE",       130:"UNSOLICITED",
}

DNP3_OBJECT_GROUPS = [1, 2, 10, 12, 20, 21, 30, 32, 40, 41, 50, 60, 80]

# ─── Modbus ───────────────────────────────────────────────────────────────────
MODBUS_FUNCTION_CODES = {
    1:  "Read Coils",
    2:  "Read Discrete Inputs",
    3:  "Read Holding Registers",
    4:  "Read Input Registers",
    5:  "Write Single Coil",
    6:  "Write Single Register",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    22: "Mask Write Register",
    23: "Read/Write Multiple Registers",
    43: "Read Device Identification",
}

MODBUS_EXCEPTION_CODES = {
    1: "ILLEGAL_FUNCTION",
    2: "ILLEGAL_DATA_ADDRESS",
    3: "ILLEGAL_DATA_VALUE",
    4: "SLAVE_DEVICE_FAILURE",
}

# ─── IEC104 ───────────────────────────────────────────────────────────────────
IEC104_FRAME_TYPES = ["I-Frame", "S-Frame", "U-Frame"]

IEC104_ASDU_TYPES = {
    1:   "M_SP_NA_1 (Single-point)",
    3:   "M_DP_NA_1 (Double-point)",
    9:   "M_ME_NA_1 (Meas. Normalized)",
    13:  "M_ME_NC_1 (Meas. Short Float)",
    45:  "C_SC_NA_1 (Single Command)",
    46:  "C_DC_NA_1 (Double Command)",
    48:  "C_SE_NA_1 (Set-point Norm.)",
    100: "C_IC_NA_1 (Interrogation)",
    103: "C_CS_NA_1 (Clock Sync)",
}

IEC104_COT = {
    1: "Periodic", 2: "Background", 3: "Spontaneous",
    4: "Init",     5: "Req",        6: "Act",
    7: "ActCon",   8: "Deact",      9: "DeactCon",
    10:"ActTerm",  20:"Interrogated",44:"Unknown type",
}

# ─── ICS Protocol Ports ───────────────────────────────────────────────────────
MODBUS_PORT = 502
IEC104_PORT = 2404
DNP3_PORT = 20000

# ─── Capture Configuration ────────────────────────────────────────────────────
CAPTURE_INTERFACE = "wlp0s20f3"    # Network interface for live capture
CAPTURE_ENABLED = True             # Enable live capture on startup
PCAP_MODE = True                   # Read from PCAP files instead of network interface
PCAP_DIR = os.path.join(_PROJECT_ROOT, "recive")
FLOW_TIMEOUT = 120.0               # Flow idle timeout in seconds (DNP3/IEC104)

# ─── Model & Scaler Paths ─────────────────────────────────────────────────────
MODBUS_MODEL_PATH = os.path.join(_PROJECT_ROOT, "modbus", "modbus.keras")
MODBUS_SCALER_PATH = os.path.join(_PROJECT_ROOT, "modbus", "standard_scaler.pkl")

IEC104_MODEL_PATH = os.path.join(_PROJECT_ROOT, "iec", "model.keras")
IEC104_SCALER_PATH = os.path.join(_PROJECT_ROOT, "iec", "scaler.pkl")

DNP3_MODEL_PATH = os.path.join(_PROJECT_ROOT, "dnp3", "dnp3_4.keras")
DNP3_SCALER_PATH = os.path.join(_PROJECT_ROOT, "dnp3", "dnp_scaler_4.pkl")

# Feature column names are defined in services/*_features.py
# (modbus_features.FEATURE_COLS, dnp3_features.FEATURE_COLS,
#  iec104_features.FEATURE_COLS)
