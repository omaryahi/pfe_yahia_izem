#!/usr/bin/env python3
"""
dnp3_ids.py — DNP3 Live Capture + IDS Classifier  (50-feature, 7-class)
========================================================================
Captures DNP3 traffic on a live interface, extracts flow features
with a configurable flow timeout, then classifies each completed flow.

Usage (no scaler):
    sudo python dnp3_ids.py --iface lo --model model.keras

Usage (with scaler):
    sudo python dnp3_ids.py --iface lo --model model.keras --scaler scaler.pkl

Add --debug to print all feature values and class probabilities.

═══════════════════════════════════════════════════════════════════
CHANGES vs previous 52-feature / 9-class version
═══════════════════════════════════════════════════════════════════

FEATURE CHANGES (52 → 50)
──────────────────────────
REMOVED (4 port columns dropped — model retrained without them):
  Src Port, Dst Port, source port, destination port

REMOVED (4 columns not in retrained model):
  bwdIAT_MAX, bwdIAT_MIN, ActiveMAX, TRflowBytes/sec

ADDED (6 new columns in retrained model):
  DLfwdPktLenSTD, TRfwdPktLenSTD       — forward pkt-len std dev
  DLbwdPktLenMAX                        — backward DL max pkt len
  TRbwdPktLenMAX, TRbwdPktLenMIN,
  TRbwdPktLenMEAN                       — backward TR pkt-len stats

LABEL CHANGES (9 → 7 classes)
──────────────────────────────
MERGED:  COLD_RESTART + WARM_RESTART   → RESTART
MERGED:  DNP3_ENUMERATE + DNP3_INFO    → RECONNAISSANCE

TIMEOUT CHANGE
──────────────
FLOW_TIMEOUT   raised 60 s → 180 s  (RESTART flows last up to 120 s)
ACTIVE_TIMEOUT raised 60 s → 300 s  (same reason)

OTHER BUGS PRESERVED FROM PREVIOUS VERSION
───────────────────────────────────────────
BUG 1 fix: ACTIVE_IDLE_THRESH = 0.1 s  (separate from flow timeout)
BUG 2 fix: population std (÷ n), std = -1 for n = 1

═══════════════════════════════════════════════════════════════════
BUG FIXES IN THIS VERSION
═══════════════════════════════════════════════════════════════════

FIX 1 — frameSrc / frameDst overwritten by slave packets
─────────────────────────────────────────────────────────
  BEFORE: the compute_features loop assigned frame_src/frame_dst on
          every packet, so the last packet (often a slave response)
          determined the values.  frameSrc ended up showing the
          slave's DNP3 address as the flow source.

  AFTER:  frame_src/frame_dst are latched from the FIRST packet
          whose direction == 'fwd' (i.e. the flow initiator, the
          master).  Once set they are never overwritten.

FIX 2 — DL packet-length uses raw chunk bytes instead of declared length
─────────────────────────────────────────────────────────────────────────
  BEFORE: dl_payload_len was len(payload) after CRC-stripping
          (16 bytes for a single 18-byte chunk even when the frame
          declares only 5 data bytes), causing DLfwdPktLen to be
          reported as 6 (length field value) + 10 (header) = 16
          stripped bytes, not the 5 the model expects.

  AFTER:  parse_link_layer now also exposes 'dl_declared_len'
          (= the raw 'length' byte from the DNP3 header, which
          counts data bytes after the fixed header, exactly as the
          training CSV did).  layer_sizes() for 'dl' now returns
          dl_declared_len instead of dl_payload_len.
"""

import sys
import math
import struct
import argparse
import threading
import time
import os
from collections import defaultdict
from datetime import datetime

try:
    from scapy.all import sniff, TCP, UDP, IP, Ether
except ImportError:
    import subprocess
    subprocess.run([sys.executable, "-m", "pip", "install", "scapy",
                    "--break-system-packages"], check=True)
    from scapy.all import sniff, TCP, UDP, IP, Ether

try:
    import numpy as np
except ImportError:
    import subprocess
    subprocess.run([sys.executable, "-m", "pip", "install", "numpy",
                    "--break-system-packages"], check=True)
    import numpy as np

try:
    import tensorflow as tf
except ImportError:
    import subprocess
    subprocess.run([sys.executable, "-m", "pip", "install", "tensorflow",
                    "--break-system-packages"], check=True)
    import tensorflow as tf

try:
    import joblib
except ImportError:
    import subprocess
    subprocess.run([sys.executable, "-m", "pip", "install", "scikit-learn",
                    "--break-system-packages"], check=True)
    import joblib

# ─────────────────────────────────────────────
# DNP3 Constants & Timeouts
# ─────────────────────────────────────────────
DNP3_PORT  = 20000
DNP3_START = b'\x05\x64'

# Raised from 60 s: RESTART/DISABLE_UNSOLICITED flows last ~110–120 s
FLOW_TIMEOUT   = 120.0
ACTIVE_TIMEOUT = 120.0

# BUG-1 FIX: separate constant for active/idle burst splitting
ACTIVE_IDLE_THRESH = 0.1   # 100 ms

# ─────────────────────────────────────────────
# Feature Order — 50 features
# Exact order must match the column order used when the model was trained.
# ─────────────────────────────────────────────
FEATURE_COLS = [
    'Protocol',              # 0
    'duration',              # 1
    'TotalFwdPkts',          # 2
    'TotalBwdPkts',          # 3
    'DLfwdPktLenMAX',        # 4
    'DLfwdPktLenMIN',        # 5
    'DLfwdPktLenMEAN',       # 6
    'DLfwdPktLenSTD',        # 7   ← NEW
    'TRfwdPktLenMAX',        # 8
    'TRfwdPktLenMIN',        # 9
    'TRfwdPktLenMEAN',       # 10
    'TRfwdPktLenSTD',        # 11  ← NEW
    'DLbwdPktLenMAX',        # 12  ← NEW
    'DLbwdPktLenMIN',        # 13
    'DLbwdPktLenMEAN',       # 14
    'TRbwdPktLenMAX',        # 15  ← NEW
    'TRbwdPktLenMIN',        # 16  ← NEW
    'TRbwdPktLenMEAN',       # 17  ← NEW
    'DLflowBytes/sec',       # 18
    'FlowPkts/sec',          # 19
    'FlowIAT_MEAN',          # 20
    'FlowIAT_STD',           # 21
    'FlowIAT_MAX',           # 22
    'FlowIAT_MIN',           # 23
    'fwdIAT_MEAN',           # 24
    'fwdIAT_STD',            # 25
    'fwdIAT_MAX',            # 26
    'fwdIAT_MIN',            # 27
    'bwdIAT_MEAN',           # 28
    'bwdIAT_STD',            # 29
    'fwdPkts/sec',           # 30
    'bwdPkts/sec',           # 31
    'DLpktLenMEAN',          # 32
    'DLpktLenMIN',           # 33
    'DLpktLenMAX',           # 34
    'DLpktLenSTD',           # 35
    'TRpktLenMEAN',          # 36
    'TRpktLenMIN',           # 37
    'TRpktLenMAX',           # 38
    'TRpktLenSTD',           # 39
    'ActiveMEAN',            # 40
    'IdleMEAN',              # 41
    'IdleMAX',               # 42
    'frameSrc',              # 43
    'frameDst',              # 44
    'TotPktsInFlow',         # 45
    'mostCommonREQ_FUNC_CODE',   # 46
    'mostCommonRESP_FUNC_CODE',  # 47
    'pktsFromMASTER',            # 48
    'pktsFromSLAVE',             # 49
]

# Time features produced in seconds; training CSV used microseconds.
TIME_FEATURES = [
    'duration',
    'FlowIAT_MEAN', 'FlowIAT_STD', 'FlowIAT_MAX', 'FlowIAT_MIN',
    'fwdIAT_MEAN',  'fwdIAT_STD',  'fwdIAT_MAX',  'fwdIAT_MIN',
    'bwdIAT_MEAN',  'bwdIAT_STD',
    'IdleMEAN',     'IdleMAX',
    'ActiveMEAN',
]

# ─────────────────────────────────────────────
# DNP3 Frame Parsers
# ─────────────────────────────────────────────
def parse_link_layer(data: bytes) -> dict | None:
    if len(data) < 10 or data[0:2] != DNP3_START:
        return None
    length  = data[2]
    control = data[3]
    dst     = struct.unpack_from('<H', data, 4)[0]
    src     = struct.unpack_from('<H', data, 6)[0]
    body    = data[10:]
    payload = bytearray()
    i = 0
    while i < len(body):
        chunk = body[i:i + 18]
        if len(chunk) <= 2:
            break
        payload += chunk[:-2]
        i += 18

    # FIX 2: expose the declared length from the DNP3 header.
    #
    # The DNP3 'length' byte counts everything after the two start bytes
    # and the length byte itself: that is, control(1) + dst(2) + src(2) +
    # CRC(2) + user-data bytes.  So user-data bytes = length - 5.
    # This matches what the training CSV called 'dl_payload_len' and is
    # what the model was trained on.  We keep dl_payload_len as the raw
    # CRC-stripped byte count for internal use (transport / app parsing
    # still needs it), but add dl_declared_len for feature extraction.
    declared_user_data_len = max(0, int(length) - 5)

    return {
        'length':             length,
        'control':            control,
        'dl_dst':             dst,
        'dl_src':             src,
        'dl_header_len':      10,
        'dl_payload':         bytes(payload),
        'dl_payload_len':     len(payload),       # CRC-stripped bytes (internal)
        'dl_declared_len':    declared_user_data_len,  # FIX 2: declared data bytes
    }


def parse_transport_layer(dl_payload: bytes) -> dict | None:
    if not dl_payload:
        return None
    tr_byte = dl_payload[0]
    return {
        'tr_header_len':  1,
        'tr_payload':     dl_payload[1:],
        'tr_payload_len': max(0, len(dl_payload) - 1),
        'fir': (tr_byte >> 6) & 1,
        'fin': (tr_byte >> 7) & 1,
    }


def parse_app_layer(tr_payload: bytes) -> dict | None:
    if not tr_payload or len(tr_payload) < 2:
        return None
    func_code   = tr_payload[1]
    is_response = func_code >= 0x81
    iin1 = iin2 = None
    hdr = 2
    if is_response and len(tr_payload) >= 4:
        iin1 = tr_payload[2]
        iin2 = tr_payload[3]
        hdr  = 4
    return {
        'func_code':       func_code,
        'is_response':     is_response,
        'iin1':            iin1,
        'iin2':            iin2,
        'app_header_len':  hdr,
        'app_payload_len': max(0, len(tr_payload) - hdr),
    }


def extract_dnp3_frames(tcp_payload: bytes) -> list[dict]:
    frames = []
    data   = tcp_payload
    while len(data) >= 10:
        idx = data.find(DNP3_START)
        if idx == -1:
            break
        data = data[idx:]
        if len(data) < 10:
            break
        expected_len = max(data[2] + 5, 10)
        if len(data) < expected_len:
            break
        ll = parse_link_layer(data)
        if ll is None:
            data = data[2:]
            continue
        tr  = parse_transport_layer(ll['dl_payload'])
        app = parse_app_layer(tr['tr_payload']) if tr else None
        frame = dict(ll)
        if tr:
            frame.update({k: v for k, v in tr.items() if k != 'dl_payload'})
        if app:
            frame.update(app)
        frames.append(frame)
        data = data[expected_len:]
    return frames

# ─────────────────────────────────────────────
# Statistics Helpers
# ─────────────────────────────────────────────
def is_master(control: int) -> bool:
    return bool(control & 0x80)


def stats(values: list) -> tuple:
    """
    Returns (max, min, mean, std) using POPULATION std (÷ n).
    n == 0 → (0, 0, 0, 0)
    n == 1 → (v, v, v, -1)   matches CSV convention
    """
    if not values:
        return 0, 0, 0, 0
    n    = len(values)
    vmax = max(values)
    vmin = min(values)
    mean = sum(values) / n
    if n == 1:
        return vmax, vmin, mean, -1
    std = math.sqrt(sum((x - mean) ** 2 for x in values) / n)
    return vmax, vmin, mean, std


def most_common(lst: list):
    return max(set(lst), key=lst.count) if lst else 0


def active_idle_stats(times: list, threshold: float = ACTIVE_IDLE_THRESH):
    """Split packet time-series into active bursts and idle gaps."""
    active, idle = [], []
    if len(times) < 2:
        return active, idle
    seg_start = seg_end = times[0]
    for i in range(1, len(times)):
        gap = times[i] - times[i - 1]
        if gap > threshold:
            active.append(seg_end - seg_start)
            idle.append(gap)
            seg_start = times[i]
        seg_end = times[i]
    active.append(seg_end - seg_start)
    return active, idle

# ─────────────────────────────────────────────
# Per-flow Feature Computation
# ─────────────────────────────────────────────
def compute_features(flow_key: tuple, records: list) -> dict:
    src_ip, dst_ip, src_port, dst_port, proto = flow_key

    fwd = [(t, es, ed, f) for t, d, es, ed, f in records if d == 'fwd']
    bwd = [(t, es, ed, f) for t, d, es, ed, f in records if d == 'bwd']

    all_times = sorted(t for t, *_ in records)
    fwd_times = sorted(t for t, *_ in fwd)
    bwd_times = sorted(t for t, *_ in bwd)
    duration  = (all_times[-1] - all_times[0]) if len(all_times) > 1 else 0

    def iat_list(ts):
        return [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]

    all_iat = iat_list(all_times)
    fwd_iat = iat_list(fwd_times)
    bwd_iat = iat_list(bwd_times)

    def layer_sizes(pkt_list, layer):
        # FIX 2: for the 'dl' layer use dl_declared_len (the 'length' field
        # from the DNP3 header minus the fixed 5-byte overhead) instead of
        # dl_payload_len (CRC-stripped raw bytes).  This matches the value
        # the training CSV recorded for each packet's DL size.
        key = {
            'dl':  'dl_declared_len',   # FIX 2: was 'dl_payload_len'
            'tr':  'tr_payload_len',
            'app': 'app_payload_len',
        }[layer]
        return [f[key] for _, _, _, f in pkt_list if f and key in f]

    fd = layer_sizes(fwd, 'dl');  bd = layer_sizes(bwd, 'dl')
    ft = layer_sizes(fwd, 'tr');  bt = layer_sizes(bwd, 'tr')
    ad = fd + bd
    at_ = ft + bt

    master_pkts = slave_pkts = 0
    req_funcs   = []
    resp_funcs  = []

    # FIX 1: latch frame_src/frame_dst from the FIRST forward packet only.
    #
    # Before this fix the loop unconditionally overwrote frame_src/frame_dst
    # on every iteration, so the LAST packet (often a slave response) set the
    # values.  Now we record the addresses from the first fwd packet we
    # encounter that has dl_src/dl_dst, and then never touch them again.
    frame_src = frame_dst = 0
    frame_addr_latched = False

    for _, d, _, _, f in records:
        if f is None:
            continue

        ctrl = f.get('control', 0)
        if is_master(ctrl):
            master_pkts += 1
        else:
            slave_pkts  += 1

        fc = f.get('func_code')
        if fc is not None:
            (resp_funcs if f.get('is_response', False) else req_funcs).append(fc)

        # FIX 1: only latch addresses from the first fwd packet.
        if not frame_addr_latched and d == 'fwd' and 'dl_src' in f:
            frame_src = int(f['dl_src'])
            frame_dst = int(f['dl_dst'])
            frame_addr_latched = True

    # Fallback: if there were no fwd packets with addresses, use the first
    # bwd packet (better than leaving 0/0 or using the last slave packet).
    if not frame_addr_latched:
        for _, d, _, _, f in records:
            if f and 'dl_src' in f:
                frame_src = int(f['dl_src'])
                frame_dst = int(f['dl_dst'])
                break

    # Combined (fwd+bwd) DL and TR stats
    dlA = stats(ad)
    trA = stats(at_)

    # Forward-only DL and TR stats  (index 3 = STD — NEW in 50-feature model)
    dlF = stats(fd)
    trF = stats(ft)

    # Backward-only DL and TR stats (NEW: need TR bwd + DL bwd MAX)
    dlB = stats(bd)
    trB = stats(bt)   # ← NEW: TR backward packet lengths

    # IAT stats
    ia  = stats(all_iat)
    fia = stats(fwd_iat)
    bia = stats(bwd_iat)

    # Active / idle stats
    act, idl = active_idle_stats(all_times, threshold=ACTIVE_IDLE_THRESH)
    acS = stats(act)
    idS = stats(idl)

    nf    = len(fwd)
    nb    = len(bwd)
    total = nf + nb

    def bps(s):
        return s / duration if duration > 0 else 0

    return {
        # ── protocol & duration ───────────────────────────────────────────
        'Protocol':  proto,
        'duration':  duration,

        # ── packet counts ─────────────────────────────────────────────────
        'TotalFwdPkts': nf,
        'TotalBwdPkts': nb,

        # ── forward DL & TR pkt len stats ────────────────────────────────
        'DLfwdPktLenMAX':  dlF[0],
        'DLfwdPktLenMIN':  dlF[1],
        'DLfwdPktLenMEAN': dlF[2],
        'DLfwdPktLenSTD':  dlF[3],   # NEW

        'TRfwdPktLenMAX':  trF[0],
        'TRfwdPktLenMIN':  trF[1],
        'TRfwdPktLenMEAN': trF[2],
        'TRfwdPktLenSTD':  trF[3],   # NEW

        # ── backward DL & TR pkt len stats ───────────────────────────────
        'DLbwdPktLenMAX':  dlB[0],   # NEW
        'DLbwdPktLenMIN':  dlB[1],
        'DLbwdPktLenMEAN': dlB[2],

        'TRbwdPktLenMAX':  trB[0],   # NEW
        'TRbwdPktLenMIN':  trB[1],   # NEW
        'TRbwdPktLenMEAN': trB[2],   # NEW

        # ── throughput ────────────────────────────────────────────────────
        'DLflowBytes/sec': bps(sum(ad)),
        # TRflowBytes/sec REMOVED — not in retrained model
        'FlowPkts/sec':    bps(total),
        'fwdPkts/sec':     bps(nf),
        'bwdPkts/sec':     bps(nb),

        # ── flow IAT ─────────────────────────────────────────────────────
        'FlowIAT_MEAN': ia[2],  'FlowIAT_STD': ia[3],
        'FlowIAT_MAX':  ia[0],  'FlowIAT_MIN': ia[1],

        # ── forward IAT ───────────────────────────────────────────────────
        'fwdIAT_MEAN': fia[2], 'fwdIAT_STD': fia[3],
        'fwdIAT_MAX':  fia[0], 'fwdIAT_MIN': fia[1],

        # ── backward IAT (MEAN + STD only — MAX/MIN removed) ─────────────
        'bwdIAT_MEAN': bia[2], 'bwdIAT_STD': bia[3],
        # bwdIAT_MAX, bwdIAT_MIN REMOVED — not in retrained model

        # ── combined DL & TR pkt len stats ───────────────────────────────
        'DLpktLenMEAN': dlA[2], 'DLpktLenMIN': dlA[1],
        'DLpktLenMAX':  dlA[0], 'DLpktLenSTD': dlA[3],

        'TRpktLenMEAN': trA[2], 'TRpktLenMIN': trA[1],
        'TRpktLenMAX':  trA[0], 'TRpktLenSTD': trA[3],

        # ── active / idle ─────────────────────────────────────────────────
        'ActiveMEAN': acS[2],
        # ActiveMAX REMOVED — not in retrained model
        'IdleMEAN':   idS[2],
        'IdleMAX':    idS[0],

        # ── DNP3 address / totals ─────────────────────────────────────────
        'frameSrc':      frame_src,
        'frameDst':      frame_dst,
        'TotPktsInFlow': total,

        # ── DNP3 protocol features ────────────────────────────────────────
        'mostCommonREQ_FUNC_CODE':  most_common(req_funcs),
        'mostCommonRESP_FUNC_CODE': most_common(resp_funcs),
        'pktsFromMASTER': master_pkts,
        'pktsFromSLAVE':  slave_pkts,
    }

# ─────────────────────────────────────────────
# Feature Vector Builder
# ─────────────────────────────────────────────
def build_input(features: dict, scaler=None) -> np.ndarray:
    """
    1. Convert time features: seconds → microseconds (training CSV used µs).
    2. Assemble ordered 50-feature vector.
    3. Apply scaler if provided.
    """
    feat = dict(features)
    for col in TIME_FEATURES:
        if col in feat:
            feat[col] = feat[col] * 1_000_000

    row = []
    for col in FEATURE_COLS:
        val = feat.get(col, 0.0)
        if val is None or (isinstance(val, float) and (math.isnan(val) or math.isinf(val))):
            val = 0.0
        row.append(float(val))

    X = np.array(row, dtype=np.float32).reshape(1, -1)
    if scaler is not None:
        X = scaler.transform(X)
    return X

# ─────────────────────────────────────────────
# IDS Classifier
# ─────────────────────────────────────────────
class IDSClassifier:
    def __init__(self, model_path: str, scaler_path: str | None = None):
        print(f"[+] Loading model : {model_path}")
        self.model = tf.keras.models.load_model(model_path, compile=False)

        self.scaler = None
        if scaler_path:
            print(f"[+] Loading scaler: {scaler_path}")
            self.scaler = joblib.load(scaler_path)
            print(f"[+] Scaler        : ENABLED (applied after seconds→µs)")
        else:
            print(f"[+] Scaler        : DISABLED — raw features (µs for time cols)")

        # 7 classes — merged COLD/WARM → RESTART, ENUMERATE/INFO → RECONNAISSANCE
        self.labels = [
            "DISABLE_UNSOLICITED",
            "INIT_DATA",
            "NORMAL",
            "RECONNAISSANCE",
            "REPLAY",
            "RESTART",
            "STOP_APP",
        ]
        print(f"[+] Model input   : {self.model.input_shape}  (50 features)")
        print(f"[+] Model output  : {self.model.output_shape}  (7 classes)")
        print(f"[+] Classes       : {self.labels}")
        print(f"[+] ACTIVE_IDLE_THRESH : {ACTIVE_IDLE_THRESH} s")

    def classify(self, features: dict, debug: bool = False) -> tuple[str, float]:
        X    = build_input(features, self.scaler)
        pred = self.model.predict(X, verbose=0)[0]

        if debug:
            label_str = "SCALED" if self.scaler else "RAW (µs)"
            print(f"\n  ── FEATURE VALUES ({label_str}) ──")
            for col, v in zip(FEATURE_COLS, X[0]):
                flag = "  *** EXTREME ***" if self.scaler and abs(v) > 5 else ""
                print(f"    {col:<35} = {v}{flag}")
            print("\n  ── MODEL OUTPUT (class probabilities) ──")
            for lbl, p in zip(self.labels, pred):
                bar = "█" * int(p * 40)
                print(f"    {lbl:<25} {p*100:6.2f}%  {bar}")

        if len(pred) == 1:
            confidence = float(pred[0])
            label      = self.labels[1] if confidence >= 0.5 else self.labels[0]
            confidence = confidence if confidence >= 0.5 else 1 - confidence
        else:
            idx        = int(np.argmax(pred))
            label      = self.labels[idx] if idx < len(self.labels) else f"CLASS_{idx}"
            confidence = float(pred[idx])

        return label, confidence

# ─────────────────────────────────────────────
# Live Capture Engine
# ─────────────────────────────────────────────
class LiveCapture:
    def __init__(self, iface: str, classifier: IDSClassifier, debug: bool = False):
        self.iface      = iface
        self.classifier = classifier
        self.debug      = debug
        self.lock       = threading.Lock()

        self.flows:          dict[int, list]    = defaultdict(list)
        self.active_flow:    dict[tuple, int]   = {}
        self.flow_last_seen: dict[tuple, float] = {}
        self.flow_start:     dict[tuple, float] = {}
        self.flow_keys:      dict[int, tuple]   = {}
        self.counter = 0

        # Loopback dedup: Linux captures each loopback packet twice (TX + RX)
        self._dedup_cache:  dict[tuple, float] = {}
        self._dedup_window  = 0.002   # 2 ms
        self._dedup_counter = 0

        print(f"[+] Interface          : {iface}")
        print(f"[+] Flow timeout       : {FLOW_TIMEOUT} s  (raised for 120 s attacks)")
        print(f"[+] Active timeout     : {ACTIVE_TIMEOUT} s")
        print(f"[+] Active/idle thresh : {ACTIVE_IDLE_THRESH} s")
        print("-" * 60)

    def _new_flow(self, key: tuple, ts: float):
        self.active_flow[key]        = self.counter
        self.flow_keys[self.counter] = key
        self.flow_last_seen[key]     = ts
        self.flow_start[key]         = ts
        self.counter += 1

    def _expire_flow(self, five_tuple: tuple):
        fid = self.active_flow.pop(five_tuple, None)
        self.flow_last_seen.pop(five_tuple, None)
        self.flow_start.pop(five_tuple, None)
        if fid is None:
            return
        records  = self.flows.pop(fid, [])
        flow_key = self.flow_keys.pop(fid, five_tuple)
        if not records:
            return

        features = compute_features(flow_key, records)
        label, conf = self.classifier.classify(features, debug=self.debug)

        ts_str   = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        src_ip, dst_ip, sp, dp, proto = flow_key
        is_attack = label != 'NORMAL'
        alert = "⚠  ATTACK" if is_attack else "✔  NORMAL"
        sep   = "=" * 60 if is_attack else "-" * 60
        print(sep)
        print(f"  [{ts_str}]  {alert}")
        print(f"  Flow     : {src_ip}:{sp}  ↔  {dst_ip}:{dp}  (proto={proto})")
        print(f"  Packets  : fwd={features['TotalFwdPkts']}  bwd={features['TotalBwdPkts']}"
              f"  total={features['TotPktsInFlow']}")
        print(f"  Duration : {features['duration']:.3f} s")
        print(f"  DNP3 src : {features['frameSrc']}  dst : {features['frameDst']}")
        print(f"  Active   : mean={features['ActiveMEAN']*1e6:.0f} µs")
        print(f"  Idle     : mean={features['IdleMEAN']*1e6:.0f} µs"
              f"  max={features['IdleMAX']*1e6:.0f} µs")
        print(f"  REQ func : {features['mostCommonREQ_FUNC_CODE']}"
              f"  RESP func : {features['mostCommonRESP_FUNC_CODE']}")
        print(f"  Label    : {label}  ({conf*100:.2f}% confidence)")
        print(sep)

    def _extract_inner(self, pkt):
        if not pkt.haslayer(IP):
            return None
        ip  = pkt[IP]
        sp  = dp = 0
        payload = b''
        if pkt.haslayer(TCP):
            sp      = pkt[TCP].sport
            dp      = pkt[TCP].dport
            payload = bytes(pkt[TCP].payload)
        elif pkt.haslayer(UDP):
            sp      = pkt[UDP].sport
            dp      = pkt[UDP].dport
            payload = bytes(pkt[UDP].payload)
        eth_src = pkt[Ether].src if pkt.haslayer(Ether) else ''
        eth_dst = pkt[Ether].dst if pkt.haslayer(Ether) else ''
        return ip.src, ip.dst, sp, dp, ip.proto, payload, eth_src, eth_dst

    def packet_handler(self, pkt):
        ts    = float(pkt.time)
        inner = self._extract_inner(pkt)
        if inner is None:
            return
        src_ip, dst_ip, src_port, dst_port, proto, payload, eth_src, eth_dst = inner

        if src_port != DNP3_PORT and dst_port != DNP3_PORT:
            return

        sig  = (src_port, dst_port, payload[:20])
        prev = self._dedup_cache.get(sig)
        if prev is not None and (ts - prev) < self._dedup_window:
            return
        self._dedup_cache[sig] = ts

        self._dedup_counter += 1
        if self._dedup_counter >= 500:
            self._dedup_counter = 0
            cutoff = ts - self._dedup_window * 10
            self._dedup_cache = {k: v for k, v in self._dedup_cache.items()
                                 if v >= cutoff}

        frames = extract_dnp3_frames(payload) if payload else []
        if not frames:
            return

        fwd_key = (src_ip, dst_ip, src_port, dst_port, proto)
        bwd_key = (dst_ip, src_ip, dst_port, src_port, proto)

        with self.lock:
            if fwd_key in self.active_flow:
                flow_key, direction = fwd_key, 'fwd'
            elif bwd_key in self.active_flow:
                flow_key, direction = bwd_key, 'bwd'
            else:
                flow_key, direction = fwd_key, 'fwd'
                self._new_flow(flow_key, ts)

            last  = self.flow_last_seen.get(flow_key, ts)
            start = self.flow_start.get(flow_key, ts)

            if (ts - last) > FLOW_TIMEOUT:
                self._expire_flow(flow_key)
                self._new_flow(fwd_key, ts)
                flow_key, direction = fwd_key, 'fwd'
            elif (ts - start) > ACTIVE_TIMEOUT:
                self._expire_flow(flow_key)
                self._new_flow(fwd_key, ts)
                flow_key, direction = fwd_key, 'fwd'

            self.flow_last_seen[flow_key] = ts
            fid = self.active_flow[flow_key]
            for frame in frames:
                self.flows[fid].append((ts, direction, eth_src, eth_dst, frame))

    def _timeout_watcher(self):
        while True:
            time.sleep(10)
            now = time.time()
            with self.lock:
                to_expire = [
                    k for k, last in list(self.flow_last_seen.items())
                    if (now - last) > FLOW_TIMEOUT
                ]
                for k in to_expire:
                    self._expire_flow(k)

    def run(self):
        t = threading.Thread(target=self._timeout_watcher, daemon=True)
        t.start()
        print(f"[+] Sniffing on {self.iface} (port {DNP3_PORT}) — Ctrl+C to stop\n")
        try:
            sniff(
                iface=self.iface,
                filter=f"tcp port {DNP3_PORT} or udp port {DNP3_PORT}",
                prn=self.packet_handler,
                store=False,
            )
        except KeyboardInterrupt:
            print("\n[!] Stopping — flushing remaining flows ...")
            with self.lock:
                for k in list(self.active_flow.keys()):
                    self._expire_flow(k)
            print("[+] Done.")

# ─────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(
        description="DNP3 Live IDS — 50-feature, 7-class retrained model"
    )
    p.add_argument('--iface',  default='lo',   help='Network interface (default: lo)')
    p.add_argument('--model',  required=True,  help='Path to .keras model file')
    p.add_argument('--scaler', default=None,   help='Path to scaler .pkl (optional)')
    p.add_argument('--idle-thresh', type=float, default=ACTIVE_IDLE_THRESH,
                   help=f'Active/idle threshold in seconds (default: {ACTIVE_IDLE_THRESH})')
    p.add_argument('--debug',  action='store_true',
                   help='Print all feature values and class probabilities per flow')
    return p.parse_args()


if __name__ == '__main__':
    args = parse_args()

    if args.idle_thresh != ACTIVE_IDLE_THRESH:
        ACTIVE_IDLE_THRESH = args.idle_thresh
        print(f"[+] Active/idle threshold overridden: {ACTIVE_IDLE_THRESH} s")

    if not os.path.exists(args.model):
        print(f"[!] Model not found: {args.model}")
        sys.exit(1)
    if args.scaler and not os.path.exists(args.scaler):
        print(f"[!] Scaler not found: {args.scaler}")
        sys.exit(1)

    classifier = IDSClassifier(args.model, scaler_path=args.scaler)
    capture    = LiveCapture(args.iface, classifier, debug=args.debug)
    capture.run()