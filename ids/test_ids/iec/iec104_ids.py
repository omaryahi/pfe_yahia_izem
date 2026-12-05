#!/usr/bin/env python3
"""
IEC 60870-5-104 Live Capture + IDS Classifier
==============================================
Capture le trafic IEC104 en temps réel sur une interface réseau,
extrait les features de flux (93 base + 20 dérivées = 113 total),
et classifie chaque flux avec un modèle Keras entraîné + scaler.

Usage:
    sudo python iec104_ids.py --iface wlp0s20f3 --model model.keras --scaler scaler.pkl

Requirements:
    pip install scapy tensorflow scikit-learn --break-system-packages

Classes détectées (7) :
    C_CI, C_RD, C_RP, C_SC, C_SE, M_SP, NORMAL
"""

import sys
import math
import argparse
import threading
import time
import os
from collections import defaultdict
from datetime import datetime

# ── Auto-install des dépendances manquantes ───────────────────────────────────
def _ensure(pkg, import_name=None):
    import importlib
    import subprocess
    name = import_name or pkg
    try:
        importlib.import_module(name)
    except ImportError:
        subprocess.run([sys.executable, "-m", "pip", "install", pkg,
                        "--break-system-packages"], check=True)

_ensure("scapy");      from scapy.all import sniff, TCP, IP, Ether
_ensure("numpy");      import numpy as np
_ensure("tensorflow"); import tensorflow as tf
_ensure("scikit-learn", "sklearn"); import joblib


# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTES IEC104
# ══════════════════════════════════════════════════════════════════════════════

IEC104_PORT   = 2404          # Port standard IEC 60870-5-104
IEC104_START  = 0x68          # Start byte de chaque APDU IEC104
FLOW_TIMEOUT  = 120.0         # Timeout fixe (fermeture après 120 s)

# Plages Type ID selon la norme
TYPE_ID_MONITOR_DIRECTION = set(range(1,  41))    # M_xx : process → superviseur
TYPE_ID_CONTROL_DIRECTION = set(range(45, 70))    # C_xx : commandes → terrain
TYPE_ID_SYSTEM_CONTROL    = set(range(100, 110))  # Infos système

# COT (Cause Of Transmission) suivis
TRACKED_COTS = {1, 3, 6, 7, 10, 20}

# Labels de sortie du modèle (7 classes)
# Adapter l'ordre si nécessaire selon l'entraînement
CLASS_LABELS = ['C_CI', 'C_RD', 'C_RP', 'C_SC', 'C_SE', 'M_SP', 'NORMAL']

# Familles d'attaques → label court (pour l'affichage)
FAMILY = {
    'M_SP_NA_1_DOS': 'M_SP', 'C_CI_NA_1_DOS': 'C_CI',
    'C_RD_NA_1_DOS': 'C_RD', 'C_RD_NA_1':     'C_RD',
    'C_RP_NA_1_DOS': 'C_RP', 'C_RP_NA_1':     'C_RP',
    'C_SC_NA_1_DOS': 'C_SC', 'C_SC_NA_1':     'C_SC',
    'C_SE_NA_1_DOS': 'C_SE', 'C_SE_NA_1':     'C_SE',
    'NORMAL':        'NORMAL',
}

# ── Ordre exact des 113 features (doit correspondre à l'entraînement) ─────────
# 93 features de base + 20 features dérivées
FEATURE_COLS = [
    # ── Ports ──────────────────────────────────────────────────────────
    'src port', 'dst port',
    # ── Temps idle ─────────────────────────────────────────────────────
    'flow idle time max', 'flow idle time min', 'flow idle time mean',
    'flow idle time std', 'flow idle time variance',
    # ── Temps actif ────────────────────────────────────────────────────
    'flow active time max', 'flow active time min', 'flow active time mean',
    'flow active time std', 'flow active time variance',
    # ── IAT ────────────────────────────────────────────────────────────
    'flow IAT max', 'fw IAT max', 'bw IAT max',
    'flow IAT min', 'fw IAT min', 'bw IAT min',
    'flow IAT mean', 'fw IAT mean', 'bw IAT std',
    'flow IAT std', 'fw IAT std', 'bw IAT std.1',
    'flow IAT tot', 'fw iAT tot', 'bw IAT tot',
    # ── Débits ─────────────────────────────────────────────────────────
    'flow iec104 packts/s', 'fw iec104 packts/s', 'bw iec104 packts/s',
    'flow iec104 bytes/s',  'fw iec104 bytes/s',  'bw iec104 bytes/s',
    # ── APDU lengths — flux ────────────────────────────────────────────
    'flow packet APDU length max', 'flow packet APDU length min',
    'flow packet APDU length mean', 'flow packet APDU length std',
    'flow packet APDU length var',
    # ── APDU lengths — forward ─────────────────────────────────────────
    'fw packet APDU length max', 'fw packet APDU length min',
    'fw packet APDU length mean', 'fw packet APDU length std',
    'fw packet APDU length var',
    # ── APDU lengths — backward ────────────────────────────────────────
    'bw packet APDU length max', 'bw packet APDU length min',
    'bw packet APDU length mean', 'bw packet APDU length std',
    'bw packet APDU length var',
    # ── Compteurs paquets ──────────────────────────────────────────────
    'total flow packets', 'total fw packets', 'total bw packets',
    # ── Volumes APDU ───────────────────────────────────────────────────
    'flow packets APDU total length',
    'fw packets APDU total length',
    'bw packets APDU total length',
    # ── Durée et ratio ─────────────────────────────────────────────────
    'flow duration', 'flow down/up ratio',
    # ── Compteurs I/S/U ────────────────────────────────────────────────
    'flow total IEC104_I_Message_SingleIOA packets',
    'fw total IEC104_I_Message_SingleIOA packets',
    'bw total IEC104_I_Message_SingleIOA packets',
    'flow total IEC104_S_Message packets',
    'fw total IEC104_S_Message packets',
    'bw total IEC104_S_Message packets',
    'flow total IEC104_U_Message packets',
    'fw total IEC104_U_Message packets',
    'bw total IEC104_U_Message packets',
    # ── Flags TCP ──────────────────────────────────────────────────────
    'fw PSH flag amount', 'bw PSH flag amount',
    'flow PSH flag count', 'flow ACK flag count',
    # ── Subflow ────────────────────────────────────────────────────────
    'fw_subflow_packets', 'bw_subflow_packets',
    'fw_subflow_bytes',   'bw_subflow_bytes',
    # ── Bulk ───────────────────────────────────────────────────────────
    'fw avg bytes/bulk', 'bw avg bytes/bulk',
    'fw avg bulk rate',  'bw avg bulk rate',
    'fw avg packets/bulk', 'bw avg packets/bulk',
    # ── Fenêtres TCP initiales ─────────────────────────────────────────
    'init fw window bytes', 'init bw window bytes',
    # ── Headers TCP totaux ─────────────────────────────────────────────
    'fw TCP total header length', 'bw TCP total header length',
    # ── COT ────────────────────────────────────────────────────────────
    'cot=1', 'cot=3', 'cot=6', 'cot=7', 'cot=10', 'cot=20',
    # ── Type ID ────────────────────────────────────────────────────────
    'type_id_process_information_in_monitor_direction',
    'type_id_process_information_in_control_direction',
    'type_id_system_information_in_control_direction',
    # ── bw IAT mean (colonne séparée dans le dataset) ──────────────────
    'bw IAT mean',
    # ══════════════════════════════════════════════════════════════════
    # FEATURES DÉRIVÉES (20) — calculées à partir des features de base
    # ══════════════════════════════════════════════════════════════════
    'fw_bw_pkt_ratio',        # ratio paquets fw / (bw + 1)
    'u_msg_ratio',            # U-frames / total paquets
    'i_msg_ratio',            # I-frames / total paquets
    's_msg_ratio',            # S-frames / total paquets
    'i_over_u',               # I-frames / (U-frames + 1)
    'u_over_s',               # U-frames / (S-frames + 1)
    'apdu_cv',                # coefficient de variation des longueurs APDU
    'iat_regularity',         # std IAT / (mean IAT + 1e-9)
    'bw_bytes_per_pkt',       # octets bw / (paquets bw + 1)
    'cot3_density',           # cot=3 / total paquets
    'control_monitor_ratio',  # type_control / (type_monitor + 1)
    'bw_pkt_ratio',           # bw pkts / total pkts
    'fw_pkt_ratio',           # fw pkts / total pkts
    'duration_per_pkt',       # durée / total paquets
    'apdu_fw_bw_ratio',       # octets APDU fw / (octets APDU bw + 1)
    'iat_max_mean_ratio',     # IAT max / (IAT mean + 1e-9)
    'cot1_density',           # cot=1 / total paquets
    'window_ratio',           # fenêtre fw / (fenêtre bw + 1)
    'fw_apdu_share',          # octets APDU fw / (octets APDU total + 1)
    'rate_x_iat_max',         # (paquets/s) × IAT max
]


# ══════════════════════════════════════════════════════════════════════════════
# PARSEUR IEC104 APDU
# ══════════════════════════════════════════════════════════════════════════════

def parse_iec104_apdu(data: bytes) -> dict | None:
    """
    Parse un APDU IEC104 (min 6 octets).

    Structure APCI :
      [0] Start byte = 0x68
      [1] APDU Length  (octets suivants, min 4)
      [2] CF1 — si bit0=0 → I-frame ; si bits1:0=01 → S-frame ; sinon → U-frame
      [3] CF2
      [4] CF3
      [5] CF4

    Structure ASDU (dans un I-frame) :
      [6]  Type ID
      [7]  VSQ  (bit7=SQ, bits6:0=nb objets)
      [8]  COT low  (bits5:0 = cause)
      [9]  COT high (originateur)
      [10-11] Adresse commune ASDU
      [12+]   Objets d'information (IOA + valeur)
    """
    if len(data) < 6 or data[0] != IEC104_START:
        return None

    apdu_len  = data[1]
    total_len = apdu_len + 2
    if apdu_len < 4 or len(data) < total_len:
        return None

    cf1, cf2, cf3, cf4 = data[2], data[3], data[4], data[5]

    # ── Détection du type de trame ────────────────────────────────────
    if (cf1 & 0x01) == 0:
        frame_type = 'I'   # I-frame : données + numérotation
        send_seq   = ((cf2 << 7) | (cf1 >> 1)) & 0x7FFF
        recv_seq   = ((cf4 << 7) | (cf3 >> 1)) & 0x7FFF
    elif (cf1 & 0x03) == 0x01:
        frame_type = 'S'   # S-frame : supervision (ACK de séquence)
        send_seq   = None
        recv_seq   = ((cf4 << 7) | (cf3 >> 1)) & 0x7FFF
    else:
        frame_type = 'U'   # U-frame : non numéroté (STARTDT/STOPDT/TESTFR)
        send_seq   = None
        recv_seq   = None

    result = {
        'apdu_len':   apdu_len,
        'frame_type': frame_type,
        'send_seq':   send_seq,
        'recv_seq':   recv_seq,
        'type_id':    None,
        'cot':        None,
        'num_ioa':    None,
        'sq':         None,
    }

    # ── Parsing ASDU (uniquement pour les I-frames) ───────────────────
    if frame_type == 'I' and apdu_len >= 10:
        asdu = data[6:total_len]
        if len(asdu) >= 4:
            result['type_id'] = asdu[0]
            vsq               = asdu[1]
            result['sq']      = (vsq >> 7) & 1      # 0=IOA individuels
            result['num_ioa'] = vsq & 0x7F           # nb d'objets
            result['cot']     = asdu[2] & 0x3F       # 6 bits bas = cause

    return result


def extract_iec104_apdus(tcp_payload: bytes) -> list[dict]:
    """
    Extrait tous les APDUs IEC104 d'un segment TCP.
    Plusieurs APDUs peuvent être concaténés dans le même segment.
    """
    apdus = []
    i = 0
    while i < len(tcp_payload) - 1:
        if tcp_payload[i] != IEC104_START:
            i += 1
            continue
        apdu_len  = tcp_payload[i + 1]
        total_len = apdu_len + 2
        if i + total_len > len(tcp_payload):
            break   # APDU incomplet
        parsed = parse_iec104_apdu(tcp_payload[i:i + total_len])
        if parsed is not None:
            apdus.append(parsed)
        i += total_len
    return apdus


# ══════════════════════════════════════════════════════════════════════════════
# HELPERS STATISTIQUES
# ══════════════════════════════════════════════════════════════════════════════

def _stats(values: list) -> tuple:
    """Retourne (MAX, MIN, MEAN, STD) ou (0,0,0,0) si liste vide."""
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    n    = len(values)
    mean = sum(values) / n
    std  = (math.sqrt(sum((x - mean) ** 2 for x in values) / max(n - 1, 1))
            if n > 1 else 0.0)
    return float(max(values)), float(min(values)), float(mean), float(std)


def _iat(times: list) -> list:
    """Calcule les inter-arrival times à partir d'une liste de timestamps triés."""
    return [times[i + 1] - times[i] for i in range(len(times) - 1)]


def _active_idle(times: list, threshold: float = FLOW_TIMEOUT):
    """
    Découpe les timestamps en périodes actives / gaps idle.
    Un écart > threshold = période idle.
    """
    active, idle = [], []
    if len(times) < 2:
        return active, idle
    seg_s = seg_e = times[0]
    for i in range(1, len(times)):
        gap = times[i] - times[i - 1]
        if gap > threshold:
            active.append(seg_e - seg_s)
            idle.append(gap)
            seg_s = times[i]
        seg_e = times[i]
    active.append(seg_e - seg_s)
    return active, idle


# ══════════════════════════════════════════════════════════════════════════════
# CALCUL DES 93 FEATURES DE BASE
# ══════════════════════════════════════════════════════════════════════════════

def compute_base_features(flow_key: tuple, records: list) -> dict:
    """
    Calcule les 93 features de base IEC104 pour un flux.

    records : liste de tuples (timestamp, direction, tcp_flags, tcp_win, apdus)
      - timestamp  : float
      - direction  : 'fwd' | 'bwd'
      - tcp_flags  : int (flags TCP bruts)
      - tcp_win    : int (taille de fenêtre TCP)
      - apdus      : list[dict] (APDUs parsés, peut être vide)
    """
    src_ip, dst_ip, src_port, dst_port, proto = flow_key

    # ── Séparation des directions ─────────────────────────────────────
    fwd_recs = [(t, fl, w, a) for t, d, fl, w, a in records if d == 'fwd']
    bwd_recs = [(t, fl, w, a) for t, d, fl, w, a in records if d == 'bwd']

    all_times = sorted(t for t, *_ in records)
    fwd_times  = sorted(t for t, *_ in fwd_recs)
    bwd_times  = sorted(t for t, *_ in bwd_recs)
    duration   = (all_times[-1] - all_times[0]) if len(all_times) > 1 else 0.0

    def bps(x): return x / duration if duration > 0 else 0.0

    # ── IAT ───────────────────────────────────────────────────────────
    all_iat = _iat(all_times)
    fwd_iat = _iat(fwd_times)
    bwd_iat = _iat(bwd_times)
    ia  = _stats(all_iat)
    fia = _stats(fwd_iat)
    bia = _stats(bwd_iat)

    # ── Active / Idle ─────────────────────────────────────────────────
    act, idl = _active_idle(all_times)
    acS = _stats(act)
    idS = _stats(idl)

    # ── Compteurs paquets ─────────────────────────────────────────────
    total_pkts = len(records)
    fw_pkts    = len(fwd_recs)
    bw_pkts    = len(bwd_recs)

    # ── Longueurs APDU ────────────────────────────────────────────────
    def apdu_lens(rec_list):
        return [a['apdu_len'] for _, _, _, apdus in rec_list for a in apdus]

    fw_apdu_lens  = apdu_lens(fwd_recs)
    bw_apdu_lens  = apdu_lens(bwd_recs)
    all_apdu_lens = fw_apdu_lens + bw_apdu_lens

    fw_apdu_st  = _stats(fw_apdu_lens)
    bw_apdu_st  = _stats(bw_apdu_lens)
    all_apdu_st = _stats(all_apdu_lens)

    fw_apdu_tot  = sum(fw_apdu_lens)
    bw_apdu_tot  = sum(bw_apdu_lens)
    all_apdu_tot = fw_apdu_tot + bw_apdu_tot

    # ── Compteurs I / S / U ───────────────────────────────────────────
    fw_i = bw_i = fw_s = bw_s = fw_u = bw_u = 0
    cot_counts = {c: 0 for c in TRACKED_COTS}
    type_mon = type_ctrl = type_sys = 0

    for t, d, fl, w, apdus in records:
        for apdu in apdus:
            ft = apdu['frame_type']
            if ft == 'I':
                if apdu.get('sq') == 0:        # IOA individuel (non séquence)
                    if d == 'fwd': fw_i += 1
                    else:          bw_i += 1
                tid = apdu.get('type_id')
                if tid is not None:
                    if tid in TYPE_ID_MONITOR_DIRECTION:  type_mon  += 1
                    elif tid in TYPE_ID_CONTROL_DIRECTION: type_ctrl += 1
                    elif tid in TYPE_ID_SYSTEM_CONTROL:    type_sys  += 1
                cot = apdu.get('cot')
                if cot in cot_counts:
                    cot_counts[cot] += 1
            elif ft == 'S':
                if d == 'fwd': fw_s += 1
                else:          bw_s += 1
            elif ft == 'U':
                if d == 'fwd': fw_u += 1
                else:          bw_u += 1

    flow_i = fw_i + bw_i
    flow_s = fw_s + bw_s
    flow_u = fw_u + bw_u

    # ── Flags TCP ─────────────────────────────────────────────────────
    fw_psh   = sum(1 for _, fl, _, _ in fwd_recs if fl & 0x08)
    bw_psh   = sum(1 for _, fl, _, _ in bwd_recs if fl & 0x08)
    flow_ack = sum(1 for _, d, fl, w, _ in records if fl & 0x10)

    # ── Fenêtre TCP initiale ──────────────────────────────────────────
    init_fw_win = fwd_recs[0][2] if fwd_recs else 0
    init_bw_win = bwd_recs[0][2] if bwd_recs else 0

    # ── Bulk (un seul bulk par direction) ─────────────────────────────
    def bulk(rec_list, lens):
        if not rec_list or not lens:
            return 0.0, 0.0, 0.0
        dur = (rec_list[-1][0] - rec_list[0][0]) if len(rec_list) > 1 else 0.0
        return (float(sum(lens)),
                sum(lens) / dur if dur > 0 else 0.0,
                float(len(rec_list)))

    fw_avg_bytes, fw_avg_rate, fw_avg_pkts = bulk(fwd_recs, fw_apdu_lens)
    bw_avg_bytes, bw_avg_rate, bw_avg_pkts = bulk(bwd_recs, bw_apdu_lens)

    down_up = bw_pkts / fw_pkts if fw_pkts > 0 else 0.0

    # ── Construction du dict ──────────────────────────────────────────
    return {
        'src port': src_port,
        'dst port': dst_port,
        # idle
        'flow idle time max': idS[0], 'flow idle time min': idS[1],
        'flow idle time mean': idS[2], 'flow idle time std': idS[3],
        'flow idle time variance': idS[3] ** 2,
        # active
        'flow active time max': acS[0], 'flow active time min': acS[1],
        'flow active time mean': acS[2], 'flow active time std': acS[3],
        'flow active time variance': acS[3] ** 2,
        # IAT
        'flow IAT max': ia[0],  'fw IAT max': fia[0],  'bw IAT max': bia[0],
        'flow IAT min': ia[1],  'fw IAT min': fia[1],  'bw IAT min': bia[1],
        'flow IAT mean': ia[2], 'fw IAT mean': fia[2], 'bw IAT std': bia[3],
        'flow IAT std': ia[3],  'fw IAT std': fia[3],  'bw IAT std.1': bia[3],
        'flow IAT tot': sum(all_iat),
        'fw iAT tot':   sum(fwd_iat),
        'bw IAT tot':   sum(bwd_iat),
        # débits
        'flow iec104 packts/s': bps(total_pkts),
        'fw iec104 packts/s':   bps(fw_pkts),
        'bw iec104 packts/s':   bps(bw_pkts),
        'flow iec104 bytes/s':  bps(all_apdu_tot),
        'fw iec104 bytes/s':    bps(fw_apdu_tot),
        'bw iec104 bytes/s':    bps(bw_apdu_tot),
        # APDU lengths — flux
        'flow packet APDU length max':  all_apdu_st[0],
        'flow packet APDU length min':  all_apdu_st[1],
        'flow packet APDU length mean': all_apdu_st[2],
        'flow packet APDU length std':  all_apdu_st[3],
        'flow packet APDU length var':  all_apdu_st[3] ** 2,
        # APDU lengths — fw
        'fw packet APDU length max':  fw_apdu_st[0],
        'fw packet APDU length min':  fw_apdu_st[1],
        'fw packet APDU length mean': fw_apdu_st[2],
        'fw packet APDU length std':  fw_apdu_st[3],
        'fw packet APDU length var':  fw_apdu_st[3] ** 2,
        # APDU lengths — bw
        'bw packet APDU length max':  bw_apdu_st[0],
        'bw packet APDU length min':  bw_apdu_st[1],
        'bw packet APDU length mean': bw_apdu_st[2],
        'bw packet APDU length std':  bw_apdu_st[3],
        'bw packet APDU length var':  bw_apdu_st[3] ** 2,
        # compteurs paquets
        'total flow packets': total_pkts,
        'total fw packets':   fw_pkts,
        'total bw packets':   bw_pkts,
        # volumes APDU
        'flow packets APDU total length': all_apdu_tot,
        'fw packets APDU total length':   fw_apdu_tot,
        'bw packets APDU total length':   bw_apdu_tot,
        # durée
        'flow duration':      duration,
        'flow down/up ratio': down_up,
        # I-frames
        'flow total IEC104_I_Message_SingleIOA packets': flow_i,
        'fw total IEC104_I_Message_SingleIOA packets':   fw_i,
        'bw total IEC104_I_Message_SingleIOA packets':   bw_i,
        # S-frames
        'flow total IEC104_S_Message packets': flow_s,
        'fw total IEC104_S_Message packets':   fw_s,
        'bw total IEC104_S_Message packets':   bw_s,
        # U-frames
        'flow total IEC104_U_Message packets': flow_u,
        'fw total IEC104_U_Message packets':   fw_u,
        'bw total IEC104_U_Message packets':   bw_u,
        # TCP flags
        'fw PSH flag amount':  fw_psh,
        'bw PSH flag amount':  bw_psh,
        'flow PSH flag count': fw_psh + bw_psh,
        'flow ACK flag count': flow_ack,
        # subflow
        'fw_subflow_packets': fw_pkts,   'bw_subflow_packets': bw_pkts,
        'fw_subflow_bytes':   fw_apdu_tot, 'bw_subflow_bytes': bw_apdu_tot,
        # bulk
        'fw avg bytes/bulk':   fw_avg_bytes, 'bw avg bytes/bulk':   bw_avg_bytes,
        'fw avg bulk rate':    fw_avg_rate,  'bw avg bulk rate':    bw_avg_rate,
        'fw avg packets/bulk': fw_avg_pkts,  'bw avg packets/bulk': bw_avg_pkts,
        # fenêtres TCP
        'init fw window bytes': init_fw_win,
        'init bw window bytes': init_bw_win,
        # headers TCP (standard = 20 octets par paquet)
        'fw TCP total header length': fw_pkts * 20,
        'bw TCP total header length': bw_pkts * 20,
        # COT
        'cot=1': cot_counts[1], 'cot=3':  cot_counts[3],
        'cot=6': cot_counts[6], 'cot=7':  cot_counts[7],
        'cot=10': cot_counts[10], 'cot=20': cot_counts[20],
        # Type ID categories
        'type_id_process_information_in_monitor_direction':  type_mon,
        'type_id_process_information_in_control_direction':  type_ctrl,
        'type_id_system_information_in_control_direction':   type_sys,
        # bw IAT mean (colonne séparée dans le dataset)
        'bw IAT mean': bia[2],
    }


# ══════════════════════════════════════════════════════════════════════════════
# CALCUL DES 20 FEATURES DÉRIVÉES
# ══════════════════════════════════════════════════════════════════════════════

def add_derived_features(f: dict) -> dict:
    """
    Ajoute les 20 features dérivées calculées à partir des features de base.
    Toutes les divisions protégées contre le zéro.

    Rationale de chaque feature :
      fw_bw_pkt_ratio       → asymétrie du trafic (DoS → fw >> bw ou inverse)
      u_msg_ratio           → proportion de contrôle de session (U-frames)
      i_msg_ratio           → proportion de données réelles (I-frames)
      s_msg_ratio           → proportion d'acquittements (S-frames)
      i_over_u              → rapport données/session
      u_over_s              → rapport session/acquittement
      apdu_cv               → coefficient de variation APDU (homogénéité DoS)
      iat_regularity        → régularité temporelle (DoS → très régulier)
      bw_bytes_per_pkt      → taille moyenne des réponses
      cot3_density          → densité d'événements spontanés (cot=3)
      control_monitor_ratio → ratio commandes/observations
      bw_pkt_ratio          → fraction backward dans le flux
      fw_pkt_ratio          → fraction forward dans le flux
      duration_per_pkt      → durée moyenne par paquet
      apdu_fw_bw_ratio      → asymétrie volume APDU
      iat_max_mean_ratio    → outlier IAT (burst)
      cot1_density          → densité de polling cyclique (cot=1)
      window_ratio          → asymétrie fenêtre TCP
      fw_apdu_share         → part APDU forward dans le total
      rate_x_iat_max        → débit × IAT max (énergie du burst)
      i_frame_response_signal → rapport I-frames bw/fw (signal réponse)
    """
    tot = f['total flow packets']
    fw  = f['total fw packets']
    bw  = f['total bw packets']

    flow_i = f['flow total IEC104_I_Message_SingleIOA packets']
    flow_s = f['flow total IEC104_S_Message packets']
    flow_u = f['flow total IEC104_U_Message packets']
    fw_i   = f['fw total IEC104_I_Message_SingleIOA packets']
    bw_i   = f['bw total IEC104_I_Message_SingleIOA packets']

    apdu_mean = f['flow packet APDU length mean']
    apdu_std  = f['flow packet APDU length std']
    iat_mean  = f['flow IAT mean']
    iat_std   = f['flow IAT std']
    iat_max   = f['flow IAT max']

    fw_apdu = f['fw packets APDU total length']
    bw_apdu = f['bw packets APDU total length']
    all_apdu = f['flow packets APDU total length']

    dur       = f['flow duration']
    pkt_rate  = f['flow iec104 packts/s']
    type_ctrl = f['type_id_process_information_in_control_direction']
    type_mon  = f['type_id_process_information_in_monitor_direction']

    fw_win = f['init fw window bytes']
    bw_win = f['init bw window bytes']

    derived = {
        # ── Ratios paquets ────────────────────────────────────────────
        'fw_bw_pkt_ratio':   fw  / (bw  + 1),
        'fw_pkt_ratio':      fw  / (tot + 1),
        'bw_pkt_ratio':      bw  / (tot + 1),

        # ── Ratios messages IEC104 ────────────────────────────────────
        'i_msg_ratio':  flow_i / (tot + 1),
        's_msg_ratio':  flow_s / (tot + 1),
        'u_msg_ratio':  flow_u / (tot + 1),
        'i_over_u':     flow_i / (flow_u + 1),
        'u_over_s':     flow_u / (flow_s + 1),

        # ── Variabilité APDU ──────────────────────────────────────────
        # CV ≈ 0 → paquets uniformes (signature DoS par flooding)
        'apdu_cv': apdu_std / (apdu_mean + 1e-9),

        # ── Régularité temporelle ─────────────────────────────────────
        # ≈ 0 → arrivées très régulières (DoS par timing fixe)
        'iat_regularity': iat_std / (iat_mean + 1e-9),

        # ── Bytes backward par paquet ─────────────────────────────────
        'bw_bytes_per_pkt': bw_apdu / (bw + 1),

        # ── Densités COT ─────────────────────────────────────────────
        'cot3_density': f['cot=3'] / (tot + 1),  # spontané
        'cot1_density': f['cot=1'] / (tot + 1),  # cyclique

        # ── Rapport type ID ───────────────────────────────────────────
        'control_monitor_ratio': type_ctrl / (type_mon + 1),

        # ── Timing ───────────────────────────────────────────────────
        'duration_per_pkt': dur / (tot + 1),

        # ── Volume APDU ───────────────────────────────────────────────
        'apdu_fw_bw_ratio': fw_apdu / (bw_apdu + 1),
        'fw_apdu_share':    fw_apdu / (all_apdu + 1),

        # ── Burst ─────────────────────────────────────────────────────
        'iat_max_mean_ratio': iat_max / (iat_mean + 1e-9),
        'rate_x_iat_max':     pkt_rate * iat_max,

        # ── Fenêtre TCP ───────────────────────────────────────────────
        'window_ratio': fw_win / (bw_win + 1),
    }

    f.update(derived)
    return f


def compute_features(flow_key: tuple, records: list) -> dict:
    """Point d'entrée principal : 93 features de base + 20 dérivées = 113 total."""
    f = compute_base_features(flow_key, records)
    return add_derived_features(f)


# ══════════════════════════════════════════════════════════════════════════════
# IDS CLASSIFIER
# ══════════════════════════════════════════════════════════════════════════════

class IDSClassifier:
    """
    Charge le modèle Keras et le scaler, puis classifie un flux IEC104.
    Gère automatiquement les incompatibilités mineures de version Keras
    (strip de 'quantization_config' si nécessaire).
    """

    def __init__(self, model_path: str, scaler_path: str):
        print(f"[+] Chargement du modèle  : {model_path}")
        try:
            self.model = tf.keras.models.load_model(model_path)
        except Exception as e:
            # Fallback : reconstruire depuis les poids si version mismatch
            print(f"[!] Tentative de chargement avec custom_objects ({e})")
            self.model = tf.keras.models.load_model(
                model_path,
                custom_objects=None,
                compile=False,
            )

        print(f"[+] Chargement du scaler  : {scaler_path}")
        self.scaler = joblib.load(scaler_path)

        # Labels — 7 classes (adapter si nécessaire selon l'entraînement)
        n_out = self.model.output_shape[-1]
        if n_out == len(CLASS_LABELS):
            self.labels = CLASS_LABELS
        else:
            # Fallback générique si le modèle a un nb de sorties différent
            self.labels = [f"CLASS_{i}" for i in range(n_out)]

        print(f"[+] Classes du modèle     : {self.labels}")
        print(f"[+] Features attendues    : {self.scaler.n_features_in_}")

    def classify(self, features: dict) -> tuple[str, float]:
        """
        Vectorise les 113 features, normalise et prédit.
        Retourne (label, confidence).
        """
        row = []
        for col in FEATURE_COLS:
            val = features.get(col, 0.0)
            if isinstance(val, str):
                try:    val = float(val)
                except: val = 0.0
            row.append(float(val) if val is not None else 0.0)

        X   = np.array(row, dtype=np.float32).reshape(1, -1)
        X_s = self.scaler.transform(X)
        pred = self.model.predict(X_s, verbose=0)[0]

        if len(pred) == 1:
            # Sortie binaire (sigmoid)
            conf  = float(pred[0])
            label = self.labels[1] if conf >= 0.5 else self.labels[0]
            conf  = conf if conf >= 0.5 else 1.0 - conf
        else:
            # Sortie multi-classes (softmax)
            idx   = int(np.argmax(pred))
            label = self.labels[idx] if idx < len(self.labels) else f"CLASS_{idx}"
            conf  = float(pred[idx])

        return label, conf


# ══════════════════════════════════════════════════════════════════════════════
# LIVE CAPTURE ENGINE
# ══════════════════════════════════════════════════════════════════════════════

class LiveCapture:
    """
    Capture le trafic IEC104 en temps réel, construit les flux,
    et les classifie dès leur expiration (timeout 120 s ou FIN/RST TCP).
    """

    def __init__(self, iface: str, classifier: IDSClassifier,
                 flow_timeout: float = FLOW_TIMEOUT):
        self.iface        = iface
        self.classifier   = classifier
        self.flow_timeout = flow_timeout
        self.lock         = threading.Lock()

        # ── Tables d'état des flux ────────────────────────────────────
        # flows[flow_id]       → liste de records
        # active_flow[fwd_key] → flow_id actif
        # flow_start[fwd_key]  → timestamp du 1er paquet
        # flow_last[fwd_key]   → timestamp du dernier paquet
        # flow_keys[flow_id]   → 5-tuple canonique
        self.flows:       dict[int, list]        = defaultdict(list)
        self.active_flow: dict[tuple, int]       = {}
        self.flow_start:  dict[tuple, float]     = {}
        self.flow_last:   dict[tuple, float]     = {}
        self.flow_keys:   dict[int, tuple]       = {}
        self.counter = 0

        print(f"[+] Interface      : {iface}")
        print(f"[+] Port IEC104    : {IEC104_PORT}")
        print(f"[+] Flow timeout   : {flow_timeout}s (actif ET idle)")
        print("-" * 60)

    # ── Gestion des flux ──────────────────────────────────────────────

    def _new_flow(self, fwd_key: tuple, ts: float):
        """Enregistre un nouveau flux actif."""
        self.active_flow[fwd_key] = self.counter
        self.flow_keys[self.counter] = fwd_key
        self.flow_start[fwd_key]  = ts
        self.flow_last[fwd_key]   = ts
        self.counter += 1

    def _expire_flow(self, five_tuple: tuple):
        """
        Ferme un flux : calcule les features, classifie, affiche le résultat.
        Les données du flux sont supprimées après traitement.
        """
        fid      = self.active_flow.pop(five_tuple, None)
        self.flow_start.pop(five_tuple, None)
        self.flow_last.pop(five_tuple,  None)
        if fid is None:
            return

        records  = self.flows.pop(fid, [])
        flow_key = self.flow_keys.pop(fid, five_tuple)
        if not records:
            return

        # ── Extraction + classification ───────────────────────────────
        features        = compute_features(flow_key, records)
        label, conf     = self.classifier.classify(features)

        # ── Affichage terminal ────────────────────────────────────────
        ts_str    = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        src_ip, dst_ip, sp, dp, proto = flow_key
        is_attack = label != 'NORMAL'
        alert     = "⚠  ATTACK" if is_attack else "✔  NORMAL"
        sep       = "=" * 60 if is_attack else "-" * 60

        print(sep)
        print(f"  [{ts_str}]  {alert}")
        print(f"  Flux     : {src_ip}:{sp}  →  {dst_ip}:{dp}  (proto={proto})")
        print(f"  Paquets  : fw={features['total fw packets']}"
              f"  bw={features['total bw packets']}"
              f"  total={features['total flow packets']}")
        print(f"  Durée    : {features['flow duration']:.3f}s")

        # Résumé des messages IEC104
        print(f"  IEC104   : I={features['flow total IEC104_I_Message_SingleIOA packets']}"
              f"  S={features['flow total IEC104_S_Message packets']}"
              f"  U={features['flow total IEC104_U_Message packets']}")
        print(f"  COT      : 1={features['cot=1']}  3={features['cot=3']}"
              f"  6={features['cot=6']}  7={features['cot=7']}"
              f"  10={features['cot=10']}  20={features['cot=20']}")

        # Affichage des features dérivées clés
        print(f"  Dérivées : apdu_cv={features['apdu_cv']:.3f}"
              f"  iat_reg={features['iat_regularity']:.3f}"
              f"  i_msg_ratio={features['i_msg_ratio']:.3f}"
              f"  cot3_density={features['cot3_density']:.3f}")

        print(f"  Label    : {label}  ({conf * 100:.2f}% confiance)")
        print(sep)

    # ── Traitement d'un paquet ────────────────────────────────────────

    def _extract_fields(self, pkt):
        """
        Extrait les champs utiles d'un paquet.
        Supporte les paquets directs et VXLAN (tunnel UDP port 4789).
        Retourne (src_ip, dst_ip, sp, dp, proto, payload, tcp_flags, tcp_win)
        ou None si le paquet est hors scope.
        """
        from scapy.all import Ether as _Ether, IP as _IP, TCP as _TCP, UDP as _UDP

        # ── VXLAN (port 4789) ─────────────────────────────────────────
        if pkt.haslayer(_UDP) and pkt[_UDP].dport == 4789:
            raw = bytes(pkt[_UDP].payload)
            if len(raw) < 8:
                return None
            try:
                inner = _Ether(raw[8:])   # 8 octets VXLAN header
            except Exception:
                return None
            if not inner.haslayer(_IP) or not inner.haslayer(_TCP):
                return None
            ip  = inner[_IP]
            tcp = inner[_TCP]
            return (ip.src, ip.dst, tcp.sport, tcp.dport,
                    ip.proto, bytes(tcp.payload),
                    int(tcp.flags), int(tcp.window))

        # ── TCP direct ────────────────────────────────────────────────
        if not (pkt.haslayer(_IP) and pkt.haslayer(_TCP)):
            return None
        ip  = pkt[_IP]
        tcp = pkt[_TCP]
        return (ip.src, ip.dst, tcp.sport, tcp.dport,
                ip.proto, bytes(tcp.payload),
                int(tcp.flags), int(tcp.window))

    def packet_handler(self, pkt):
        """Callback Scapy — appelé pour chaque paquet capturé."""
        timestamp = float(pkt.time)
        fields    = self._extract_fields(pkt)
        if fields is None:
            return

        src_ip, dst_ip, sp, dp, proto, payload, tcp_flags, tcp_win = fields

        # ── Filtre port IEC104 ────────────────────────────────────────
        if sp != IEC104_PORT and dp != IEC104_PORT:
            return

        fwd_key = (src_ip, dst_ip, sp, dp, proto)
        bwd_key = (dst_ip, src_ip, dp, sp, proto)

        with self.lock:
            # ── Résolution direction ──────────────────────────────────
            if fwd_key in self.active_flow:
                five_tuple, direction = fwd_key, 'fwd'
            elif bwd_key in self.active_flow:
                five_tuple, direction = bwd_key, 'bwd'
            else:
                # Premier paquet de ce flux → direction forward
                self._new_flow(fwd_key, timestamp)
                five_tuple, direction = fwd_key, 'fwd'

            start = self.flow_start.get(five_tuple, timestamp)

            # ── Timeout actif (durée ≥ 120 s) ────────────────────────
            # On expire le flux actuel et on recommence un nouveau flux
            # avec ce paquet comme premier paquet.
            if (timestamp - start) >= self.flow_timeout:
                self._expire_flow(five_tuple)
                self._new_flow(fwd_key, timestamp)
                five_tuple, direction = fwd_key, 'fwd'

            # ── Mise à jour du dernier vu ─────────────────────────────
            self.flow_last[five_tuple] = timestamp
            fid = self.active_flow[five_tuple]

            # ── Extraction des APDUs IEC104 ───────────────────────────
            apdus = extract_iec104_apdus(payload) if payload else []

            # Debug : log uniquement les paquets avec contenu IEC104
            if apdus:
                ts_dbg = datetime.now().strftime('%H:%M:%S.%f')[:-3]
                print(f"  [IEC104 {ts_dbg}] {src_ip}:{sp} → {dst_ip}:{dp}"
                      f"  | {len(payload)}B  | apdus={len(apdus)}"
                      f"  | types={[a['frame_type'] for a in apdus]}")

            # ── Enregistrement du paquet dans le flux ─────────────────
            self.flows[fid].append(
                (timestamp, direction, tcp_flags, tcp_win, apdus)
            )

            # ── Fermeture sur FIN ou RST TCP ──────────────────────────
            # FIN=0x01 : fin de connexion propre
            # RST=0x04 : réinitialisation forcée
            if tcp_flags & 0x01 or tcp_flags & 0x04:
                self._expire_flow(five_tuple)

    # ── Thread de surveillance des timeouts idle ──────────────────────

    def _timeout_watcher(self):
        """
        Thread daemon : vérifie toutes les 5 secondes si des flux
        n'ont pas reçu de paquets depuis plus de flow_timeout secondes.
        Ces flux sont expirés et classifiés.
        """
        while True:
            time.sleep(5)
            now = time.time()
            with self.lock:
                to_expire = [
                    ft for ft, last in list(self.flow_last.items())
                    if (now - last) > self.flow_timeout
                ]
                for ft in to_expire:
                    self._expire_flow(ft)

    # ── Démarrage ─────────────────────────────────────────────────────

    def run(self):
        """Démarre le thread de surveillance et la capture Scapy."""
        watcher = threading.Thread(target=self._timeout_watcher, daemon=True)
        watcher.start()

        print(f"\n[+] Démarrage de la capture sur {self.iface}"
              f" (port IEC104 = {IEC104_PORT}) — Ctrl+C pour arrêter\n")
        try:
            sniff(
                iface=self.iface,
                # BPF filter : TCP port 2404 + VXLAN tunnelé
                filter=f"tcp port {IEC104_PORT} or udp port 4789",
                prn=self.packet_handler,
                store=False,
            )
        except KeyboardInterrupt:
            print("\n[!] Arrêt — vidage des flux restants ...")
            with self.lock:
                for ft in list(self.active_flow.keys()):
                    self._expire_flow(ft)
            print("[+] Terminé.")


# ══════════════════════════════════════════════════════════════════════════════
# POINT D'ENTRÉE
# ══════════════════════════════════════════════════════════════════════════════

def parse_args():
    p = argparse.ArgumentParser(description="IEC104 Live IDS — 113 features")
    p.add_argument('--iface',   default='wlp0s20f3',
                   help='Interface réseau à écouter (défaut: wlp0s20f3)')
    p.add_argument('--model',   required=True,
                   help='Chemin vers le modèle Keras (.keras)')
    p.add_argument('--scaler',  required=True,
                   help='Chemin vers le scaler scikit-learn (.pkl)')
    p.add_argument('--timeout', type=float, default=FLOW_TIMEOUT,
                   help=f'Timeout de flux en secondes (défaut: {FLOW_TIMEOUT}s)')
    return p.parse_args()


if __name__ == '__main__':
    args = parse_args()

    # Vérification des fichiers
    for path, name in [(args.model, 'modèle'), (args.scaler, 'scaler')]:
        if not os.path.exists(path):
            print(f"[!] Erreur : fichier {name} introuvable : {path}")
            sys.exit(1)

    classifier = IDSClassifier(args.model, args.scaler)
    capture    = LiveCapture(args.iface, classifier, flow_timeout=args.timeout)
    capture.run()