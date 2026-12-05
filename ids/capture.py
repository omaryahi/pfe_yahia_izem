#!/usr/bin/env python3
"""
DNP3 Feature Extractor from PCAP Files
=======================================
Extracts all flow-level DNP3 features and outputs a CSV.

Usage:
    python dnp3_extractor.py <input.pcap> <output.csv>

Requirements:
    pip install scapy
"""

import sys
import csv
import math
import struct
from collections import defaultdict

try:
    from scapy.all import rdpcap, TCP, UDP, IP, Ether
except ImportError:
    import subprocess
    subprocess.run([sys.executable, "-m", "pip", "install", "scapy",
                    "--break-system-packages"], check=True)
    from scapy.all import rdpcap, TCP, UDP, IP, Ether

# ─────────────────────────────────────────────
# DNP3 constants
# ─────────────────────────────────────────────
DNP3_PORT   = 20000
DNP3_START  = b'\x05\x64'
IDLE_THRESH = 120.0  # seconds gap that marks a flow as "idle"


# ─────────────────────────────────────────────
# DNP3 frame parsers
# ─────────────────────────────────────────────

def parse_link_layer(data: bytes) -> dict | None:
    """
    DNP3 Link Layer (10-byte header + data blocks).
    Each data block = up to 16 bytes payload + 2 bytes CRC.
    Returns dict or None if not a valid DNP3 frame.
    """
    if len(data) < 10 or data[0:2] != DNP3_START:
        return None

    length  = data[2]          # octets after start bytes (excluding header CRC)
    control = data[3]
    dst     = struct.unpack_from('<H', data, 4)[0]
    src     = struct.unpack_from('<H', data, 6)[0]
    # bytes 8-9 are the header CRC — skip them

    # Strip per-block CRCs from the body
    body = data[10:]
    payload = bytearray()
    i = 0
    while i < len(body):
        chunk = body[i:i + 18]
        if len(chunk) <= 2:
            break
        payload += chunk[:-2]   # remove 2-byte CRC
        i += 18

    return {
        'length':         length,
        'control':        control,
        'dl_dst':         dst,
        'dl_src':         src,
        'dl_header_len':  10,
        'dl_payload':     bytes(payload),
        'dl_payload_len': len(payload),
    }


def parse_transport_layer(dl_payload: bytes) -> dict | None:
    """DNP3 Transport Layer: 1-byte header."""
    if not dl_payload:
        return None
    tr_byte = dl_payload[0]
    return {
        'tr_header_len': 1,
        'tr_payload':    dl_payload[1:],
        'tr_payload_len': max(0, len(dl_payload) - 1),
        'fir': (tr_byte >> 6) & 1,
        'fin': (tr_byte >> 7) & 1,
    }


def parse_app_layer(tr_payload: bytes) -> dict | None:
    """
    DNP3 Application Layer.
    Requests: 2-byte header (ctrl + func_code)
    Responses (func_code >= 0x81): 4-byte header (+ 2 IIN bytes)
    """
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
        'func_code':      func_code,
        'is_response':    is_response,
        'iin1':           iin1,
        'iin2':           iin2,
        'app_header_len': hdr,
        'app_payload_len': max(0, len(tr_payload) - hdr),
    }


def extract_dnp3_frames(tcp_payload: bytes) -> list[dict]:
    """
    Scan a TCP payload for one or more DNP3 frames and
    return a list of fully parsed frame dicts.
    """
    frames = []
    data   = tcp_payload
    while len(data) >= 10:
        idx = data.find(DNP3_START)
        if idx == -1:
            break
        data = data[idx:]

        ll = parse_link_layer(data)
        if ll is None:
            data = data[2:]
            continue

        tr  = parse_transport_layer(ll['dl_payload'])
        app = parse_app_layer(tr['tr_payload']) if tr else None

        frame = dict(ll)
        if tr:
            frame.update({k: v for k, v in tr.items()
                          if k not in ('dl_payload',)})
        if app:
            frame.update(app)
        frames.append(frame)

        # advance past this frame (length field = octets after start, excl CRC)
        advance = max(ll['length'] + 5, 10)
        data = data[advance:]

    return frames


# ─────────────────────────────────────────────
# IIN flag helpers
# ─────────────────────────────────────────────

def iin_corrupt_config(iin1, iin2)  -> bool: return iin2 is not None and bool(iin2 & 0x20)
def iin_device_trouble(iin1, iin2)  -> bool: return iin1 is not None and bool(iin1 & 0x40)
def iin_device_restart(iin1, iin2)  -> bool: return iin1 is not None and bool(iin1 & 0x80)

def is_master(control: int) -> bool:
    """DIR bit (bit 7) = 1 → master."""
    return bool(control & 0x80)


# ─────────────────────────────────────────────
# Statistics helpers
# ─────────────────────────────────────────────

def stats(values: list) -> tuple:
    """Returns (MAX, MIN, MEAN, STD) or (0,0,0,0) for empty lists."""
    if not values:
        return 0, 0, 0, 0
    n    = len(values)
    mean = sum(values) / n
    std  = math.sqrt(sum((x - mean) ** 2 for x in values) / max(n - 1, 1)) if n > 1 else 0
    return max(values), min(values), mean, std


def most_common(lst: list):
    return max(set(lst), key=lst.count) if lst else None


def active_idle(times: list, threshold: float = IDLE_THRESH):
    """Split a sorted timestamp list into active-period durations and idle gaps."""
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
# Per-flow feature computation
# ─────────────────────────────────────────────

def compute_features(flow_key: tuple, records: list) -> dict:
    """
    records: list of (timestamp, direction, eth_src, eth_dst, frame_dict_or_None)
    direction: 'fwd' | 'bwd'
    """
    src_ip, dst_ip, src_port, dst_port, proto = flow_key

    fwd = [(t, es, ed, f) for t, d, es, ed, f in records if d == 'fwd']
    bwd = [(t, es, ed, f) for t, d, es, ed, f in records if d == 'bwd']

    all_times = sorted(t for t, *_ in records)
    fwd_times  = sorted(t for t, *_ in fwd)
    bwd_times  = sorted(t for t, *_ in bwd)
    duration   = (all_times[-1] - all_times[0]) if len(all_times) > 1 else 0

    def iat_list(times): return [times[i+1]-times[i] for i in range(len(times)-1)]

    all_iat = iat_list(all_times)
    fwd_iat = iat_list(fwd_times)
    bwd_iat = iat_list(bwd_times)

    # payload sizes per layer per direction
    def layer_sizes(pkt_list, layer):
        key = {'dl': 'dl_payload_len', 'tr': 'tr_payload_len', 'app': 'app_payload_len'}[layer]
        return [f[key] for _, _, _, f in pkt_list if f and key in f]

    fd = layer_sizes(fwd, 'dl');  bd = layer_sizes(bwd, 'dl')
    ft = layer_sizes(fwd, 'tr');  bt = layer_sizes(bwd, 'tr')
    fa = layer_sizes(fwd, 'app'); ba = layer_sizes(bwd, 'app')
    ad = fd + bd; at = ft + bt; aa = fa + ba

    # header sums
    def hdr_sum(pkt_list, hkey):
        return sum(f[hkey] for _, _, _, f in pkt_list if f and hkey in f)

    # DNP3 semantics
    master_pkts = slave_pkts = 0
    corrupt_cfg = dev_trouble = dev_restart = 0
    req_funcs = []; resp_funcs = []

    for _, d, _, _, f in records:
        if f is None:
            continue
        ctrl = f.get('control', 0)
        if is_master(ctrl): master_pkts += 1
        else:               slave_pkts  += 1
        fc = f.get('func_code')
        if fc is not None:
            if f.get('is_response', False):
                resp_funcs.append(fc)
                i1, i2 = f.get('iin1'), f.get('iin2')
                if iin_corrupt_config(i1, i2): corrupt_cfg  += 1
                if iin_device_trouble(i1, i2): dev_trouble  += 1
                if iin_device_restart(i1, i2): dev_restart  += 1
            else:
                req_funcs.append(fc)

    frame_src = records[0][2] if records else ''
    frame_dst = records[0][3] if records else ''

    # stat tuples
    dlf = stats(fd); trf = stats(ft); apf = stats(fa)
    dlb = stats(bd); trb = stats(bt); apb = stats(ba)
    dla = stats(ad); tra = stats(at); apa = stats(aa)
    ia  = stats(all_iat); fia = stats(fwd_iat); bia = stats(bwd_iat)

    total = len(records); nf = len(fwd); nb = len(bwd)
    def bps(s): return s / duration if duration > 0 else 0

    act, idl = active_idle(all_times)
    acS = stats(act); idS = stats(idl)

    return {
        'Src Port':              src_port,
        'Dst Port':              dst_port,
        'Protocol':              proto,
        'source port':           src_port,
        'destination port':      dst_port,
        'duration':              duration,
        'TotalFwdPkts':          nf,
        'TotalBwdPkts':          nb,
        'TotLenfwdDL':           sum(fd),
        'TotLenfwdTR':           sum(ft),
        'TotLenfwdAPP':          sum(fa),
        'TotLenbwdDL':           sum(bd),
        'TotLenbwdTR':           sum(bt),
        'TotLenbwdAPP':          sum(ba),
        'DLfwdPktLenMAX':        dlf[0], 'DLfwdPktLenMIN': dlf[1],
        'DLfwdPktLenMEAN':       dlf[2], 'DLfwdPktLenSTD': dlf[3],
        'TRfwdPktLenMAX':        trf[0], 'TRfwdPktLenMIN': trf[1],
        'TRfwdPktLenMEAN':       trf[2], 'TRfwdPktLenSTD': trf[3],
        'APPfwdPktLenMAX':       apf[0], 'APPfwdPktLenMIN': apf[1],
        'APPfwdPktLenMEAN':      apf[2], 'APPfwdPktLenSTD': apf[3],
        'DLbwdPktLenMAX':        dlb[0], 'DLbwdPktLenMIN': dlb[1],
        'DLbwdPktLenMEAN':       dlb[2], 'DLbwdPktLenSTD': dlb[3],
        'TRbwdPktLenMAX':        trb[0], 'TRbwdPktLenMIN': trb[1],
        'TRbwdPktLenMEAN':       trb[2], 'TRbwdPktLenSTD': trb[3],
        'APPbwdPktLenMAX':       apb[0], 'APPbwdPktLenMIN': apb[1],
        'APPbwdPktLenMEAN':      apb[2], 'APPbwdPktLenSTD': apb[3],
        'DLflowBytes/sec':       bps(sum(ad)),
        'TRflowBytes/sec':       bps(sum(at)),
        'APPflowBytes/sec':      bps(sum(aa)),
        'FlowPkts/sec':          bps(total),
        'FlowIAT_MEAN':          ia[2],  'FlowIAT_STD': ia[3],
        'FlowIAT_MAX':           ia[0],  'FlowIAT_MIN': ia[1],
        'TotalFwdIAT':           sum(fwd_iat),
        'fwdIAT_MEAN':           fia[2], 'fwdIAT_STD': fia[3],
        'fwdIAT_MAX':            fia[0], 'fwdIAT_MIN': fia[1],
        'TotalBwdIAT':           sum(bwd_iat),
        'bwdIAT_MEAN':           bia[2], 'bwdIAT_STD': bia[3],
        'bwdIAT_MAX':            bia[0], 'bwdIAT_MIN': bia[1],
        'DLfwdHdrLen':           hdr_sum(fwd, 'dl_header_len'),
        'TRfwdHdrLen':           hdr_sum(fwd, 'tr_header_len'),
        'APPfwdHdrLen':          hdr_sum(fwd, 'app_header_len'),
        'DLbwdHdrLen':           hdr_sum(bwd, 'dl_header_len'),
        'TRbwdHdrLen':           hdr_sum(bwd, 'tr_header_len'),
        'APPbwdHdrLen':          hdr_sum(bwd, 'app_header_len'),
        'fwdPkts/sec':           bps(nf),
        'bwdPkts/sec':           bps(nb),
        'DLpktLenMEAN':          dla[2], 'DLpktLenMIN': dla[1],
        'DLpktLenMAX':           dla[0], 'DLpktLenSTD': dla[3],
        'DLpktLenVAR':           dla[3] ** 2,
        'TRpktLenMEAN':          tra[2], 'TRpktLenMIN': tra[1],
        'TRpktLenMAX':           tra[0], 'TRpktLenSTD': tra[3],
        'TRpktLenVAR':           tra[3] ** 2,
        'APPpktLenMEAN':         apa[2], 'APPpktLenMIN': apa[1],
        'APPpktLenMAX':          apa[0], 'APPpktLenSTD': apa[3],
        'APPpktLenVAR':          apa[3] ** 2,
        'ActiveMEAN':            acS[2], 'ActiveSTD': acS[3],
        'ActiveMAX':             acS[0], 'ActiveMIN': acS[1],
        'IdleMEAN':              idS[2], 'IdleSTD': idS[3],
        'IdleMAX':               idS[0], 'IdleMIN': idS[1],
        'frameSrc':              frame_src,
        'frameDst':              frame_dst,
        'TotPktsInFlow':         total,
        'mostCommonREQ_FUNC_CODE':  most_common(req_funcs),
        'mostCommonRESP_FUNC_CODE': most_common(resp_funcs),
        'pktsFromMASTER':           master_pkts,
        'pktsFromSLAVE':            slave_pkts,
    }


# ─────────────────────────────────────────────
# Main PCAP processor
# ─────────────────────────────────────────────

def process_pcap(pcap_path: str, csv_path: str):
    print(f"[+] Loading {pcap_path} ...")
    raw_packets = rdpcap(pcap_path)
    print(f"[+] {len(raw_packets)} packets loaded")

    FLOW_TIMEOUT   = 60.0  # idle timeout  — split if no packet for 60s
    ACTIVE_TIMEOUT = 60.0  # active timeout — split after 60s of continuous traffic

    # flows[numeric_id]      -> list of packet records
    # active_flow[5-tuple]   -> current numeric flow id
    # flow_last_seen[5-tuple]-> timestamp of last packet in this flow instance
    # flow_start[5-tuple]    -> timestamp of first packet in this flow instance
    flows: dict[int, list]        = defaultdict(list)
    active_flow: dict[tuple, int] = {}
    flow_last_seen: dict[tuple, float] = {}
    flow_start: dict[tuple, float]     = {}
    flow_keys: dict[int, tuple]        = {}
    counter = 0

    def new_flow(fwd_key, timestamp):
        nonlocal counter
        active_flow[fwd_key]    = counter
        flow_keys[counter]      = fwd_key
        flow_last_seen[fwd_key] = timestamp
        flow_start[fwd_key]     = timestamp
        counter += 1

    for pkt in raw_packets:
        if not pkt.haslayer(IP):
            continue

        ip        = pkt[IP]
        src_ip    = ip.src
        dst_ip    = ip.dst
        proto     = ip.proto
        timestamp = float(pkt.time)
        src_port  = dst_port = 0
        payload   = b''

        if pkt.haslayer(TCP):
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            payload  = bytes(pkt[TCP].payload)
        elif pkt.haslayer(UDP):
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
            payload  = bytes(pkt[UDP].payload)

        if src_port != DNP3_PORT and dst_port != DNP3_PORT:
            continue
        if not payload:
            continue

        eth_src = pkt[Ether].src if pkt.haslayer(Ether) else ''
        eth_dst = pkt[Ether].dst if pkt.haslayer(Ether) else ''

        fwd_key = (src_ip, dst_ip, src_port, dst_port, proto)
        bwd_key = (dst_ip, src_ip, dst_port, src_port, proto)

        # Resolve 5-tuple and direction
        if fwd_key in active_flow:
            five_tuple, direction = fwd_key, 'fwd'
        elif bwd_key in active_flow:
            five_tuple, direction = bwd_key, 'bwd'
        else:
            new_flow(fwd_key, timestamp)
            five_tuple, direction = fwd_key, 'fwd'

        # ── Idle timeout: gap since last packet > 60s ───────────────────
        last  = flow_last_seen.get(five_tuple, timestamp)
        start = flow_start.get(five_tuple, timestamp)
        if (timestamp - last) > FLOW_TIMEOUT:
            del active_flow[five_tuple]
            flow_last_seen.pop(five_tuple, None)
            flow_start.pop(five_tuple, None)
            new_flow(fwd_key, timestamp)
            five_tuple, direction = fwd_key, 'fwd'

        # ── Active timeout: flow alive for > 60s ────────────────────────
        elif (timestamp - flow_start.get(five_tuple, timestamp)) > ACTIVE_TIMEOUT:
            del active_flow[five_tuple]
            flow_last_seen.pop(five_tuple, None)
            flow_start.pop(five_tuple, None)
            new_flow(fwd_key, timestamp)
            five_tuple, direction = fwd_key, 'fwd'
        # ────────────────────────────────────────────────────────────────

        flow_last_seen[five_tuple] = timestamp
        fid = active_flow[five_tuple]

        frames = extract_dnp3_frames(payload)

        if frames:
            for frame in frames:
                flows[fid].append((timestamp, direction, eth_src, eth_dst, frame))
        else:
            flows[fid].append((timestamp, direction, eth_src, eth_dst, None))

    print(f"[+] {len(flows)} DNP3 flows detected")

    all_features = []
    for fid, records in flows.items():
        flow_key = flow_keys[fid]   # canonical fwd 5-tuple for this instance
        features = compute_features(flow_key, records)
        all_features.append(features)

    if not all_features:
        print("[-] No DNP3 flows found — check that your PCAP uses port 20000.")
        return

    with open(csv_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=list(all_features[0].keys()))
        writer.writeheader()
        writer.writerows(all_features)

    print(f"[+] Saved {len(all_features)} flow records → {csv_path}")


# ─────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────

if __name__ == '__main__':
    if len(sys.argv) != 3:
        print("Usage: python dnp3_extractor.py  <input.pcap>  <output.csv>")
        sys.exit(1)
    process_pcap(sys.argv[1], sys.argv[2])