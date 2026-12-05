"""
IEC104 flow feature extraction (113 features: 93 base + 20 derived).

Adapted from iec/iec104_ids.py -- matches the 113-feature / 7-class model.

Records format:
    (timestamp: float, direction: 'fwd'|'bwd', tcp_flags: int, tcp_window: int, apdus: list[dict])
"""
import math
import logging

logger = logging.getLogger(__name__)

IEC104_PORT = 2404
FLOW_TIMEOUT = 120.0
TYPE_ID_MONITOR_DIRECTION = set(range(1, 41))
TYPE_ID_CONTROL_DIRECTION = set(range(45, 70))
TYPE_ID_SYSTEM_CONTROL = set(range(100, 110))
TRACKED_COTS = {1, 3, 6, 7, 10, 20}

FEATURE_COLS = [
    "src port", "dst port",
    "flow idle time max", "flow idle time min", "flow idle time mean",
    "flow idle time std", "flow idle time variance",
    "flow active time max", "flow active time min", "flow active time mean",
    "flow active time std", "flow active time variance",
    "flow IAT max", "fw IAT max", "bw IAT max",
    "flow IAT min", "fw IAT min", "bw IAT min",
    "flow IAT mean", "fw IAT mean", "bw IAT std",
    "flow IAT std", "fw IAT std", "bw IAT std.1",
    "flow IAT tot", "fw iAT tot", "bw IAT tot",
    "flow iec104 packts/s", "fw iec104 packts/s", "bw iec104 packts/s",
    "flow iec104 bytes/s", "fw iec104 bytes/s", "bw iec104 bytes/s",
    "flow packet APDU length max", "flow packet APDU length min",
    "flow packet APDU length mean", "flow packet APDU length std",
    "flow packet APDU length var",
    "fw packet APDU length max", "fw packet APDU length min",
    "fw packet APDU length mean", "fw packet APDU length std",
    "fw packet APDU length var",
    "bw packet APDU length max", "bw packet APDU length min",
    "bw packet APDU length mean", "bw packet APDU length std",
    "bw packet APDU length var",
    "total flow packets", "total fw packets", "total bw packets",
    "flow packets APDU total length",
    "fw packets APDU total length", "bw packets APDU total length",
    "flow duration", "flow down/up ratio",
    "flow total IEC104_I_Message_SingleIOA packets",
    "fw total IEC104_I_Message_SingleIOA packets",
    "bw total IEC104_I_Message_SingleIOA packets",
    "flow total IEC104_S_Message packets",
    "fw total IEC104_S_Message packets",
    "bw total IEC104_S_Message packets",
    "flow total IEC104_U_Message packets",
    "fw total IEC104_U_Message packets",
    "bw total IEC104_U_Message packets",
    "fw PSH flag amount", "bw PSH flag amount",
    "flow PSH flag count", "flow ACK flag count",
    "fw_subflow_packets", "bw_subflow_packets",
    "fw_subflow_bytes", "bw_subflow_bytes",
    "fw avg bytes/bulk", "bw avg bytes/bulk",
    "fw avg bulk rate", "bw avg bulk rate",
    "fw avg packets/bulk", "bw avg packets/bulk",
    "init fw window bytes", "init bw window bytes",
    "fw TCP total header length", "bw TCP total header length",
    "cot=1", "cot=3", "cot=6", "cot=7", "cot=10", "cot=20",
    "type_id_process_information_in_monitor_direction",
    "type_id_process_information_in_control_direction",
    "type_id_system_information_in_control_direction",
    "bw IAT mean",
    "fw_bw_pkt_ratio", "u_msg_ratio", "i_msg_ratio", "s_msg_ratio",
    "i_over_u", "u_over_s",
    "apdu_cv", "iat_regularity", "bw_bytes_per_pkt",
    "cot3_density", "control_monitor_ratio",
    "bw_pkt_ratio", "fw_pkt_ratio", "duration_per_pkt",
    "apdu_fw_bw_ratio", "iat_max_mean_ratio", "cot1_density",
    "window_ratio", "fw_apdu_share", "rate_x_iat_max",
]


def _stats(values: list) -> tuple:
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    n = len(values)
    mean = sum(values) / n
    std = (math.sqrt(sum((x - mean) ** 2 for x in values) / max(n - 1, 1))
           if n > 1 else 0.0)
    return float(max(values)), float(min(values)), float(mean), float(std)


def _iat(times: list) -> list:
    return [times[i + 1] - times[i] for i in range(len(times) - 1)]


def _active_idle(times: list, threshold: float = FLOW_TIMEOUT):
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


def compute_features(flow_key: tuple, records: list) -> dict:
    src_ip, dst_ip, src_port, dst_port, proto = flow_key

    fwd_recs = [(t, fl, w, a) for t, d, fl, w, a in records if d == "fwd"]
    bwd_recs = [(t, fl, w, a) for t, d, fl, w, a in records if d == "bwd"]

    all_times = sorted(t for t, *_ in records)
    fwd_times = sorted(t for t, *_ in fwd_recs)
    bwd_times = sorted(t for t, *_ in bwd_recs)
    duration = (all_times[-1] - all_times[0]) if len(all_times) > 1 else 0.0

    def bps(x):
        return x / duration if duration > 0 else 0.0

    all_iat = _iat(all_times)
    fwd_iat = _iat(fwd_times)
    bwd_iat = _iat(bwd_times)
    ia = _stats(all_iat)
    fia = _stats(fwd_iat)
    bia = _stats(bwd_iat)

    act, idl = _active_idle(all_times)
    acS = _stats(act)
    idS = _stats(idl)

    total_pkts = len(records)
    fw_pkts = len(fwd_recs)
    bw_pkts = len(bwd_recs)

    def apdu_lens(rec_list):
        return [a["apdu_len"] for _, _, _, apdus in rec_list for a in apdus]

    fw_apdu_lens = apdu_lens(fwd_recs)
    bw_apdu_lens = apdu_lens(bwd_recs)
    all_apdu_lens = fw_apdu_lens + bw_apdu_lens

    fw_apdu_st = _stats(fw_apdu_lens)
    bw_apdu_st = _stats(bw_apdu_lens)
    all_apdu_st = _stats(all_apdu_lens)

    fw_apdu_tot = sum(fw_apdu_lens)
    bw_apdu_tot = sum(bw_apdu_lens)
    all_apdu_tot = fw_apdu_tot + bw_apdu_tot

    fw_i = bw_i = fw_s = bw_s = fw_u = bw_u = 0
    cot_counts = {c: 0 for c in TRACKED_COTS}
    type_mon = type_ctrl = type_sys = 0

    for t, d, fl, w, apdus in records:
        for apdu in apdus:
            ft = apdu["frame_type"]
            if ft == "I":
                if apdu.get("sq") == 0:
                    if d == "fwd":
                        fw_i += 1
                    else:
                        bw_i += 1
                tid = apdu.get("type_id")
                if tid is not None:
                    if tid in TYPE_ID_MONITOR_DIRECTION:
                        type_mon += 1
                    elif tid in TYPE_ID_CONTROL_DIRECTION:
                        type_ctrl += 1
                    elif tid in TYPE_ID_SYSTEM_CONTROL:
                        type_sys += 1
                cot = apdu.get("cot")
                if cot in cot_counts:
                    cot_counts[cot] += 1
            elif ft == "S":
                if d == "fwd":
                    fw_s += 1
                else:
                    bw_s += 1
            elif ft == "U":
                if d == "fwd":
                    fw_u += 1
                else:
                    bw_u += 1

    flow_i = fw_i + bw_i
    flow_s = fw_s + bw_s
    flow_u = fw_u + bw_u

    fw_psh = sum(1 for _, fl, _, _ in fwd_recs if fl & 0x08)
    bw_psh = sum(1 for _, fl, _, _ in bwd_recs if fl & 0x08)
    flow_ack = sum(1 for _, d, fl, w, _ in records if fl & 0x10)

    init_fw_win = fwd_recs[0][2] if fwd_recs else 0
    init_bw_win = bwd_recs[0][2] if bwd_recs else 0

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

    f = {
        "src port": float(src_port),
        "dst port": float(dst_port),
        "flow idle time max": idS[0], "flow idle time min": idS[1],
        "flow idle time mean": idS[2], "flow idle time std": idS[3],
        "flow idle time variance": idS[3] ** 2,
        "flow active time max": acS[0], "flow active time min": acS[1],
        "flow active time mean": acS[2], "flow active time std": acS[3],
        "flow active time variance": acS[3] ** 2,
        "flow IAT max": ia[0], "fw IAT max": fia[0], "bw IAT max": bia[0],
        "flow IAT min": ia[1], "fw IAT min": fia[1], "bw IAT min": bia[1],
        "flow IAT mean": ia[2], "fw IAT mean": fia[2], "bw IAT std": bia[3],
        "flow IAT std": ia[3], "fw IAT std": fia[3], "bw IAT std.1": bia[3],
        "flow IAT tot": sum(all_iat),
        "fw iAT tot": sum(fwd_iat),
        "bw IAT tot": sum(bwd_iat),
        "flow iec104 packts/s": bps(total_pkts),
        "fw iec104 packts/s": bps(fw_pkts),
        "bw iec104 packts/s": bps(bw_pkts),
        "flow iec104 bytes/s": bps(all_apdu_tot),
        "fw iec104 bytes/s": bps(fw_apdu_tot),
        "bw iec104 bytes/s": bps(bw_apdu_tot),
        "flow packet APDU length max": all_apdu_st[0],
        "flow packet APDU length min": all_apdu_st[1],
        "flow packet APDU length mean": all_apdu_st[2],
        "flow packet APDU length std": all_apdu_st[3],
        "flow packet APDU length var": all_apdu_st[3] ** 2,
        "fw packet APDU length max": fw_apdu_st[0],
        "fw packet APDU length min": fw_apdu_st[1],
        "fw packet APDU length mean": fw_apdu_st[2],
        "fw packet APDU length std": fw_apdu_st[3],
        "fw packet APDU length var": fw_apdu_st[3] ** 2,
        "bw packet APDU length max": bw_apdu_st[0],
        "bw packet APDU length min": bw_apdu_st[1],
        "bw packet APDU length mean": bw_apdu_st[2],
        "bw packet APDU length std": bw_apdu_st[3],
        "bw packet APDU length var": bw_apdu_st[3] ** 2,
        "total flow packets": total_pkts,
        "total fw packets": fw_pkts,
        "total bw packets": bw_pkts,
        "flow packets APDU total length": all_apdu_tot,
        "fw packets APDU total length": fw_apdu_tot,
        "bw packets APDU total length": bw_apdu_tot,
        "flow duration": duration,
        "flow down/up ratio": down_up,
        "flow total IEC104_I_Message_SingleIOA packets": flow_i,
        "fw total IEC104_I_Message_SingleIOA packets": fw_i,
        "bw total IEC104_I_Message_SingleIOA packets": bw_i,
        "flow total IEC104_S_Message packets": flow_s,
        "fw total IEC104_S_Message packets": fw_s,
        "bw total IEC104_S_Message packets": bw_s,
        "flow total IEC104_U_Message packets": flow_u,
        "fw total IEC104_U_Message packets": fw_u,
        "bw total IEC104_U_Message packets": bw_u,
        "fw PSH flag amount": fw_psh,
        "bw PSH flag amount": bw_psh,
        "flow PSH flag count": fw_psh + bw_psh,
        "flow ACK flag count": flow_ack,
        "fw_subflow_packets": fw_pkts,
        "bw_subflow_packets": bw_pkts,
        "fw_subflow_bytes": fw_apdu_tot,
        "bw_subflow_bytes": bw_apdu_tot,
        "fw avg bytes/bulk": fw_avg_bytes,
        "bw avg bytes/bulk": bw_avg_bytes,
        "fw avg bulk rate": fw_avg_rate,
        "bw avg bulk rate": bw_avg_rate,
        "fw avg packets/bulk": fw_avg_pkts,
        "bw avg packets/bulk": bw_avg_pkts,
        "init fw window bytes": float(init_fw_win),
        "init bw window bytes": float(init_bw_win),
        "fw TCP total header length": fw_pkts * 20,
        "bw TCP total header length": bw_pkts * 20,
        "cot=1": cot_counts[1], "cot=3": cot_counts[3],
        "cot=6": cot_counts[6], "cot=7": cot_counts[7],
        "cot=10": cot_counts[10], "cot=20": cot_counts[20],
        "type_id_process_information_in_monitor_direction": type_mon,
        "type_id_process_information_in_control_direction": type_ctrl,
        "type_id_system_information_in_control_direction": type_sys,
        "bw IAT mean": bia[2],
    }

    tot = f["total flow packets"]
    fw = f["total fw packets"]
    bw = f["total bw packets"]
    flow_i_v = f["flow total IEC104_I_Message_SingleIOA packets"]
    flow_s_v = f["flow total IEC104_S_Message packets"]
    flow_u_v = f["flow total IEC104_U_Message packets"]
    apdu_mean = f["flow packet APDU length mean"]
    apdu_std = f["flow packet APDU length std"]
    iat_mean = f["flow IAT mean"]
    iat_std = f["flow IAT std"]
    iat_max = f["flow IAT max"]
    fw_apdu = f["fw packets APDU total length"]
    bw_apdu = f["bw packets APDU total length"]
    all_apdu = f["flow packets APDU total length"]
    dur = f["flow duration"]
    pkt_rate = f["flow iec104 packts/s"]
    type_ctrl_v = f["type_id_process_information_in_control_direction"]
    type_mon_v = f["type_id_process_information_in_monitor_direction"]
    fw_win = f["init fw window bytes"]
    bw_win = f["init bw window bytes"]

    f["fw_bw_pkt_ratio"] = fw / (bw + 1)
    f["fw_pkt_ratio"] = fw / (tot + 1)
    f["bw_pkt_ratio"] = bw / (tot + 1)
    f["i_msg_ratio"] = flow_i_v / (tot + 1)
    f["s_msg_ratio"] = flow_s_v / (tot + 1)
    f["u_msg_ratio"] = flow_u_v / (tot + 1)
    f["i_over_u"] = flow_i_v / (flow_u_v + 1)
    f["u_over_s"] = flow_u_v / (flow_s_v + 1)
    f["apdu_cv"] = apdu_std / (apdu_mean + 1e-9)
    f["iat_regularity"] = iat_std / (iat_mean + 1e-9)
    f["bw_bytes_per_pkt"] = bw_apdu / (bw + 1)
    f["cot3_density"] = cot_counts[3] / (tot + 1)
    f["cot1_density"] = cot_counts[1] / (tot + 1)
    f["control_monitor_ratio"] = type_ctrl_v / (type_mon_v + 1)
    f["duration_per_pkt"] = dur / (tot + 1)
    f["apdu_fw_bw_ratio"] = fw_apdu / (bw_apdu + 1)
    f["fw_apdu_share"] = fw_apdu / (all_apdu + 1)
    f["iat_max_mean_ratio"] = iat_max / (iat_mean + 1e-9)
    f["rate_x_iat_max"] = pkt_rate * iat_max
    f["window_ratio"] = fw_win / (bw_win + 1)

    return f
