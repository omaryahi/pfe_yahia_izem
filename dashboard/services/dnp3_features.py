"""
DNP3 flow feature extraction (50 features).

Adapted from dnp3/test.py -- matches the retrained 50-feature / 7-class model.

Records format:
    (timestamp: float, direction: 'fwd'|'bwd', eth_src: str, eth_dst: str, frame: dict)
"""
import math
import logging
from collections import defaultdict

logger = logging.getLogger(__name__)

DNP3_PORT = 20000
ACTIVE_IDLE_THRESH = 0.1

FEATURE_COLS = [
    "Protocol", "duration",
    "TotalFwdPkts", "TotalBwdPkts",
    "DLfwdPktLenMAX", "DLfwdPktLenMIN", "DLfwdPktLenMEAN", "DLfwdPktLenSTD",
    "TRfwdPktLenMAX", "TRfwdPktLenMIN", "TRfwdPktLenMEAN", "TRfwdPktLenSTD",
    "DLbwdPktLenMAX", "DLbwdPktLenMIN", "DLbwdPktLenMEAN",
    "TRbwdPktLenMAX", "TRbwdPktLenMIN", "TRbwdPktLenMEAN",
    "DLflowBytes/sec", "FlowPkts/sec",
    "FlowIAT_MEAN", "FlowIAT_STD", "FlowIAT_MAX", "FlowIAT_MIN",
    "fwdIAT_MEAN", "fwdIAT_STD", "fwdIAT_MAX", "fwdIAT_MIN",
    "bwdIAT_MEAN", "bwdIAT_STD",
    "fwdPkts/sec", "bwdPkts/sec",
    "DLpktLenMEAN", "DLpktLenMIN", "DLpktLenMAX", "DLpktLenSTD",
    "TRpktLenMEAN", "TRpktLenMIN", "TRpktLenMAX", "TRpktLenSTD",
    "ActiveMEAN", "IdleMEAN", "IdleMAX",
    "frameSrc", "frameDst",
    "TotPktsInFlow",
    "mostCommonREQ_FUNC_CODE", "mostCommonRESP_FUNC_CODE",
    "pktsFromMASTER", "pktsFromSLAVE",
]

TIME_FEATURES = {
    "duration",
    "FlowIAT_MEAN", "FlowIAT_STD", "FlowIAT_MAX", "FlowIAT_MIN",
    "fwdIAT_MEAN", "fwdIAT_STD", "fwdIAT_MAX", "fwdIAT_MIN",
    "bwdIAT_MEAN", "bwdIAT_STD",
    "IdleMEAN", "IdleMAX", "ActiveMEAN",
}


def is_master(control: int) -> bool:
    return bool(control & 0x80)


def stats(values: list) -> tuple:
    if not values:
        return 0, 0, 0, 0
    n = len(values)
    vmax = max(values)
    vmin = min(values)
    mean = sum(values) / n
    if n == 1:
        return vmax, vmin, mean, -1.0
    std = math.sqrt(sum((x - mean) ** 2 for x in values) / n)
    return vmax, vmin, mean, std


def most_common(lst: list):
    return max(set(lst), key=lst.count) if lst else 0


def active_idle_stats(times: list, threshold: float = ACTIVE_IDLE_THRESH):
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


def compute_features(flow_key: tuple, records: list) -> dict:
    src_ip, dst_ip, src_port, dst_port, proto = flow_key

    fwd = [(t, es, ed, f) for t, d, es, ed, f in records if d == "fwd"]
    bwd = [(t, es, ed, f) for t, d, es, ed, f in records if d == "bwd"]

    all_times = sorted(t for t, *_ in records)
    fwd_times = sorted(t for t, *_ in fwd)
    bwd_times = sorted(t for t, *_ in bwd)
    duration = (all_times[-1] - all_times[0]) if len(all_times) > 1 else 0

    def iat_list(ts):
        return [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]

    all_iat = iat_list(all_times)
    fwd_iat = iat_list(fwd_times)
    bwd_iat = iat_list(bwd_times)

    def layer_sizes(pkt_list, layer):
        key = {
            "dl": "dl_declared_len",
            "tr": "tr_payload_len",
            "app": "app_payload_len",
        }[layer]
        return [f[key] for _, _, _, f in pkt_list if f and key in f]

    fd = layer_sizes(fwd, "dl");  bd = layer_sizes(bwd, "dl")
    ft = layer_sizes(fwd, "tr");  bt = layer_sizes(bwd, "tr")
    ad = fd + bd
    at_ = ft + bt

    master_pkts = slave_pkts = 0
    req_funcs = []
    resp_funcs = []

    frame_src = frame_dst = 0
    frame_addr_latched = False

    for _, d, _, _, f in records:
        if f is None:
            continue
        ctrl = f.get("control", 0)
        if is_master(ctrl):
            master_pkts += 1
        else:
            slave_pkts += 1
        fc = f.get("func_code")
        if fc is not None:
            (resp_funcs if f.get("is_response", False) else req_funcs).append(fc)
        if not frame_addr_latched and d == "fwd" and "dl_src" in f:
            frame_src = int(f["dl_src"])
            frame_dst = int(f["dl_dst"])
            frame_addr_latched = True

    if not frame_addr_latched:
        for _, _, _, _, f in records:
            if f and "dl_src" in f:
                frame_src = int(f["dl_src"])
                frame_dst = int(f["dl_dst"])
                break

    dlA = stats(ad); trA = stats(at_)
    dlF = stats(fd); trF = stats(ft)
    dlB = stats(bd); trB = stats(bt)
    ia = stats(all_iat); fia = stats(fwd_iat); bia = stats(bwd_iat)
    act, idl = active_idle_stats(all_times)
    acS = stats(act); idS = stats(idl)

    nf = len(fwd); nb = len(bwd); total = nf + nb

    def bps(s):
        return s / duration if duration > 0 else 0

    fmap = {}
    fmap["Protocol"] = proto
    fmap["duration"] = duration
    fmap["TotalFwdPkts"] = nf
    fmap["TotalBwdPkts"] = nb
    fmap["DLfwdPktLenMAX"] = dlF[0]; fmap["DLfwdPktLenMIN"] = dlF[1]
    fmap["DLfwdPktLenMEAN"] = dlF[2]; fmap["DLfwdPktLenSTD"] = dlF[3]
    fmap["TRfwdPktLenMAX"] = trF[0]; fmap["TRfwdPktLenMIN"] = trF[1]
    fmap["TRfwdPktLenMEAN"] = trF[2]; fmap["TRfwdPktLenSTD"] = trF[3]
    fmap["DLbwdPktLenMAX"] = dlB[0]; fmap["DLbwdPktLenMIN"] = dlB[1]
    fmap["DLbwdPktLenMEAN"] = dlB[2]
    fmap["TRbwdPktLenMAX"] = trB[0]; fmap["TRbwdPktLenMIN"] = trB[1]
    fmap["TRbwdPktLenMEAN"] = trB[2]
    fmap["DLflowBytes/sec"] = bps(sum(ad))
    fmap["FlowPkts/sec"] = bps(total)
    fmap["FlowIAT_MEAN"] = ia[2]; fmap["FlowIAT_STD"] = ia[3]
    fmap["FlowIAT_MAX"] = ia[0]; fmap["FlowIAT_MIN"] = ia[1]
    fmap["fwdIAT_MEAN"] = fia[2]; fmap["fwdIAT_STD"] = fia[3]
    fmap["fwdIAT_MAX"] = fia[0]; fmap["fwdIAT_MIN"] = fia[1]
    fmap["bwdIAT_MEAN"] = bia[2]; fmap["bwdIAT_STD"] = bia[3]
    fmap["fwdPkts/sec"] = bps(nf)
    fmap["bwdPkts/sec"] = bps(nb)
    fmap["DLpktLenMEAN"] = dlA[2]; fmap["DLpktLenMIN"] = dlA[1]
    fmap["DLpktLenMAX"] = dlA[0]; fmap["DLpktLenSTD"] = dlA[3]
    fmap["TRpktLenMEAN"] = trA[2]; fmap["TRpktLenMIN"] = trA[1]
    fmap["TRpktLenMAX"] = trA[0]; fmap["TRpktLenSTD"] = trA[3]
    fmap["ActiveMEAN"] = acS[2]
    fmap["IdleMEAN"] = idS[2]; fmap["IdleMAX"] = idS[0]
    fmap["frameSrc"] = frame_src; fmap["frameDst"] = frame_dst
    fmap["TotPktsInFlow"] = total
    fmap["mostCommonREQ_FUNC_CODE"] = most_common(req_funcs)
    fmap["mostCommonRESP_FUNC_CODE"] = most_common(resp_funcs)
    fmap["pktsFromMASTER"] = master_pkts
    fmap["pktsFromSLAVE"] = slave_pkts
    return fmap
