#!/usr/bin/env python3
import time
import json
import logging
import threading
import sys
import copy
import numpy as np
import joblib

from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Tuple, Optional, List

from tensorflow.keras.models import load_model
from scapy.all import sniff, IP, TCP, UDP, Ether, Raw, bind_layers
from scapy.layers.vxlan import VXLAN

# ─────────────────────────────────────────────────────────────────
#  CONFIG & LABELS
# ─────────────────────────────────────────────────────────────────

if len(sys.argv) != 2:
    print("Usage: python3 ids.py ids_config.json")
    sys.exit(1)

with open(sys.argv[1]) as f:
    CONFIG = json.load(f)

INTERFACES      = CONFIG["interfaces"]
MODEL_CFG       = CONFIG["models"]
PROTO_PORTS     = {502: "modbus", 20000: "dnp3", 2404: "iec104"}
CONF_THRESHOLD  = 0.85
NUM_WORKERS     = 6
FLOW_TIMEOUT    = 60
FLOW_EVAL_EVERY = 1

ATTACK_LABELS: Dict[str, List[str]] = {
    "modbus": ["Backdoor", "MITM", "Normal", "Port_Scanning"],
    "dnp3":   ["COLD_RESTART","DISABLE_UNSOLICITED","DNP3_ENUMERATE","DNP3_INFO",
                "INIT_DATA","NORMAL","REPLAY","STOP_APP","WARM_RESTART"],
    "iec104": ["C_CI","C_RD","C_RP","C_SC","C_SE","M_SP","NORMAL"],
}

# Labels that represent normal/benign traffic — everything else is an attack
NORMAL_LABELS = {"Normal", "NORMAL"}

# ─────────────────────────────────────────────────────────────────
#  LOGGING
# ─────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s  %(levelname)-8s  %(message)s"
)
log = logging.getLogger("IDS")

# suppress noisy libs
for _lib in ("scapy.runtime", "urllib3", "requests",
             "tensorflow", "keras", "absl"):
    logging.getLogger(_lib).setLevel(logging.WARNING)

# ─────────────────────────────────────────────────────────────────
#  UI
# ─────────────────────────────────────────────────────────────────

class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    WHITE  = "\033[97m"
    DIM    = "\033[2m"

def _bar(prob: float, width: int = 15) -> str:
    filled = int(max(0.0, min(1.0, prob)) * width)
    return "[" + "█" * filled + "░" * (width - filled) + "]"

def display_result(proto: str, src: str, dst: str,
                   label: str, confidence: float, is_attack: bool) -> None:
    sys.stdout.write("\r" + " " * 100 + "\r")
    pc = {"modbus": C.CYAN, "dnp3": C.YELLOW, "iec104": C.WHITE}.get(proto, C.WHITE)
    sc = C.RED if is_attack else C.GREEN
    status = f"{C.BOLD}{sc}{'⚠ ATTACK' if is_attack else '✓ NORMAL'}{C.RESET}"
    print(f"{C.DIM}─{C.RESET} {C.BOLD}{pc}{proto.upper():^8}{C.RESET} {status} "
          f"{C.DIM}{src} → {dst}{C.RESET} | {C.BOLD}{label}{C.RESET} "
          f"({confidence*100:.1f}%) {_bar(confidence)}")

# ─────────────────────────────────────────────────────────────────
#  FLOW STATE
# ─────────────────────────────────────────────────────────────────

@dataclass
class FlowState:
    proto:      str   = ""
    first_seen: float = field(default_factory=time.time)
    last_seen:  float = field(default_factory=time.time)
    last_eval:  float = 0.0
    fw_pkts:    List[int]   = field(default_factory=list)
    bw_pkts:    List[int]   = field(default_factory=list)
    fw_iat:     List[float] = field(default_factory=list)
    bw_iat:     List[float] = field(default_factory=list)
    raw_flags:  List[int]   = field(default_factory=list)
    fw_psh:  int = 0
    bw_psh:  int = 0
    ack_cnt: int = 0
    last_flags: int = 0

# ─────────────────────────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────────────────────────

def _stats(data: List[float]):
    """Returns (max, min, mean, std, var) or all zeros if empty."""
    if not data:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    a = np.array(data, dtype=np.float64)
    return float(a.max()), float(a.min()), float(a.mean()), float(a.std()), float(a.var())

def _sset(v: np.ndarray, idx: int, val: float) -> None:
    """Safe indexed assign — skips if out of range."""
    if 0 <= idx < len(v):
        v[idx] = float(val)

def _flag_count(flags: List[int], mask: int) -> int:
    return sum(1 for f in flags if f & mask)

# ─────────────────────────────────────────────────────────────────
#  FEATURE EXTRACTOR
# ─────────────────────────────────────────────────────────────────

class FeatureExtractor:
    """
    Builds a zero-padded feature vector of exactly `expected_size` elements.
    Indices are matched to those used during model training.
    """

    def extract(self, proto: str, f: FlowState,
                sport: int, dport: int,
                expected_size: int) -> np.ndarray:

        v   = np.zeros(expected_size, dtype=np.float32)
        dur = max(f.last_seen - f.first_seen, 1e-6)

        f_mx, f_mn, f_avg, f_sd, f_var = _stats(f.fw_pkts)
        b_mx, b_mn, b_avg, b_sd, b_var = _stats(f.bw_pkts)
        i_mx, i_mn, i_avg, i_sd, i_var = _stats(f.fw_iat + f.bw_iat)
        bi_mx, bi_mn, bi_avg, bi_sd, _  = _stats(f.bw_iat)
        fi_mx, fi_mn, fi_avg, fi_sd, _  = _stats(f.fw_iat)

        flags = f.raw_flags

        # ── MODBUS ──────────────────────────────────────────────
        if proto == "modbus":
            _sset(v,  0, float(f.ack_cnt))              # tcp.ack
            _sset(v,  1, float(dport))                  # tcp.dstport
            _sset(v,  2, float(_flag_count(flags, 0x04)))   # tcp.connection.rst
            _sset(v,  3, float(f.last_flags))           # tcp.flags
            _sset(v,  4, float(_flag_count(flags, 0x02)))   # tcp.seq (SYN proxy)
            _sset(v,  5, float(f.ack_cnt))              # tcp.ack_raw
            _sset(v,  6, float(_flag_count(flags, 0x02)))   # tcp.connection.syn
            _sset(v,  7, float(_flag_count(flags, 0x10)))   # tcp.flags.ack
            # 8  mqtt.msgtype  → 0 (not parsed at flow level)
            # 9  mqtt.len      → 0
            # 10 arp.hw.size   → 0
            _sset(v, 11, f_avg)                         # tcp.len (mean payload)
            # 12 mqtt.hdrflags → 0
            _sset(v, 13, float(_flag_count(flags, 0x01)))   # tcp.connection.fin
            # 14 mqtt.topic_len → 0
            _sset(v, 15, float(np.mean([c & 0xFFFF for c in flags]) if flags else 0))  # tcp.checksum proxy
            # 16 arp.opcode   → 0
            # 17-19 dns.*     → 0

        # ── DNP3 ────────────────────────────────────────────────
        elif proto == "dnp3":
            _sset(v,  0, float(sport))                  # frameSrc / source port
            _sset(v,  1, float(dport))                  # frameDst proxy
            _sset(v,  2, 6.0)                           # protocol = TCP
            _sset(v,  5, dur)                           # duration
            _sset(v,  6, float(len(f.fw_pkts)))         # TotFwdPkts
            _sset(v,  7, float(len(f.bw_pkts)))         # TotBwdPkts
            # DL fwd stats
            _sset(v, 14, f_mx)                          # DLfwdPktLenMAX
            _sset(v, 15, f_mn)                          # DLfwdPktLenMIN
            _sset(v, 16, f_avg)                         # DLfwdPktLenMEAN
            _sset(v, 17, f_sd)                          # DLfwdPktLenSTD
            # DL bwd stats
            _sset(v, 26, b_mx)                          # DLbwdPktLenMAX
            _sset(v, 27, b_mn)                          # DLbwdPktLenMIN
            _sset(v, 28, b_avg)                         # DLbwdPktLenMEAN
            _sset(v, 29, b_sd)                          # DLbwdPktLenSTD
            _sset(v, 30, b_var)                         # DLbwdPktLenVAR
            # bwd IAT
            _sset(v, 40, bi_avg)                        # bwdIAT_MEAN
            _sset(v, 41, bi_sd)                         # bwdIAT_STD
            _sset(v, 42, bi_mx)                         # bwdIAT_MAX
            _sset(v, 43, bi_mn)                         # bwdIAT_MIN
            # fwd IAT
            _sset(v, 44, fi_avg)                        # fwdIAT_MEAN
            _sset(v, 45, fi_sd)                         # fwdIAT_STD
            _sset(v, 46, fi_mx)                         # fwdIAT_MAX
            _sset(v, 47, fi_mn)                         # fwdIAT_MIN
            # misc
            _sset(v, 50, float(sum(f.bw_pkts)))         # TotLenbwdDL
            _sset(v, 51, float(sum(f.bw_pkts)) / dur)   # TRflowBytes/sec
            _sset(v, 52, float(sum(f.fw_iat)))           # TotalFwdIAT
            _sset(v, 53, b_var)                         # DLpktLenVAR proxy
            # idle / active (approximated via IAT variance)
            _sset(v, 60, i_avg)                         # IdleMEAN proxy
            _sset(v, 61, i_mx)                          # IdleMAX  proxy

        # ── IEC 104 ─────────────────────────────────────────────
        elif proto == "iec104":
            total_p = len(f.fw_pkts) + len(f.bw_pkts)
            _sset(v,  0, float(sport))                  # src port
            _sset(v,  1, float(dport))                  # dst port
            _sset(v, 26, total_p / dur)                 # pkt/sec
            _sset(v, 47, float(total_p))                # total pkts
            _sset(v, 53, dur)                           # duration
            _sset(v, 55, f_avg)                         # fw avg pkt len
            _sset(v, 56, f_mx)                          # fw max pkt len (APDU length max proxy)
            _sset(v, 57, b_avg)                         # bw avg pkt len
            _sset(v, 58, b_mx)                          # bw max pkt len
            _sset(v, 59, b_var)                         # bw pkt len var (bw APDU length var)
            _sset(v, 64, float(f.fw_psh))               # control frames proxy
            _sset(v, 65, float(f.bw_psh))               # monitor frames proxy
            _sset(v, 67, float(f.ack_cnt))              # ack count
            _sset(v, 70, i_avg)                         # flow IAT mean
            _sset(v, 71, i_mn)                          # flow IAT min
            _sset(v, 72, i_mx)                          # flow IAT max
            _sset(v, 73, i_sd)                          # flow IAT std
            # control/monitor ratio
            cm = float(f.fw_psh) / max(float(f.bw_psh), 1.0)
            _sset(v, 80, cm)                            # control_monitor_ratio
            _sset(v, 81, float(len(f.fw_pkts)))         # total fw packets
            win = float(len(f.fw_pkts)) / max(float(total_p), 1.0)
            _sset(v, 82, win)                           # window_ratio
            _sset(v, 83, f_var)                         # flow active time variance proxy

        return v

# ─────────────────────────────────────────────────────────────────
#  MODEL MANAGER
# ─────────────────────────────────────────────────────────────────

class ModelManager:
    def __init__(self):
        self.models    : Dict = {}
        self.scalers   : Dict = {}
        self.out_shape : Dict = {}
        self.in_shape  : Dict = {}

        for proto, cfg in MODEL_CFG.items():
            log.info(f"Loading {proto} model …")
            m = load_model(cfg["model"])
            self.models[proto]    = m
            self.out_shape[proto] = m.output_shape[-1]
            self.in_shape[proto]  = m.input_shape[-1]
            self.scalers[proto]   = joblib.load(cfg["scaler"]) if "scaler" in cfg else None
            log.info(f"  ✓ {proto}: input_shape={m.input_shape}  output_shape={m.output_shape}")

# ─────────────────────────────────────────────────────────────────
#  CLASSIFIER
# ─────────────────────────────────────────────────────────────────

class Classifier:
    def __init__(self, mm: ModelManager):
        self.mm = mm
        self.ex = FeatureExtractor()

    def classify(self, proto: str, flow: FlowState, sport: int, dport: int):
        try:
            expected = self.mm.in_shape[proto]
            feats    = self.ex.extract(proto, flow, sport, dport, expected).reshape(1, -1)

            log.debug(f"[{proto}] feats shape={feats.shape} "
                      f"nonzero={np.count_nonzero(feats)} "
                      f"first6={feats[0,:6].tolist()}")

            if self.mm.scalers[proto] is not None:
                feats = self.mm.scalers[proto].transform(feats)

            raw    = self.mm.models[proto].predict(feats, verbose=0)
            n_cls  = self.mm.out_shape[proto]
            labels = ATTACK_LABELS.get(proto, [])

            log.debug(f"[{proto}] raw output={raw[0].tolist()}")

            if n_cls == 1:
                p_atk  = float(raw[0][0])
                is_atk = p_atk >= CONF_THRESHOLD
                lbl    = (labels[1] if is_atk and len(labels) > 1 else labels[0]) \
                         if labels else ("Attack" if is_atk else "Normal")
                return lbl, (p_atk if is_atk else 1.0 - p_atk), is_atk

            idx    = int(np.argmax(raw[0]))
            lbl    = labels[idx] if idx < len(labels) else f"Class-{idx}"
            is_atk = lbl not in NORMAL_LABELS   # ← correct: name-based, not index-based
            return lbl, float(raw[0][idx]), is_atk

        except Exception as e:
            log.error(f"[{proto}] classify error: {e}", exc_info=True)
            return None

# ─────────────────────────────────────────────────────────────────
#  IDS ENGINE
# ─────────────────────────────────────────────────────────────────

class IDS:

    def __init__(self):
        self.mm   = ModelManager()
        self.clf  = Classifier(self.mm)
        self.flows: Dict[Tuple, FlowState] = defaultdict(FlowState)
        self.lock = threading.Lock()

        self._raw_count   = 0
        self._vxlan_count = 0
        self._proto_counts: Dict[str, int] = defaultdict(int)

        self.executor = ThreadPoolExecutor(max_workers=NUM_WORKERS)

        # ensure VXLAN is bound on both directions
        bind_layers(UDP, VXLAN, dport=4789)
        bind_layers(UDP, VXLAN, sport=4789)

        threading.Thread(target=self._ticker_loop, daemon=True).start()
        threading.Thread(target=self._cleanup_loop, daemon=True).start()

    # ── decapsulation ────────────────────────────────────────────

    def _decap(self, pkt) -> Optional[object]:
        """
        Strips VXLAN encapsulation if present and returns the inner packet.
        Returns the original packet unchanged if no encapsulation is found.
        Returns None on parse failure.
        """
        # ── Case A: Scapy already decoded VXLAN ──
        if pkt.haslayer(VXLAN):
            self._vxlan_count += 1
            try:
                inner = Ether(bytes(pkt[VXLAN].payload))
                log.debug(f"VXLAN decap (case A): inner={inner.summary()}")
                return inner
            except Exception as e:
                log.warning(f"VXLAN case-A parse error: {e}")
                return None

        # ── Case B: UDP port 4789 but no VXLAN layer ──
        if pkt.haslayer(UDP):
            udp = pkt[UDP]
            if udp.dport == 4789 or udp.sport == 4789:
                self._vxlan_count += 1
                raw = bytes(udp.payload)
                if len(raw) > 8:
                    try:
                        inner = Ether(raw[8:])   # skip 8-byte VXLAN header
                        log.debug(f"VXLAN decap (case B): inner={inner.summary()}")
                        return inner
                    except Exception as e:
                        log.warning(f"VXLAN case-B parse error: {e}")
                        return None

        # ── Case C: plain packet ──
        return pkt

    # ── main packet handler ──────────────────────────────────────

    def packet_callback(self, pkt) -> None:
        self._raw_count += 1

        inner = self._decap(pkt)
        if inner is None:
            return

        if not (inner.haslayer(IP) and inner.haslayer(TCP)):
            return

        sport = inner[TCP].sport
        dport = inner[TCP].dport
        proto = PROTO_PORTS.get(dport) or PROTO_PORTS.get(sport)
        if not proto:
            return

        log.debug(f"PKT {proto}  {inner[IP].src}:{sport} → {inner[IP].dst}:{dport}  len={len(inner)}")
        self._proto_counts[proto] += 1

        src_ip, dst_ip = inner[IP].src, inner[IP].dst
        k  = (src_ip, dst_ip, sport, dport)
        rk = (dst_ip, src_ip, dport, sport)

        with self.lock:
            if k in self.flows:
                ak, direct = k, "fw"
            elif rk in self.flows:
                ak, direct = rk, "bw"
            else:
                ak, direct = k, "fw"

            f   = self.flows[ak]
            now = time.time()
            iat = now - f.last_seen if f.last_seen != f.first_seen else 0.0
            f.proto     = proto
            f.last_seen = now

            plen = len(inner)
            flags = int(inner[TCP].flags)

            if direct == "fw":
                f.fw_pkts.append(plen)
                f.fw_iat.append(iat)
            else:
                f.bw_pkts.append(plen)
                f.bw_iat.append(iat)

            if flags & 0x08:
                if direct == "fw": f.fw_psh += 1
                else:              f.bw_psh += 1
            if flags & 0x10:
                f.ack_cnt += 1
            f.last_flags = flags
            f.raw_flags.append(flags)

            total = len(f.fw_pkts) + len(f.bw_pkts)

        if total % FLOW_EVAL_EVERY == 0:
            self._submit_eval(proto, ak, sport, dport)

    # ── worker ───────────────────────────────────────────────────

    def _submit_eval(self, proto: str, key: Tuple, sport: int, dport: int) -> None:
        with self.lock:
            f    = self.flows[key]
            snap = copy.copy(f)
            snap.fw_pkts    = list(f.fw_pkts)
            snap.bw_pkts    = list(f.bw_pkts)
            snap.fw_iat     = list(f.fw_iat)
            snap.bw_iat     = list(f.bw_iat)
            snap.raw_flags  = list(f.raw_flags)
            f.last_eval     = time.time()
        self.executor.submit(self._analyse, proto, key, snap, sport, dport)

    def _analyse(self, proto: str, key: Tuple,
                 flow: FlowState, sport: int, dport: int) -> None:
        res = self.clf.classify(proto, flow, sport, dport)
        if res:
            display_result(proto, key[0], key[1], *res)

    # ── cleanup ──────────────────────────────────────────────────

    def _cleanup_loop(self) -> None:
        while True:
            time.sleep(10)
            now = time.time()
            with self.lock:
                before = len(self.flows)
                self.flows = defaultdict(FlowState, {
                    k: v for k, v in self.flows.items()
                    if now - v.last_seen < FLOW_TIMEOUT
                })
                after = len(self.flows)
            if before != after:
                log.debug(f"Cleanup: removed {before - after} stale flows")

    # ── ticker ───────────────────────────────────────────────────

    def _ticker_loop(self) -> None:
        while True:
            time.sleep(5)
            counts = " | ".join(f"{k}:{v}" for k, v in self._proto_counts.items())
            line = (f"\r{C.DIM}[{time.strftime('%H:%M:%S')}]  "
                    f"raw={self._raw_count}  vxlan={self._vxlan_count}  "
                    f"{counts or 'no OT traffic yet'}  — listening...{C.RESET}   ")
            sys.stdout.write(line)
            sys.stdout.flush()

    # ── start ────────────────────────────────────────────────────

    def start(self) -> None:
        log.info(f"Sniffing on: {INTERFACES}")
        bpf = "udp port 4789 or tcp port 502 or tcp port 20000 or tcp port 2404"
        log.info(f"BPF: {bpf}")
        try:
            sniff(iface=INTERFACES, prn=self.packet_callback, store=False, filter=bpf)
        except KeyboardInterrupt:
            log.info("Stopped by user.")
        finally:
            log.info(f"Summary — raw={self._raw_count}  "
                     f"vxlan={self._vxlan_count}  "
                     f"by_proto={dict(self._proto_counts)}  "
                     f"active_flows={len(self.flows)}")


if __name__ == "__main__":
    IDS().start()