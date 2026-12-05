#!/usr/bin/env python3
"""
dnp3_attacker.py — Matches 7-class retrained model fingerprints
================================================================
Classes: DISABLE_UNSOLICITED, INIT_DATA, NORMAL, RECONNAISSANCE,
         REPLAY, RESTART, STOP_APP

KEY INSIGHT
─────────────────────
Previous versions used Scapy raw packets or raw sockets.
pydnp3 outstation maintains an internal DNP3 session state machine.
It only generates DNP3 application responses (FC=129) to requests
that arrive through a properly established pydnp3 TCP session —
raw bytes on a socket are TCP-acked but DNP3-ignored.

SOLUTION: use pydnp3 master stack (identical to dnp3_master.py)
but drive it with attack-class timing via AddClassScan intervals
and control how long it runs to hit the target packet counts.

Attack classes are implemented by varying:
  - Scan interval  → controls fwdIAT_MEAN
  - Run duration   → controls TotalFwdPkts
  - Frame size     → controlled by ClassField / scan type
"""

import argparse, logging, socket, struct, fcntl, time, threading
from pydnp3 import asiodnp3, asiopal, opendnp3, openpal

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [DNP3-ATK] %(message)s",
                    datefmt="%H:%M:%S")
log = logging.getLogger(__name__)

SLAVE_PORT       = 20000
LOCAL_DNP3_ADDR  = 10       # master DNP3 address
REMOTE_DNP3_ADDR = 1        # slave  DNP3 address
WIFI_IFACE       = "wlp0s20f3"

CF_NONE    = opendnp3.ClassField(False, False, False, False)
CF_CLASS_1 = opendnp3.ClassField(False, True,  False, False)
CF_ALL     = opendnp3.ClassField(True,  True,  True,  True)

# ── Attack configuration ──────────────────────────────────────────────────────
# Each entry: (scan_class, scan_interval_s, run_duration_s)
# scan_interval_s → fwdIAT_MEAN
# run_duration_s  → controls TotalFwdPkts ≈ run_duration / scan_interval
#
# Class              fwdIAT range (µs)   TotalFwdPkts range
# NORMAL             0–12 s              1–62
# RESTART            1.8–1.9 s           60–67
# DISABLE_UNSOLICITED 1.8–1.9 s          62–67
# INIT_DATA          1.9–2.0 s           43–65
# STOP_APP           1.8–2.0 s           34–64
# REPLAY             2.0–120 s           2–50
# RECONNAISSANCE     ~0 s                1

ATTACK_CONFIG = {
    #                    class_field  interval_s  duration_s
    "NORMAL":               (CF_CLASS_1, 1.0,   30.0),   # 30 pkts,  1.0s IAT
    "RESTART":              (CF_CLASS_1, 1.85, 116.0),   # 63 pkts,  1.85s IAT
    "DISABLE_UNSOLICITED":  (CF_CLASS_1, 1.85, 120.0),   # 65 pkts,  1.85s IAT
    "INIT_DATA":            (CF_ALL,     1.95, 105.0),   # 54 pkts,  1.95s IAT
    "STOP_APP":             (CF_ALL,     1.90,  95.0),   # 50 pkts,  1.90s IAT
    "REPLAY":               (CF_CLASS_1, 7.60, 190.0),   # 25 pkts,  7.60s IAT
    "RECONNAISSANCE":       (CF_ALL,     0.01,   0.1),   # 1  pkt,   ~0s  IAT
}


# ── Minimal SOE handler ───────────────────────────────────────────────────────
class SOEHandler(opendnp3.ISOEHandler):
    def __init__(self):
        super().__init__()
    def Start(self): pass
    def End(self):   pass
    def Process(self, info, values):
        log.debug("← response gv=%s", info.gv)


# ── Minimal master application ────────────────────────────────────────────────
class MasterApp(opendnp3.IMasterApplication):
    def __init__(self):
        super().__init__()
    def AssignClassDuringStartup(self): return False
    def OnReceiveIIN(self, iin):        pass
    def IsMaster(self):                 return True
    def GetTime(self):                  return opendnp3.UTCTimestamp(int(time.time() * 1000))
    def OnStateChange(self, value):     log.info("Stack state → %s", value)
    def OnTaskStart(self, t, i):        pass
    def OnTaskComplete(self, info):     pass
    def OnClose(self):                  log.warning("TCP closed")
    def OnOpen(self):                   log.info("TCP connected to slave")


# ── Attack runner ─────────────────────────────────────────────────────────────
def run_attack(name: str, target_ip: str):
    name = name.upper()
    if name not in ATTACK_CONFIG:
        log.error("Unknown attack '%s'. Choices: %s", name, ", ".join(ATTACK_CONFIG))
        return

    class_field, interval_s, duration_s = ATTACK_CONFIG[name]
    expected_pkts = int(duration_s / interval_s)

    log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    log.info("Attack   : %s", name)
    log.info("Target   : %s:%d", target_ip, SLAVE_PORT)
    log.info("Interval : %.2f s  |  Duration: %.1f s", interval_s, duration_s)
    log.info("Expected : ~%d fwd packets", expected_pkts)
    log.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")

    # ── Build pydnp3 manager + channel (identical pattern to master.py) ───
    manager = asiodnp3.DNP3Manager(1, asiodnp3.ConsoleLogger().Create())

    retry = asiopal.ChannelRetry(
        openpal.TimeDuration().Seconds(1),
        openpal.TimeDuration().Seconds(5),
    )
    channel = manager.AddTCPClient(
        "atk-channel",
        opendnp3.levels.NOTHING,
        retry,
        target_ip,          # slave IP
        "0.0.0.0",          # local bind (any)
        SLAVE_PORT,
        asiodnp3.PrintingChannelListener().Create(),
    )

    cfg = asiodnp3.MasterStackConfig()
    cfg.master.responseTimeout       = openpal.TimeDuration().Seconds(2)
    cfg.master.timeSyncMode          = getattr(opendnp3.TimeSyncMode, "None")
    cfg.master.disableUnsolOnStartup = False
    cfg.master.unsolClassMask        = CF_NONE   # no unsolicited (keeps respFunc=129)
    cfg.master.startupIntegrityClassMask = CF_NONE  # no extra startup poll

    cfg.link.LocalAddr        = LOCAL_DNP3_ADDR
    cfg.link.RemoteAddr       = REMOTE_DNP3_ADDR
    cfg.link.KeepAliveTimeout = openpal.TimeDuration().Seconds(10)

    # Keep handlers in named vars — pydnp3 holds raw C++ pointers
    soe_handler = SOEHandler()
    master_app  = MasterApp()

    master = channel.AddMaster(
        "attacker",
        soe_handler,
        master_app,
        cfg,
    )

    # ── Single scan at attack interval ────────────────────────────────────
    master.AddClassScan(
        class_field,
        openpal.TimeDuration().Milliseconds(int(interval_s * 1000)),
    )

    master.Enable()
    log.info("Master enabled — running for %.1f s ...", duration_s)

    time.sleep(duration_s)

    log.info("Done : %s — shutting down", name)
    manager.Shutdown()


# ── Entry point ───────────────────────────────────────────────────────────────
def main():
    p = argparse.ArgumentParser(
        description="DNP3 attack simulator — pydnp3-based, 7-class model"
    )
    p.add_argument("type",
                   help="Attack class: " + ", ".join(ATTACK_CONFIG))
    p.add_argument("--target", default="127.0.0.1",
                   help="Target IP (default: 127.0.0.1)")
    args = p.parse_args()

    run_attack(args.type, args.target)


if __name__ == "__main__":
    main()