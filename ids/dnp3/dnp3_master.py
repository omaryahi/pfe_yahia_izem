#!/usr/bin/env python3
"""
DNP3 Master — FINAL FIXED VERSION
====================================
Produces exactly 60 fwd + 60 bwd packets per 60-second flow so all
IDS features fall within the NORMAL training-data ranges.

═══════════════════════════════════════════════════════════════
BUGS FIXED (vs the previous "fixed" version)
═══════════════════════════════════════════════════════════════

BUG A ── TWO SCAN TASKS  (most impactful on packet count)
  Previous code added TWO scans:
    master.AddClassScan(CF_EVENTS, 1s)    →  60 READs in 60s
    master.AddClassScan(CF_ALL,    5s)    →  12 READs in 60s
  Plus pydnp3 startup integrity (CF_ALL) → +1 READ
  Total fwd READs = 73.  With slave CON-bit confirms: fwd = 144.
  FIX: single AddClassScan(CF_CLASS_1, 1s) + startupIntegrity=CF_NONE
       → exactly 60 READs, 0 extras.

BUG B ── unsolClassMask = CF_ALL
  Accepting unsolicited responses (func=0x82) mixed 0x82 into
  mostCommonRESP_FUNC_CODE.  After StandardScaler that feature
  shot to >70 σ above mean → model always predicted COLD_RESTART.
  FIX: unsolClassMask = CF_NONE  →  only solicited responses (0x81).

BUG C ── startupIntegrityClassMask = CF_ALL
  Even if only one extra integrity READ is sent, it increments
  TotalFwdPkts from 60 → 61 (borderline) and, more importantly,
  the integrity response carries Class-0 static data in a different
  object format that inflates TotLenbwdAPP above the NORMAL range.
  FIX: startupIntegrityClassMask = CF_NONE  →  skip startup integrity.

Usage:
    python dnp3_master_fixed.py              # loopback 127.0.0.1
    python dnp3_master_fixed.py --wifi       # WiFi NIC (wlp0s20f3)
    python dnp3_master_fixed.py --wifi --slave-ip 192.168.x.y
"""

import argparse
import fcntl
import logging
import socket
import struct
import time

from pydnp3 import asiodnp3, asiopal, opendnp3, openpal

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  [MASTER] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

# ── tunables ──────────────────────────────────────────────────────────────────
SLAVE_PORT       = 20000
MASTER_SRC_PORT  = 55050
LOCAL_DNP3_ADDR  = 10        # master    DNP3 address
REMOTE_DNP3_ADDR = 1         # outstation DNP3 address

# Single scan interval – one CLASS-1 READ per second → 60 fwd pkts per flow
CLASS_POLL_SEC = 1

WIFI_IFACE = "wlp0s20f3"    # change if your interface name differs

# ── ClassField shortcuts ──────────────────────────────────────────────────────
CF_NONE    = opendnp3.ClassField(False, False, False, False)
CF_CLASS_1 = opendnp3.ClassField(False, True,  False, False)   # Class 1 events only


# ── helper: get IPv4 of a NIC ─────────────────────────────────────────────────
def get_iface_ip(iface: str) -> str:
    SIOCGIFADDR = 0x8915
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        raw = fcntl.ioctl(
            s.fileno(), SIOCGIFADDR,
            struct.pack("256s", iface[:15].encode())
        )
        return socket.inet_ntoa(raw[20:24])
    except OSError as exc:
        raise SystemExit(
            f"Cannot read IP of '{iface}': {exc}\n"
            f"Is the interface up?  Try: ip addr show {iface}"
        ) from exc
    finally:
        s.close()


# ── pre-bind helper ───────────────────────────────────────────────────────────
def prebind_port(local_ip: str, local_port: int) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except AttributeError:
        pass
    s.bind((local_ip, local_port))
    log.info("Pre-bound %s:%d", local_ip, local_port)
    return s


# ── SOE handler ───────────────────────────────────────────────────────────────
class SOEHandler(opendnp3.ISOEHandler):
    """Keep alive in a named variable – pydnp3 holds a raw C++ pointer."""
    def __init__(self):
        super().__init__()

    def Start(self): pass
    def End(self):   pass

    def Process(self, info, values):
        log.info("◄ Response  gv=%-24s  qualifier=%s", str(info.gv), info.qualifier)
        try:
            for item in values:
                v       = item.value
                raw_val = getattr(v, "value", v)
                flags   = v.flags.value if hasattr(v, "flags") else 0
                log.info("    idx=%-3d  value=%-14s  flags=0x%02X",
                         item.index, raw_val, flags)
        except Exception as exc:
            log.debug("    (could not iterate values: %s)", exc)


# ── master application ────────────────────────────────────────────────────────
class MasterApp(opendnp3.IMasterApplication):
    """Keep alive in a named variable – same GC rule as SOEHandler."""
    def __init__(self, master_ip: str, slave_ip: str):
        super().__init__()
        self._master_ip = master_ip
        self._slave_ip  = slave_ip

    def AssignClassDuringStartup(self): return False
    def OnReceiveIIN(self, iin):
        if iin.LSB & 0x80:
            log.warning("IIN DEVICE_RESTART received from slave")
    def IsMaster(self):    return True
    def GetTime(self):     return opendnp3.UTCTimestamp(int(time.time() * 1000))
    def OnStateChange(self, value): log.info("Stack state → %s", value)
    def OnTaskStart(self, task_type, id_): pass
    def OnTaskComplete(self, info):        pass
    def OnClose(self): log.warning("TCP connection CLOSED — will retry …")
    def OnOpen(self):
        log.info("TCP OPEN  %s:%d → %s:%d",
                 self._master_ip, MASTER_SRC_PORT,
                 self._slave_ip,  SLAVE_PORT)


# ── main ──────────────────────────────────────────────────────────────────────
def main() -> None:
    parser = argparse.ArgumentParser(
        description="DNP3 Master – final fixed version (IDS-compatible)"
    )
    parser.add_argument(
        "--wifi", action="store_true",
        help=f"Bind to {WIFI_IFACE} instead of 127.0.0.1",
    )
    parser.add_argument(
        "--slave-ip", default=None,
        help="Override slave IP (default: same as master IP)",
    )
    args = parser.parse_args()

    if args.wifi:
        master_ip = get_iface_ip(WIFI_IFACE)
        log.info("WiFi mode — interface %s → IP %s", WIFI_IFACE, master_ip)
    else:
        master_ip = "127.0.0.1"
        log.info("Loopback mode — IP %s", master_ip)

    slave_ip = args.slave_ip if args.slave_ip else master_ip

    log.info("DNP3 Master  %s:%d → %s:%d  (dnp3 master=%d slave=%d)",
             master_ip, MASTER_SRC_PORT, slave_ip, SLAVE_PORT,
             LOCAL_DNP3_ADDR, REMOTE_DNP3_ADDR)

    _sock   = prebind_port(master_ip, MASTER_SRC_PORT)
    manager = asiodnp3.DNP3Manager(1, asiodnp3.ConsoleLogger().Create())

    retry = asiopal.ChannelRetry(
        openpal.TimeDuration().Seconds(1),
        openpal.TimeDuration().Seconds(5),
    )
    channel = manager.AddTCPClient(
        "master-channel",
        opendnp3.levels.NOTHING,
        retry,
        slave_ip,
        master_ip,
        SLAVE_PORT,
        asiodnp3.PrintingChannelListener().Create(),
    )

    cfg = asiodnp3.MasterStackConfig()
    cfg.master.responseTimeout = openpal.TimeDuration().Seconds(2)
    cfg.master.timeSyncMode    = getattr(opendnp3.TimeSyncMode, "None")

    # ── FIX A: no DISABLE_UNSOLICITED exchange at startup ─────────────────
    cfg.master.disableUnsolOnStartup = False

    # ── FIX B: ignore unsolicited responses (func=0x82) entirely ──────────
    # CF_ALL caused 0x82 frames to appear in bwd traffic, making
    # mostCommonRESP_FUNC_CODE = 130 instead of 129 → extreme after scaling.
    cfg.master.unsolClassMask = CF_NONE                         # was CF_ALL

    # ── FIX C: skip startup integrity poll ────────────────────────────────
    # One extra integrity READ inflates TotLenbwdAPP (Class-0 static data
    # in a different object format) and makes fwd count = 61 instead of 60.
    cfg.master.startupIntegrityClassMask = CF_NONE              # was CF_ALL

    cfg.link.LocalAddr        = LOCAL_DNP3_ADDR
    cfg.link.RemoteAddr       = REMOTE_DNP3_ADDR
    cfg.link.KeepAliveTimeout = openpal.TimeDuration().Seconds(10)

    # ── CRITICAL: keep handlers alive in named variables (GC safety) ──────
    soe_handler = SOEHandler()
    master_app  = MasterApp(master_ip, slave_ip)

    master = channel.AddMaster(
        "master",
        soe_handler,
        master_app,
        cfg,
    )

    # ── FIX A: SINGLE scan task, CLASS 1 only, every 1 second ─────────────
    # Previous code had TWO tasks: CF_EVENTS every 1s + CF_ALL every 5s.
    # Two tasks → 60+12 = 72 READs per 60s flow.
    # Each event response had CON=1 → 72 CONFIRMs from master.
    # Total fwd = 144 (limit: 62).  Single task → fwd = 60.
    master.AddClassScan(
        CF_CLASS_1,
        openpal.TimeDuration().Seconds(CLASS_POLL_SEC),
    )
    # NO second AddClassScan — one task only.

    master.Enable()
    log.info(
        "Master ENABLED — single Class-1 poll every %ds  "
        "(no startup integrity, no unsolicited, no confirms)",
        CLASS_POLL_SEC,
    )
    log.info("Expected IDS features: fwd≈60  bwd≈60  respFunc=129  no 0x82")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log.info("Shutting down …")
    finally:
        _sock.close()
        manager.Shutdown()
        log.info("Done.")


if __name__ == "__main__":
    main()