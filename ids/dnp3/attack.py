#!/usr/bin/env python3
"""
dnp3_attacker.py — Matches 7-class retrained model fingerprints
================================================================
Classes: DISABLE_UNSOLICITED, INIT_DATA, NORMAL, RECONNAISSANCE,
         REPLAY, RESTART, STOP_APP

HOW EACH ATTACK WORKS
──────────────────────
All attacks except RESTART:
    attack.py acts as a pydnp3 master and connects directly to the
    slave on port 20000.  The IDS sniffs port 20000 and sees the flow.

RESTART — proxy injection:
    The training PCAP shows the attacker injecting frames into the
    existing master↔slave TCP session on port 20000 (same source port,
    same connection).  A second TCP connection is always rejected by
    the slave.  We replicate this with a transparent TCP proxy:

        pydnp3-master ──→ proxy:20000 ──→ slave:20001
                               ↑
                      attacker injects RESTART frames here
                      on the slave-side socket

    The IDS sniffs port 20000 and sees one flow containing both the
    normal master traffic and the injected RESTART frames — exactly
    matching the training data.

    Before running RESTART, start the slave on port 20001:
        python slave.py --port 20001

    Then run:
        python attack.py RESTART
"""

import argparse
import logging
import select
import socket
import time
import threading

from pydnp3 import asiodnp3, asiopal, opendnp3, openpal

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [DNP3-ATK] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

SLAVE_PORT       = 20000   # proxy listens here; all other attacks connect here
SLAVE_REAL_PORT  = 20001   # slave listens here during RESTART capture
LOCAL_DNP3_ADDR  = 10
REMOTE_DNP3_ADDR = 1

CF_NONE      = opendnp3.ClassField(False, False, False, False)
CF_CLASS_0   = opendnp3.ClassField(True,  False, False, False)
CF_CLASS_123 = opendnp3.ClassField(False, True,  True,  True)
CF_CLASS_1   = opendnp3.ClassField(False, True,  False, False)
CF_ALL       = opendnp3.ClassField(True,  True,  True,  True)

# ── DNP3 CRC ──────────────────────────────────────────────────────────────────
def dnp3_crc(data: bytes) -> bytes:
    """CRC-16/DNP: poly=0xA6BC, init=0x0000, output inverted, little-endian."""
    crc = 0x0000
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    crc ^= 0xFFFF
    return bytes([crc & 0xFF, (crc >> 8) & 0xFF])

# ── Link-layer RESET_LINK_STATES frame ────────────────────────────────────────
# Sent once at session start to bring the outstation link layer to RESET state.
# Fields: start(2) len(1) ctrl(1) dst(2) src(2) CRC(2) = 10 bytes
# ctrl = 0xC0: DIR=1 PRM=1 FCB=0 FCV=0 FC=0 (RESET_LINK_STATES)
RESET_LINK_FRAME = bytes([0x05, 0x64, 0x05, 0xC0,
                           0x01, 0x00,   # dst = outstation 1
                           0x0A, 0x00])  # src = master 10
RESET_LINK_FRAME += dnp3_crc(RESET_LINK_FRAME)  # CRC over bytes 2-7


def generate_dnp3_read(fcb_bit: bool, seq: int) -> bytes:
    """
    Build an 18-byte DNP3 READ for all Analog Inputs (Grp30 Var0 Qual06).

    Layout (18 bytes):
      Link fixed header  8 B + CRC 2 B = 10 B
      APDU               6 B + CRC 2 B =  8 B
                                          ----
                                          18 B

    FC=3 UNCONFIRMED_USER_DATA — slave processes APDU immediately,
    no link-layer ACK round-trip required.
    FCB toggles every call so the slave treats each frame as a new
    request and replies with fresh analog data every time.
    """
    # ctrl: DIR=1(0x80) PRM=1(0x40) FCV=0 FC=3(0x03) = 0xC3; FCB = bit5 (0x20)
    control = 0xD3 if fcb_bit else 0xF3

    header     = bytes([0x05, 0x64, 0x0B, control,
                        0x01, 0x00,   # dst = outstation 1
                        0x0A, 0x00])  # src = master 10
    header_crc = dnp3_crc(header[2:8])

    transport = 0xC0 | (seq & 0x3F)   # FIR=1 FIN=1, seq in low 6 bits
    app_ctrl  = 0xC0 | (seq & 0x0F)   # FIR=1 FIN=1 CON=0 UNS=0, seq in low 4
    apdu      = bytes([transport, app_ctrl, 0x01, 0x1E, 0x00, 0x06])
    apdu_crc  = dnp3_crc(apdu)

    frame = header + header_crc + apdu + apdu_crc
    assert len(frame) == 18
    return frame


# ── Attack configuration ──────────────────────────────────────────────────────
ATTACK_CONFIG = {
    #                       class_field   interval_s  duration_s
    "NORMAL":               (CF_CLASS_1,   1.0,        30.0),
    "RESTART":              (CF_NONE,      1.85,      122.0),   # proxy injection
    "DISABLE_UNSOLICITED":  (CF_CLASS_1,   1.85,      120.0),
    "INIT_DATA":            (CF_ALL,       1.95,      105.0),
    "STOP_APP":             (CF_ALL,       1.90,       95.0),
    "REPLAY":               (CF_CLASS_1,   7.60,      190.0),
    "RECONNAISSANCE":       (CF_ALL,       0.01,        0.1),
}


# ── pydnp3 callbacks ──────────────────────────────────────────────────────────
class SOEHandler(opendnp3.ISOEHandler):
    def __init__(self):             super().__init__()
    def Start(self):                pass
    def End(self):                  pass
    def Process(self, info, values): log.debug("response gv=%s", info.gv)


class MasterApp(opendnp3.IMasterApplication):
    def __init__(self, connected_event):
        super().__init__()
        self._ev = connected_event

    def AssignClassDuringStartup(self): return False
    def OnReceiveIIN(self, iin):        pass
    def IsMaster(self):                 return True
    def GetTime(self):
        return opendnp3.UTCTimestamp(int(time.time() * 1000))
    def OnStateChange(self, value):     log.info("Stack state -> %s", value)
    def OnTaskStart(self, t, i):        pass
    def OnTaskComplete(self, info):     pass
    def OnClose(self):                  log.warning("TCP closed")
    def OnOpen(self):
        log.info("TCP connected")
        self._ev.set()


# ── Injecting TCP proxy (RESTART only) ───────────────────────────────────────
class InjectionProxy(threading.Thread):
    """
    Transparent TCP proxy that sits between pydnp3 master and the real slave.

    Binds SLAVE_PORT (20000) — the port the IDS sniffs and the pydnp3
    master connects to.  Forwards all master↔slave bytes unchanged so
    the normal DNP3 session works correctly.

    Every interval_s it also injects a fresh RESTART frame directly on
    the slave-side socket.  From the slave's perspective all traffic
    (master polls + injected frames) arrives on ONE connection from ONE
    source port — exactly matching the training PCAP.
    """

    def __init__(self, slave_ip: str, interval_s: float, duration_s: float,
                 proxy_ready: threading.Event):
        super().__init__(daemon=True)
        self.slave_ip   = slave_ip
        self.interval_s = interval_s
        self.duration_s = duration_s
        self._ready     = proxy_ready
        self.injected   = 0
        self.responses  = 0

    def run(self):
        # ── bind the proxy listener ───────────────────────────────────────────
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", SLAVE_PORT))
        srv.listen(1)
        log.info("[PROXY] Listening on :%d — waiting for pydnp3 master ...",
                 SLAVE_PORT)
        self._ready.set()   # unblock run_restart() so it can start the master

        master_sock, addr = srv.accept()
        srv.close()
        master_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        log.info("[PROXY] Master connected from %s:%d", *addr)

        # ── connect to the real slave on 20001 ────────────────────────────────
        slave_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        slave_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            slave_sock.connect((self.slave_ip, SLAVE_REAL_PORT))
        except OSError as exc:
            log.error("[PROXY] Cannot reach slave on port %d: %s",
                      SLAVE_REAL_PORT, exc)
            log.error("[PROXY] Did you start:  python slave.py --port %d ?",
                      SLAVE_REAL_PORT)
            master_sock.close()
            return
        log.info("[PROXY] Connected to real slave %s:%d",
                 self.slave_ip, SLAVE_REAL_PORT)

        # ── send RESET_LINK_STATES to initialise the link layer ───────────────
        slave_sock.sendall(RESET_LINK_FRAME)
        log.debug("[PROXY] -> RESET_LINK_STATES")
        time.sleep(0.1)
        slave_sock.settimeout(0.5)
        try:
            ack = slave_sock.recv(64)
            log.debug("[PROXY] <- link ACK (%d bytes)", len(ack))
        except (socket.timeout, OSError):
            pass
        slave_sock.settimeout(None)

        # ── forwarding + injection loop ───────────────────────────────────────
        start     = time.monotonic()
        deadline  = start + self.interval_s
        fcb_state = True    # first frame after RESET_LINK must have FCB=1
        app_seq   = 0

        log.info("[PROXY] Running for %.1f s, injecting every %.2f s ...",
                 self.duration_s, self.interval_s)

        try:
            while True:
                if time.monotonic() - start >= self.duration_s:
                    break

                # How long until the next injection (cap at 50 ms for responsiveness)
                wait = max(0.0, min(deadline - time.monotonic(), 0.05))

                readable, _, _ = select.select(
                    [master_sock, slave_sock], [], [], wait
                )

                for sock in readable:
                    try:
                        data = sock.recv(4096)
                    except OSError:
                        data = b""
                    if not data:
                        log.warning("[PROXY] Connection dropped")
                        return
                    if sock is master_sock:
                        # master → slave: forward transparently
                        slave_sock.sendall(data)
                    else:
                        # slave → master: forward transparently, count responses
                        master_sock.sendall(data)
                        self.responses += 1
                        log.debug("[PROXY] <- slave %d bytes", len(data))

                # ── inject when deadline arrives ──────────────────────────────
                if time.monotonic() >= deadline:
                    frame = generate_dnp3_read(fcb_state, app_seq)
                    try:
                        slave_sock.sendall(frame)
                        self.injected += 1
                        log.debug("[PROXY] injected #%d FCB=%d seq=%d",
                                  self.injected, fcb_state, app_seq)
                    except OSError as exc:
                        log.error("[PROXY] Inject failed: %s", exc)
                        break

                    fcb_state = not fcb_state
                    app_seq   = (app_seq + 1) % 16
                    deadline += self.interval_s

        finally:
            elapsed = time.monotonic() - start
            log.info("[PROXY] Done — injected=%d  slave_responses=%d  elapsed=%.1f s",
                     self.injected, self.responses, elapsed)
            master_sock.close()
            slave_sock.close()


# ── RESTART attack ────────────────────────────────────────────────────────────
def run_restart(target_ip: str, interval_s: float, duration_s: float):
    """
    Start the injection proxy, then connect a pydnp3 master to it.
    The proxy forwards master↔slave traffic and injects RESTART frames.
    """
    proxy_ready = threading.Event()
    proxy = InjectionProxy(target_ip, interval_s, duration_s, proxy_ready)
    proxy.start()

    # Wait until proxy is listening before starting the master
    if not proxy_ready.wait(timeout=5.0):
        log.error("Proxy failed to start — aborting")
        return

    connected = threading.Event()
    manager   = asiodnp3.DNP3Manager(1, asiodnp3.ConsoleLogger().Create())
    retry     = asiopal.ChannelRetry(
        openpal.TimeDuration().Seconds(1),
        openpal.TimeDuration().Seconds(5),
    )
    channel = manager.AddTCPClient(
        "atk-channel", opendnp3.levels.NOTHING, retry,
        "127.0.0.1", "0.0.0.0", SLAVE_PORT,   # connect to the proxy
        asiodnp3.PrintingChannelListener().Create(),
    )

    cfg = asiodnp3.MasterStackConfig()
    cfg.master.responseTimeout           = openpal.TimeDuration().Seconds(2)
    cfg.master.timeSyncMode              = getattr(opendnp3.TimeSyncMode, "None")
    cfg.master.disableUnsolOnStartup     = False
    cfg.master.unsolClassMask            = CF_NONE
    cfg.master.startupIntegrityClassMask = CF_NONE
    cfg.link.LocalAddr                   = LOCAL_DNP3_ADDR
    cfg.link.RemoteAddr                  = REMOTE_DNP3_ADDR
    cfg.link.KeepAliveTimeout            = openpal.TimeDuration().Seconds(10)

    master = channel.AddMaster(
        "attacker", SOEHandler(), MasterApp(connected), cfg
    )
    # Idle scan — keeps the pydnp3 session alive, adds no extra traffic
    master.AddClassScan(
        CF_NONE,
        openpal.TimeDuration().Milliseconds(int(interval_s * 1000)),
    )
    master.Enable()

    proxy.join()   # block until the injection window closes
    log.info("[RESTART] injected=%d  slave_responses=%d",
             proxy.injected, proxy.responses)
    manager.Shutdown()


# ── All other attacks ─────────────────────────────────────────────────────────
def run_pydnp3_attack(name: str, target_ip: str,
                      class_field, interval_s: float, duration_s: float):
    connected = threading.Event()
    manager   = asiodnp3.DNP3Manager(1, asiodnp3.ConsoleLogger().Create())
    retry     = asiopal.ChannelRetry(
        openpal.TimeDuration().Seconds(1),
        openpal.TimeDuration().Seconds(5),
    )
    channel = manager.AddTCPClient(
        "atk-channel", opendnp3.levels.NOTHING, retry,
        target_ip, "0.0.0.0", SLAVE_PORT,
        asiodnp3.PrintingChannelListener().Create(),
    )

    cfg = asiodnp3.MasterStackConfig()
    cfg.master.responseTimeout           = openpal.TimeDuration().Seconds(2)
    cfg.master.timeSyncMode              = getattr(opendnp3.TimeSyncMode, "None")
    cfg.master.disableUnsolOnStartup     = False
    cfg.master.unsolClassMask            = CF_NONE
    cfg.master.startupIntegrityClassMask = CF_NONE
    cfg.link.LocalAddr                   = LOCAL_DNP3_ADDR
    cfg.link.RemoteAddr                  = REMOTE_DNP3_ADDR
    cfg.link.KeepAliveTimeout            = openpal.TimeDuration().Seconds(10)

    master = channel.AddMaster(
        "attacker", SOEHandler(), MasterApp(connected), cfg
    )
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
def run_attack(name: str, target_ip: str):
    name = name.upper()
    if name not in ATTACK_CONFIG:
        log.error("Unknown attack '%s'. Choices: %s",
                  name, ", ".join(ATTACK_CONFIG))
        return

    class_field, interval_s, duration_s = ATTACK_CONFIG[name]

    log.info("Attack   : %s", name)
    log.info("Target   : %s:%d", target_ip, SLAVE_PORT)
    log.info("Interval : %.2f s  |  Duration: %.1f s", interval_s, duration_s)
    log.info("Expected : ~%d fwd packets", int(duration_s / interval_s))

    if name == "RESTART":
        log.info("Mode     : PROXY INJECTION  (%s:%d → real slave :%d)",
                 "127.0.0.1", SLAVE_PORT, SLAVE_REAL_PORT)
        log.info("Requires : slave running on port %d  "
                 "(python slave.py --port %d)", SLAVE_REAL_PORT, SLAVE_REAL_PORT)
        run_restart(target_ip, interval_s, duration_s)
    else:
        run_pydnp3_attack(name, target_ip, class_field, interval_s, duration_s)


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