#!/usr/bin/env python3

import argparse
import fcntl
import logging
import random
import socket
import struct
import time

from pydnp3 import asiodnp3, asiopal, opendnp3

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  [SLAVE]  %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

# Default port — override with --port 20001 when running alongside the
# RESTART attack proxy (which binds 20000 and forwards here on 20001).
SLAVE_PORT      = 20001
LOCAL_DNP3_ADDR = 1
REMOTE_DNP3_ADDR = 10

NUM_ANALOG      = 2
UPDATE_INTERVAL = 1.37

WIFI_IFACE = "wlp0s20f3"


def get_iface_ip(iface: str) -> str:
    SIOCGIFADDR = 0x8915
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        raw = fcntl.ioctl(
            s.fileno(), SIOCGIFADDR,
            struct.pack("256s", iface[:15].encode())
        )
        return socket.inet_ntoa(raw[20:24])
    finally:
        s.close()


class OutstationApp(opendnp3.IOutstationApplication):
    def SupportsWriteAbsoluteTime(self): return False
    def WriteAbsoluteTime(self, t):      return False
    def SupportsAssignClass(self):       return False
    def RecordClassAssignment(self, *a): pass
    def GetApplicationIIN(self):         return opendnp3.ApplicationIIN()
    def ColdRestartSupport(self):        return opendnp3.RestartMode.UNSUPPORTED
    def WarmRestartSupport(self):        return opendnp3.RestartMode.UNSUPPORTED
    def ColdRestart(self):               return 0
    def WarmRestart(self):               return 0


def push_updates(outstation, cycle):
    ts      = opendnp3.DNPTime(int(time.time() * 1000))
    builder = asiodnp3.UpdateBuilder()
    for i in range(NUM_ANALOG):
        val  = round(random.uniform(0, 100), 3)
        flag = opendnp3.Flags(opendnp3.AnalogQuality.ONLINE)
        builder.Update(
            opendnp3.Analog(val, flag, ts),
            i,
            opendnp3.EventMode.Detect,
        )
    outstation.Apply(builder.Build())


def configure_database(cfg):
    for i in range(NUM_ANALOG):
        cfg.dbConfig.analog[i].clazz    = opendnp3.PointClass.Class1
        cfg.dbConfig.analog[i].deadband = 0.0
    log.info("Database configured: %d analog points", NUM_ANALOG)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--wifi",  action="store_true",
                        help="Bind to WiFi interface instead of loopback")
    parser.add_argument("--port",  type=int, default=SLAVE_PORT,
                        help=f"TCP port to listen on (default: {SLAVE_PORT}). "
                             "Use 20001 when the RESTART attack proxy is running.")
    args = parser.parse_args()

    slave_ip = get_iface_ip(WIFI_IFACE) if args.wifi else "127.0.0.1"
    port     = args.port

    log.info("Starting on %s:%d  (DNP3 local=%d remote=%d)",
             slave_ip, port, LOCAL_DNP3_ADDR, REMOTE_DNP3_ADDR)

    manager = asiodnp3.DNP3Manager(1)
    channel = manager.AddTCPServer(
        "server",
        opendnp3.levels.NOTHING,
        asiopal.ChannelRetry.Default(),
        slave_ip,
        port,
        asiodnp3.PrintingChannelListener().Create(),
    )

    db_sizes           = opendnp3.DatabaseSizes()
    db_sizes.numAnalog = NUM_ANALOG
    cfg                = asiodnp3.OutstationStackConfig(db_sizes)

    configure_database(cfg)

    cfg.outstation.params.allowUnsolicited = False
    cfg.link.LocalAddr  = LOCAL_DNP3_ADDR
    cfg.link.RemoteAddr = REMOTE_DNP3_ADDR

    outstation = channel.AddOutstation(
        "outstation",
        opendnp3.SimpleCommandHandler(opendnp3.CommandStatus.SUCCESS),
        OutstationApp(),
        cfg,
    )
    outstation.Enable()
    log.info("Outstation enabled on port %d", port)

    cycle = 0
    try:
        while True:
            cycle += 1
            push_updates(outstation, cycle)
            time.sleep(UPDATE_INTERVAL)
    except KeyboardInterrupt:
        pass
    finally:
        manager.Shutdown()


if __name__ == "__main__":
    main()