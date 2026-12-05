import os
import sys
from datetime import datetime
from typing import Optional, Callable

from config import CAPTURE_INTERFACE, MODBUS_PORT, IEC104_PORT, DNP3_PORT

from services.event_bus import RawPacketEvent

HAS_SCAPY = False
try:
    from scapy.all import sniff, IP, TCP, Ether, conf as scapy_conf
    HAS_SCAPY = True
except ImportError:
    pass


def list_interfaces() -> list[str]:
    """Return available network interfaces for capture."""
    if not HAS_SCAPY:
        return ["any"]
    try:
        interfaces = [iface.name for iface in scapy_conf.ifaces.values()
                      if iface.name]
        interfaces.sort()
        if interfaces:
            return ["any"] + interfaces
    except Exception:
        pass
    return ["any"]


MODBUS_SCAN_PORTS = {500, 501, 503, 504}


def extract_packet_fields(pkt) -> Optional[dict]:
    if not HAS_SCAPY:
        return None

    if not pkt.haslayer(IP) or not pkt.haslayer(TCP):
        return None

    eth_src = pkt[Ether].src if pkt.haslayer(Ether) else ""
    eth_dst = pkt[Ether].dst if pkt.haslayer(Ether) else ""
    ip = pkt[IP]
    tcp = pkt[TCP]
    src_port = int(tcp.sport)
    dst_port = int(tcp.dport)
    target_ports = {MODBUS_PORT, IEC104_PORT, DNP3_PORT} | MODBUS_SCAN_PORTS
    if src_port not in target_ports and dst_port not in target_ports:
        return None

    if MODBUS_PORT in (src_port, dst_port) or src_port in MODBUS_SCAN_PORTS or dst_port in MODBUS_SCAN_PORTS:
        proto = "Modbus"
    elif IEC104_PORT in (src_port, dst_port):
        proto = "IEC104"
    elif DNP3_PORT in (src_port, dst_port):
        proto = "DNP3"
    else:
        proto = ""

    return {
        "protocol": proto,
        "timestamp": datetime.fromtimestamp(float(pkt.time)),
        "src_ip": ip.src,
        "dst_ip": ip.dst,
        "src_port": src_port,
        "dst_port": dst_port,
        "payload": bytes(tcp.payload),
        "packet_len": len(bytes(tcp.payload)),
        "tcp_flags": int(tcp.flags),
        "tcp_window": int(tcp.window),
        "tcp_seq": int(tcp.seq),
        "tcp_ack": int(tcp.ack),
        "tcp_checksum": int(tcp.chksum),
        "eth_src": eth_src,
        "eth_dst": eth_dst,
        "ip_ttl": int(ip.ttl),
    }


class CaptureEngine:
    """Scapy-based live packet capture in a daemon thread.

    Calls on_packet callback for each captured packet instead of
    publishing to the event bus directly, so the TrafficProcessor can
    route packets through parse → extract → classify → publish.
    """

    def __init__(self, interface: str = None, on_packet: Optional[Callable] = None):
        self.interface = interface or CAPTURE_INTERFACE
        self.on_packet = on_packet
        self._running = False

    @property
    def is_available(self) -> bool:
        if not HAS_SCAPY:
            return False
        try:
            from scapy.all import conf
            return True
        except Exception:
            return False

    def packet_handler(self, pkt):
        fields = extract_packet_fields(pkt)
        if fields is None:
            return
        event = RawPacketEvent(**fields)
        if self.on_packet:
            self.on_packet(event)

    def run(self):
        if not HAS_SCAPY:
            return
        self._running = True
        kwargs = dict(
            iface=self.interface,
            prn=self.packet_handler,
            store=False,
            stop_filter=lambda _: not self._running,
        )
        # BPF filters don't work on loopback on many systems; filter in
        # extract_packet_fields instead (it already checks target ports).
        if self.interface != "lo":
            kwargs["filter"] = (
                f"tcp port {MODBUS_PORT} or "
                f"tcp port {IEC104_PORT} or "
                f"tcp port {DNP3_PORT} or "
                f"tcp portrange 500-504"
            )
        sniff(**kwargs)

    def stop(self):
        self._running = False
