import struct
import logging

logger = logging.getLogger(__name__)

FEATURE_COLS = [
    "arp.opcode", "arp.hw.size", "tcp.ack", "tcp.ack_raw", "tcp.checksum",
    "tcp.connection.fin", "tcp.connection.rst", "tcp.connection.syn",
    "tcp.connection.synack", "tcp.dstport", "tcp.flags", "tcp.flags.ack",
    "tcp.len", "tcp.seq", "tcp.srcport", "udp.port", "udp.stream",
    "udp.time_delta", "dns.qry.name", "dns.qry.name.len", "dns.qry.qu",
    "dns.retransmission", "dns.retransmit_request", "mqtt.conflag.cleansess",
    "mqtt.hdrflags", "mqtt.len", "mqtt.msgtype", "mqtt.topic_len",
    "mbtcp.len", "mbtcp.trans_id", "mbtcp.unit_id",
]

def extract_features(event, parsed: dict) -> list[float]:
    tcp_flags = int(event.tcp_flags)
    vals = {}
    vals["arp.opcode"] = float(event.arp_opcode)
    vals["arp.hw.size"] = float(event.arp_hw_size)
    vals["tcp.ack"] = float(event.tcp_ack)
    vals["tcp.ack_raw"] = float(event.tcp_ack)
    vals["tcp.checksum"] = float(event.tcp_checksum)
    vals["tcp.connection.fin"] = 1.0 if (tcp_flags & 0x01) else 0.0
    vals["tcp.connection.rst"] = 1.0 if (tcp_flags & 0x04) else 0.0
    vals["tcp.connection.syn"] = 1.0 if (tcp_flags & 0x02) else 0.0
    vals["tcp.connection.synack"] = 1.0 if (tcp_flags & 0x12) == 0x12 else 0.0
    vals["tcp.dstport"] = float(event.dst_port)
    vals["tcp.flags"] = float(tcp_flags)
    vals["tcp.flags.ack"] = 1.0 if (tcp_flags & 0x10) else 0.0
    vals["tcp.len"] = float(event.packet_len)
    vals["tcp.seq"] = float(event.tcp_seq)
    vals["tcp.srcport"] = float(event.src_port)
    vals["udp.port"] = 0.0
    vals["udp.stream"] = 0.0
    vals["udp.time_delta"] = 0.0
    vals["dns.qry.name"] = 0.0
    vals["dns.qry.name.len"] = 0.0
    vals["dns.qry.qu"] = 0.0
    vals["dns.retransmission"] = 0.0
    vals["dns.retransmit_request"] = 0.0
    vals["mqtt.conflag.cleansess"] = 0.0
    vals["mqtt.hdrflags"] = 0.0
    vals["mqtt.len"] = 0.0
    vals["mqtt.msgtype"] = 0.0
    vals["mqtt.topic_len"] = 0.0
    vals["mbtcp.len"] = float(parsed.get("length", 0) or 0)
    vals["mbtcp.trans_id"] = float(parsed.get("trans_id", 0) or 0)
    vals["mbtcp.unit_id"] = float(parsed.get("unit_id", 0) or 0)
    return [vals[col] for col in FEATURE_COLS]
