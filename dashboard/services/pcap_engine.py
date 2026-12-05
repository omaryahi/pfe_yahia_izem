import os
import time
import logging
import struct
from datetime import datetime, timedelta
from typing import Optional, Callable

from services.event_bus import RawPacketEvent

logger = logging.getLogger(__name__)

HAS_SCAPY = False
try:
    from scapy.layers.l2 import Ether
    from scapy.layers.inet import IP, TCP
    HAS_SCAPY = True
except ImportError:
    pass

PCAP_GLOBAL_HEADER_LEN = 24
PCAP_PACKET_HEADER_LEN = 16


class PcapCaptureEngine:
    """Read packets from PCAP files instead of sniffing a network interface.

    Polls three PCAP files (modbus.pcap, dnp3.pcap, iec104.pcap) in a loop,
    feeds new packets through the on_packet callback.  Timestamps are shifted
    so the first-seen packet gets ``datetime.now()`` and subsequent packets
    preserve their original relative inter-packet spacing.

    Uses raw pcap record parsing with byte-offset tracking so each poll
    reads **only** the bytes that have been appended since the last poll
    instead of re-iterating the entire file.
    """

    FILES: dict[str, str] = {
        "Modbus": "modbus.pcap",
        "DNP3":   "dnp3.pcap",
        "IEC104": "iec104.pcap",
    }

    def __init__(self, pcap_dir: str, on_packet: Optional[Callable] = None):
        self.pcap_dir = pcap_dir
        self.on_packet = on_packet
        self._running = False
        # per-file offset tracking (byte position, after global header)
        self._offsets: dict[str, int] = {}
        self._endian: dict[str, str] = {}
        self._base_ts: dict[str, float] = {}
        self._start_time: dict[str, datetime] = {}

    # ── public interface mirroring CaptureEngine ───────────────────────────

    @property
    def is_available(self) -> bool:
        if not HAS_SCAPY:
            return False
        return os.path.isdir(self.pcap_dir)

    def run(self):
        if not HAS_SCAPY:
            logger.error("[PcapCaptureEngine] Scapy not available")
            return
        self._running = True
        logger.info("[PcapCaptureEngine] Started — polling %s", self.pcap_dir)
        while self._running:
            for proto, fname in self.FILES.items():
                path = os.path.join(self.pcap_dir, fname)
                self._read_file(proto, path)
            time.sleep(0.5)
        logger.info("[PcapCaptureEngine] Stopped")

    def stop(self):
        self._running = False

    # ── raw pcap parsing ──────────────────────────────────────────────────

    @staticmethod
    def _parse_pcap_global_header(data: bytes):
        """Parse the 24-byte pcap global header and return (endian, link_type).

        Raises ValueError if *data* is not a valid pcap header.
        """
        if len(data) < PCAP_GLOBAL_HEADER_LEN:
            raise ValueError("too short for pcap global header")
        magic_bytes = data[:4]
        if magic_bytes == b"\xa1\xb2\xc3\xd4":
            endian = ">"
        elif magic_bytes == b"\xd4\xc3\xb2\xa1":
            endian = "<"
        else:
            raise ValueError(f"unknown pcap magic 0x{magic_bytes.hex()}")
        link_type = struct.unpack(endian + "I", data[20:24])[0]
        return endian, link_type

    def _process_packet(self, pkt_data: bytes, original_ts: float, proto: str, path: str):
        """Wrap raw ethernet frame in Scapy, extract fields, fire callback."""
        if path not in self._base_ts:
            self._base_ts[path] = original_ts
            self._start_time[path] = datetime.now()

        base = self._base_ts[path]
        start = self._start_time[path]
        adjusted = start + timedelta(seconds=original_ts - base)

        try:
            pkt = Ether(pkt_data)
        except Exception:
            return

        if not pkt.haslayer(IP) or not pkt.haslayer(TCP):
            return

        ip = pkt[IP]
        tcp = pkt[TCP]

        event = RawPacketEvent(
            protocol=proto,
            timestamp=adjusted,
            src_ip=ip.src,
            dst_ip=ip.dst,
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            payload=bytes(tcp.payload),
            packet_len=len(bytes(tcp.payload)),
            tcp_flags=int(tcp.flags),
            tcp_window=int(tcp.window),
            tcp_seq=int(tcp.seq),
            tcp_ack=int(tcp.ack),
            tcp_checksum=int(tcp.chksum),
            eth_src=pkt[Ether].src if pkt.haslayer(Ether) else "",
            eth_dst=pkt[Ether].dst if pkt.haslayer(Ether) else "",
            ip_ttl=int(ip.ttl),
        )
        if self.on_packet:
            self.on_packet(event)

    def _read_file(self, proto: str, path: str):
        """Seek to last byte offset, read new bytes, parse complete pcap records."""
        try:
            cur_size = os.path.getsize(path)
        except OSError:
            return

        last_offset = self._offsets.get(path, 0)

        # handle file truncation / rotation
        if last_offset > cur_size:
            logger.info("[PcapCaptureEngine] %s truncated — resetting", path)
            self._offsets.pop(path, None)
            self._endian.pop(path, None)
            self._base_ts.pop(path, None)
            self._start_time.pop(path, None)
            last_offset = 0

        if cur_size <= last_offset:
            return  # no new data

        try:
            with open(path, "rb") as f:
                if last_offset == 0:
                    # first time — parse global header
                    header = f.read(PCAP_GLOBAL_HEADER_LEN)
                    try:
                        endian, _link_type = self._parse_pcap_global_header(header)
                    except ValueError as e:
                        logger.debug(
                            "[PcapCaptureEngine] %s invalid pcap header: %s",
                            path, e,
                        )
                        return  # not (yet) a valid pcap file
                    self._endian[path] = endian
                    last_offset = f.tell()
                    self._offsets[path] = last_offset
                    logger.info(
                        "[PcapCaptureEngine] %s global header OK (endian=%s), "
                        "starting at offset %d",
                        path, endian, last_offset,
                    )

                f.seek(last_offset)
                new_data = f.read()
        except OSError:
            return

        if not new_data:
            return

        endian = self._endian[path]
        pos = 0
        consumed = 0

        while pos + PCAP_PACKET_HEADER_LEN <= len(new_data):
            pkt_hdr = new_data[pos:pos + PCAP_PACKET_HEADER_LEN]
            ts_sec, ts_usec, incl_len, _orig_len = struct.unpack(
                endian + "IIII", pkt_hdr
            )
            rec_start = pos + PCAP_PACKET_HEADER_LEN
            if rec_start + incl_len > len(new_data):
                logger.debug(
                    "[PcapCaptureEngine] %s truncated record at byte %d "
                    "(need %d, have %d)",
                    path, last_offset + rec_start, incl_len,
                    len(new_data) - rec_start,
                )
                break  # truncated — wait for more data
            pkt_data = new_data[rec_start:rec_start + incl_len]
            ts = ts_sec + ts_usec / 1_000_000.0

            self._process_packet(pkt_data, ts, proto, path)

            consumed = rec_start + incl_len
            pos = consumed

        if consumed > 0:
            self._offsets[path] = last_offset + consumed
            logger.debug(
                "[PcapCaptureEngine] %s consumed %d bytes, %d record(s), "
                "offset now %d",
                path, consumed, pos // (PCAP_PACKET_HEADER_LEN + 1),
                self._offsets[path],
            )
