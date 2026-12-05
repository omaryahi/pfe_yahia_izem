from queue import Queue
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class RawPacketEvent:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    payload: bytes
    packet_len: int
    tcp_flags: int = 0
    tcp_window: int = 0
    tcp_seq: int = 0
    tcp_ack: int = 0
    tcp_checksum: int = 0
    eth_src: str = ""
    eth_dst: str = ""
    ip_ttl: int = 0
    arp_opcode: int = 0
    arp_hw_size: int = 0


@dataclass
class ClassifiedPacketEvent:
    """Per-packet classification result (primarily Modbus)."""
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    function_code: Optional[int] = None
    fc_name: str = ""
    unit_id: Optional[int] = None
    register_addr: Optional[int] = None
    register_count: Optional[int] = None
    is_write: bool = False
    coil_value: Optional[int] = None
    exception_code: Optional[int] = None
    length: int = 0
    payload: str = ""
    features: list = field(default_factory=list)
    prediction: str = "Unknown"
    confidence: float = 0.0
    is_attack: bool = False
    severity: str = "LOW"
    attack_type: str = "Normal"
    flow_key: str = ""

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "function_code": self.function_code,
            "fc_name": self.fc_name,
            "unit_id": self.unit_id,
            "register_addr": self.register_addr,
            "register_count": self.register_count,
            "is_write": self.is_write,
            "coil_value": self.coil_value,
            "exception_code": self.exception_code,
            "length": self.length,
            "payload": self.payload,
            "attack_type": self.attack_type,
            "severity": self.severity,
            "confidence": self.confidence,
            "is_attack": self.is_attack,
        }


@dataclass
class ClassifiedFlowEvent:
    """Flow-based classification result (DNP3 / IEC104)."""
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packets: list = field(default_factory=list)
    features: list = field(default_factory=list)
    prediction: str = "Unknown"
    confidence: float = 0.0
    is_attack: bool = False
    severity: str = "LOW"
    attack_type: str = "Normal"
    flow_duration: float = 0.0
    num_packets: int = 0
    flow_key: str = ""


class EventBus:
    """Thread-safe pub/sub event bus using queue.Queue."""

    def __init__(self):
        self._queue = Queue()

    def publish(self, event):
        self._queue.put(event)

    def drain_all(self) -> list:
        events = []
        while not self._queue.empty():
            try:
                events.append(self._queue.get_nowait())
            except Exception:
                break
        return events
