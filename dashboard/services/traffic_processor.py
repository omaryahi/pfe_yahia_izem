import logging
import os
import threading
import time
import struct
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from config import (
    FLOW_TIMEOUT, SEVERITY_LEVELS,
    MODBUS_FUNCTION_CODES, MODBUS_EXCEPTION_CODES,
    IEC104_FRAME_TYPES, IEC104_ASDU_TYPES, IEC104_COT,
    DNP3_FUNCTION_CODES, DNP3_OBJECT_GROUPS,
)

logger = logging.getLogger(__name__)

try:
    from scapy.all import IP, TCP
except ImportError:
    pass

from services.event_bus import (
    EventBus, RawPacketEvent, ClassifiedPacketEvent, ClassifiedFlowEvent,
)
from services.protocol_detector import detect_protocol
from services.capture_engine import CaptureEngine as LiveCaptureEngine
from services.flow_manager import FlowManager, FlowTimeoutWatcher
from services.classifier_service import ClassifierService
from services import modbus_features, dnp3_features, iec104_features


# ── Modbus TCP Parser ─────────────────────────────────────────────────────

MODBUS_TCP_HEADER_LEN = 7  # trans_id(2) + proto_id(2) + length(2) + unit_id(1)


def parse_modbus_tcp(payload: bytes) -> dict | None:
    """Parse Modbus TCP Application Data Unit from raw TCP payload."""
    if len(payload) < MODBUS_TCP_HEADER_LEN + 1:
        return None
    trans_id = struct.unpack(">H", payload[0:2])[0]
    proto_id = struct.unpack(">H", payload[2:4])[0]
    length = struct.unpack(">H", payload[4:6])[0]
    unit_id = payload[6]
    if len(payload) < MODBUS_TCP_HEADER_LEN + 1:
        return None
    func_code = payload[7]
    data = payload[MODBUS_TCP_HEADER_LEN + 1:]
    is_write = func_code in {5, 6, 15, 16, 22, 23}
    fc_name = MODBUS_FUNCTION_CODES.get(func_code, "UNKNOWN")
    exception_code = None
    if func_code > 0x80 and (func_code - 0x80) in MODBUS_EXCEPTION_CODES:
        exception_code = func_code - 0x80

    register_addr = None
    register_count = None
    coil_value = None
    if len(data) >= 4:
        register_addr = struct.unpack(">H", data[0:2])[0]
        if len(data) >= 6:
            register_count = struct.unpack(">H", data[4:6])[0]
        if func_code in {5, 15} and len(data) >= 2:
            coil_value = data[0]

    return {
        "trans_id": trans_id,
        "proto_id": proto_id,
        "length": length,
        "unit_id": unit_id,
        "function_code": func_code,
        "fc_name": fc_name,
        "is_write": is_write,
        "exception_code": exception_code,
        "register_addr": register_addr,
        "register_count": register_count,
        "coil_value": coil_value,
        "payload_hex": payload.hex(),
    }


# ── IEC104 Parser (from iec/iec104_ids.py) ────────────────────────────────

IEC104_START = 0x68

TYPE_ID_MONITOR_DIRECTION = set(range(1, 41))
TYPE_ID_CONTROL_DIRECTION = set(range(45, 70))
TYPE_ID_SYSTEM_CONTROL = set(range(100, 110))


def parse_iec104_apdu(data: bytes) -> dict | None:
    if len(data) < 6 or data[0] != IEC104_START:
        return None
    apdu_len = data[1]
    total_len = apdu_len + 2
    if apdu_len < 4 or len(data) < total_len:
        return None
    cf1, cf2, cf3, cf4 = data[2], data[3], data[4], data[5]
    if (cf1 & 0x01) == 0:
        frame_type = 'I'
        send_seq = ((cf2 << 7) | (cf1 >> 1)) & 0x7FFF
        recv_seq = ((cf4 << 7) | (cf3 >> 1)) & 0x7FFF
    elif (cf1 & 0x03) == 0x01:
        frame_type = 'S'
        send_seq = None
        recv_seq = ((cf4 << 7) | (cf3 >> 1)) & 0x7FFF
    else:
        frame_type = 'U'
        send_seq = None
        recv_seq = None
    result = {
        "frame_type": frame_type,
        "send_seq": send_seq,
        "recv_seq": recv_seq,
        "type_id": None,
        "cot": None,
        "num_ioa": None,
        "apdu_len": apdu_len,
    }
    if frame_type == 'I' and apdu_len >= 10:
        asdu = data[6:total_len]
        if len(asdu) >= 4:
            result["type_id"] = asdu[0]
            vsq = asdu[1]
            result["num_ioa"] = vsq & 0x7F
            result["cot"] = asdu[2] & 0x3F
    return result


def extract_iec104_apdus(tcp_payload: bytes) -> list[dict]:
    apdus = []
    i = 0
    while i < len(tcp_payload) - 1:
        if tcp_payload[i] != IEC104_START:
            i += 1
            continue
        apdu_len = tcp_payload[i + 1]
        total_len = apdu_len + 2
        if i + total_len > len(tcp_payload):
            break
        parsed = parse_iec104_apdu(tcp_payload[i:i + total_len])
        if parsed is not None:
            apdus.append(parsed)
        i += total_len
    return apdus


# ── DNP3 Parser (from dnp3/test.py) ───────────────────────────────────────

DNP3_START = b'\x05\x64'


def parse_dnp3_link_layer(data: bytes) -> dict | None:
    if len(data) < 10 or data[0:2] != DNP3_START:
        return None
    length = data[2]
    control = data[3]
    dst = struct.unpack_from('<H', data, 4)[0]
    src = struct.unpack_from('<H', data, 6)[0]
    body = data[10:]
    payload = bytearray()
    i = 0
    while i < len(body):
        chunk = body[i:i + 18]
        if len(chunk) <= 2:
            break
        payload += chunk[:-2]
        i += 18
    return {
        "length": length,
        "control": control,
        "dl_dst": dst,
        "dl_src": src,
        "dl_payload": bytes(payload),
        "dl_payload_len": len(payload),
    }


def parse_dnp3_transport_layer(dl_payload: bytes) -> dict | None:
    if not dl_payload:
        return None
    tr_byte = dl_payload[0]
    return {
        "tr_payload": dl_payload[1:],
        "tr_payload_len": max(0, len(dl_payload) - 1),
        "fir": (tr_byte >> 6) & 1,
        "fin": (tr_byte >> 7) & 1,
    }


def parse_dnp3_app_layer(tr_payload: bytes) -> dict | None:
    if not tr_payload or len(tr_payload) < 2:
        return None
    func_code = tr_payload[1]
    is_response = func_code >= 0x81
    return {
        "func_code": func_code,
        "is_response": is_response,
        "app_header_len": 2,
    }


def extract_dnp3_frames(tcp_payload: bytes) -> list[dict]:
    frames = []
    data = tcp_payload
    while len(data) >= 10:
        idx = data.find(DNP3_START)
        if idx == -1:
            break
        data = data[idx:]
        if len(data) < 10:
            break
        expected_len = max(data[2] + 5, 10)
        if len(data) < expected_len:
            break
        ll = parse_dnp3_link_layer(data)
        if ll is None:
            data = data[2:]
            continue
        tr = parse_dnp3_transport_layer(ll['dl_payload'])
        app = parse_dnp3_app_layer(tr['tr_payload']) if tr else None
        frame = dict(ll)
        if tr:
            frame['tr_payload_len'] = tr['tr_payload_len']
            frame['fir'] = tr['fir']
            frame['fin'] = tr['fin']
        if app:
            frame['func_code'] = app['func_code']
            frame['is_response'] = app['is_response']
        frames.append(frame)
        data = data[expected_len:]
    return frames


# ── Traffic Processor ─────────────────────────────────────────────────────

class TrafficProcessor:
    """Main orchestrator: capture → detect → parse → extract → predict → publish."""

    def __init__(self, event_bus: EventBus, interface: str = None, pcap_dir: str = None):
        self.event_bus = event_bus
        self.classifier = ClassifierService()
        self._pcap_dir = pcap_dir
        if pcap_dir:
            from services.pcap_engine import PcapCaptureEngine
            self.capture_engine = PcapCaptureEngine(
                pcap_dir=pcap_dir,
                on_packet=self.process_raw_packet,
            )
        else:
            self.capture_engine = LiveCaptureEngine(
                interface=interface,
                on_packet=self.process_raw_packet,
            )
        self.flow_manager_dnp3 = FlowManager(
            timeout=FLOW_TIMEOUT,
            expire_callback=self._on_dnp3_flow_expire,
        )
        self.flow_manager_iec104 = FlowManager(
            timeout=FLOW_TIMEOUT,
            expire_callback=self._on_iec104_flow_expire,
        )
        self._running = False
        self._thread = None
        self._watcher_dnp3 = FlowTimeoutWatcher(self.flow_manager_dnp3, interval=10.0)
        self._watcher_iec104 = FlowTimeoutWatcher(self.flow_manager_iec104, interval=5.0)
        self._executor_modbus = ThreadPoolExecutor(max_workers=4)
        self._executor_others = ThreadPoolExecutor(max_workers=4)

    def is_available(self) -> bool:
        return self.capture_engine.is_available

    def start(self):
        if self._running:
            return
        self._running = True
        self.classifier.load_all()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        logger.info("[TrafficProcessor] Started background capture thread")

    def _run(self):
        watcher_d = threading.Thread(target=self._watcher_dnp3.run, daemon=True)
        watcher_i = threading.Thread(target=self._watcher_iec104.run, daemon=True)
        watcher_d.start()
        watcher_i.start()
        self.capture_engine.run()

    def stop(self):
        self._running = False
        self.capture_engine.stop()
        self._watcher_dnp3.stop()
        self._watcher_iec104.stop()

    def restart(self, interface: str):
        """Stop current capture and restart on a different interface."""
        if self._pcap_dir:
            logger.warning("[TrafficProcessor] restart() ignored in PCAP mode")
            return
        was_running = self._running
        self.stop()
        if self._thread:
            self._thread.join(timeout=3)
        self.capture_engine = LiveCaptureEngine(
            interface=interface,
            on_packet=self.process_raw_packet,
        )
        if was_running:
            self.start()

    def process_raw_packet(self, event: RawPacketEvent):
        """Dispatch packet processing to the correct thread pool per protocol group."""
        proto = event.protocol or detect_protocol(event.src_port, event.dst_port)
        if not proto:
            return
        event.protocol = proto
        if proto == "Modbus":
            self._executor_modbus.submit(self._process_modbus, event)
        else:
            self._executor_others.submit(self._process_packet, event)

    def _process_packet(self, event: RawPacketEvent):
        """Process a non-Modbus packet (DNP3 / IEC104)."""
        if event.protocol == "IEC104":
            self._process_iec104(event)
        elif event.protocol == "DNP3":
            self._process_dnp3(event)

    def _process_modbus(self, event: RawPacketEvent):
        is_arp = event.arp_opcode != 0
        parsed = {} if is_arp else (parse_modbus_tcp(event.payload) or {})
        if parsed is None:
            return

        features = modbus_features.extract_features(event, parsed)
        logger.debug(
            "[Modbus] %s port %s->%s flags=0x%04x features=%s",
            "ARP" if is_arp else "TCP", event.src_port, event.dst_port,
            event.tcp_flags, [round(v, 4) for v in features],
        )
        label, confidence = self.classifier.predict("Modbus", features)
        is_attack = label not in ("Normal", "NORMAL")
        severity = self._assign_severity(label, is_attack)

        classified = ClassifiedPacketEvent(
            timestamp=event.timestamp,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            src_port=event.src_port,
            dst_port=event.dst_port,
            protocol=event.protocol,
            function_code=parsed.get("function_code"),
            fc_name=parsed.get("fc_name", ""),
            unit_id=parsed.get("unit_id"),
            register_addr=parsed.get("register_addr"),
            register_count=parsed.get("register_count"),
            is_write=parsed.get("is_write", False),
            coil_value=parsed.get("coil_value"),
            exception_code=parsed.get("exception_code"),
            length=parsed.get("length", 0),
            payload=parsed.get("payload_hex", ""),
            features=features,
            prediction=label,
            confidence=confidence,
            is_attack=is_attack,
            severity=severity,
            attack_type=label if is_attack else "Normal",
        )
        self.event_bus.publish(classified)

    def _process_iec104(self, event: RawPacketEvent):
        apdus = extract_iec104_apdus(event.payload)
        ts = event.timestamp.timestamp()
        record_data = (int(event.tcp_flags), int(event.tcp_window), apdus)
        fid = self.flow_manager_iec104.add_packet(
            event.src_ip, event.dst_ip, event.src_port, event.dst_port,
            "TCP", ts, None, record_data,
        )
        if fid is None:
            return

        flow_instance_key = f"{fid}:{event.src_ip}:{event.dst_ip}:{event.src_port}:{event.dst_port}"
        direction = "fwd"

        analyzing = ClassifiedFlowEvent(
            timestamp=event.timestamp,
            src_ip=event.src_ip, dst_ip=event.dst_ip,
            src_port=event.src_port, dst_port=event.dst_port,
            protocol="IEC104",
            packets=[(ts, direction, int(event.tcp_flags), int(event.tcp_window), apdus)],
            prediction="Analyzing...",
            is_attack=False,
            severity="LOW",
            confidence=0.0,
            flow_duration=0.0,
            num_packets=len(apdus) if apdus else 1,
            flow_key=flow_instance_key,
        )
        self.event_bus.publish(analyzing)

    def _process_dnp3(self, event: RawPacketEvent):
        frames = extract_dnp3_frames(event.payload)
        if not frames:
            return
        ts = event.timestamp.timestamp()
        fid = None
        packets_for_analyzing = []
        for frame in frames:
            result = self.flow_manager_dnp3.add_packet(
                event.src_ip, event.dst_ip, event.src_port, event.dst_port,
                "TCP", ts, None, (event.eth_src, event.eth_dst, frame),
            )
            if fid is None:
                fid = result
            direction = "fwd"
            packets_for_analyzing.append((ts, direction, event.eth_src, event.eth_dst, frame))

        flow_instance_key = f"{fid}:{event.src_ip}:{event.dst_ip}:{event.src_port}:{event.dst_port}"

        analyzing = ClassifiedFlowEvent(
            timestamp=event.timestamp,
            src_ip=event.src_ip, dst_ip=event.dst_ip,
            src_port=event.src_port, dst_port=event.dst_port,
            protocol="DNP3",
            packets=packets_for_analyzing,
            prediction="Analyzing...",
            is_attack=False,
            severity="LOW",
            confidence=0.0,
            flow_duration=0.0,
            num_packets=len(frames),
            flow_key=flow_instance_key,
        )
        self.event_bus.publish(analyzing)

    def _on_iec104_flow_expire(self, flow_key: tuple, records: list, fid: int = None):
        src_ip, dst_ip, src_port, dst_port, proto = flow_key
        last_ts = records[-1][0] if records else 0
        duration = max(last_ts - records[0][0], 0) if records else 0

        transformed = [(t, d, *rd) for t, d, rd in records]
        features = iec104_features.compute_features(flow_key, transformed)
        logger.debug(
            "[IEC104] flow %s:%s->%s:%s pkts=%d dur=%.3f features=%s",
            src_ip, src_port, dst_ip, dst_port, len(records), duration,
            {k: round(v, 4) for k, v in features.items()},
        )
        label, confidence = self.classifier.predict("IEC104", features)
        is_attack = label not in ("Normal", "NORMAL")
        severity = self._assign_severity(label, is_attack)

        flow_instance_key = f"{fid}:{src_ip}:{dst_ip}:{src_port}:{dst_port}" if fid is not None else ""

        flow_event = ClassifiedFlowEvent(
            timestamp=datetime.fromtimestamp(last_ts),
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol="IEC104",
            packets=transformed,
            features=list(features.values()),
            prediction=label,
            confidence=confidence,
            is_attack=is_attack,
            severity=severity,
            attack_type=label if is_attack else "Normal",
            flow_duration=duration,
            num_packets=len(records),
            flow_key=flow_instance_key,
        )
        self.event_bus.publish(flow_event)

    def _on_dnp3_flow_expire(self, flow_key: tuple, records: list, fid: int = None):
        src_ip, dst_ip, src_port, dst_port, proto = flow_key
        last_ts = records[-1][0] if records else 0
        duration = max(last_ts - records[0][0], 0) if records else 0

        transformed = [(t, d, *rd) for t, d, rd in records]
        features = dnp3_features.compute_features(flow_key, transformed)
        logger.debug(
            "[DNP3] flow %s:%s->%s:%s pkts=%d dur=%.3f features=%s",
            src_ip, src_port, dst_ip, dst_port, len(records), duration,
            {k: round(v, 4) for k, v in features.items()},
        )
        label, confidence = self.classifier.predict("DNP3", features)
        is_attack = label not in ("Normal", "NORMAL")
        severity = self._assign_severity(label, is_attack)

        flow_instance_key = f"{fid}:{src_ip}:{dst_ip}:{src_port}:{dst_port}" if fid is not None else ""

        flow_event = ClassifiedFlowEvent(
            timestamp=datetime.fromtimestamp(last_ts),
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol="DNP3",
            packets=transformed,
            features=list(features.values()),
            prediction=label,
            confidence=confidence,
            is_attack=is_attack,
            severity=severity,
            attack_type=label if is_attack else "Normal",
            flow_duration=duration,
            num_packets=len(records),
            flow_key=flow_instance_key,
        )
        self.event_bus.publish(flow_event)

    # ── Helpers ───────────────────────────────────────────────────────────

    def _assign_severity(self, label: str, is_attack: bool) -> str:
        if not is_attack:
            return "LOW"
        high_severity_keywords = ["RESTART", "STOP", "Unauthorized", "Flooding", "MITM"]
        if any(k.lower() in label.lower() for k in high_severity_keywords):
            return "CRITICAL"
        return "HIGH"
