import threading
import time
from collections import defaultdict
from typing import Callable, Optional

from config import FLOW_TIMEOUT


class FlowManager:
    """Thread-safe flow tracking with configurable timeout.

    Tracks bidirectional flows by (src_ip, dst_ip, src_port, dst_port, proto).
    Calls an expire_callback when a flow times out or is explicitly expired.
    """

    def __init__(self, timeout: float = None, expire_callback: Optional[Callable] = None):
        self.timeout = timeout or FLOW_TIMEOUT
        self.expire_callback = expire_callback
        self.lock = threading.Lock()

        self.flows: dict[int, list] = defaultdict(list)
        self.active_flow: dict[tuple, int] = {}
        self.flow_start: dict[tuple, float] = {}
        self.flow_last: dict[tuple, float] = {}
        self.flow_keys: dict[int, tuple] = {}
        self.counter = 0

    def _make_fwd_key(self, src_ip, dst_ip, src_port, dst_port, proto) -> tuple:
        return (src_ip, dst_ip, src_port, dst_port, proto)

    def _make_bwd_key(self, src_ip, dst_ip, src_port, dst_port, proto) -> tuple:
        return (dst_ip, src_ip, dst_port, src_port, proto)

    def add_packet(self, src_ip, dst_ip, src_port, dst_port, proto,
                   timestamp: float, direction: str, record_data) -> Optional[int]:
        """Add a packet to a flow. Returns flow_id if started, None otherwise."""
        fwd_key = self._make_fwd_key(src_ip, dst_ip, src_port, dst_port, proto)
        bwd_key = self._make_bwd_key(src_ip, dst_ip, src_port, dst_port, proto)

        with self.lock:
            if fwd_key in self.active_flow:
                five_tuple, d = fwd_key, direction or 'fwd'
            elif bwd_key in self.active_flow:
                five_tuple, d = bwd_key, direction or 'bwd'
            else:
                fid = self.counter
                self.counter += 1
                self.active_flow[fwd_key] = fid
                self.flow_keys[fid] = fwd_key
                self.flow_start[fwd_key] = timestamp
                self.flow_last[fwd_key] = timestamp
                five_tuple, d = fwd_key, 'fwd'

            start = self.flow_start.get(five_tuple, timestamp)
            if (timestamp - start) >= self.timeout:
                self._expire(five_tuple, timestamp)
                fid = self.counter
                self.counter += 1
                self.active_flow[fwd_key] = fid
                self.flow_keys[fid] = fwd_key
                self.flow_start[fwd_key] = timestamp
                self.flow_last[fwd_key] = timestamp
                five_tuple, d = fwd_key, 'fwd'

            self.flow_last[five_tuple] = timestamp
            fid = self.active_flow[five_tuple]
            self.flows[fid].append((timestamp, d, record_data))
            return fid

    def expire_flow_by_key(self, src_ip, dst_ip, src_port, dst_port, proto):
        fwd_key = self._make_fwd_key(src_ip, dst_ip, src_port, dst_port, proto)
        bwd_key = self._make_bwd_key(src_ip, dst_ip, src_port, dst_port, proto)
        with self.lock:
            for key in (fwd_key, bwd_key):
                if key in self.active_flow:
                    self._expire(key, time.time())
                    return

    def expire_all(self):
        with self.lock:
            for key in list(self.active_flow.keys()):
                self._expire(key, time.time())

    def _expire(self, five_tuple: tuple, now: float):
        fid = self.active_flow.pop(five_tuple, None)
        self.flow_start.pop(five_tuple, None)
        self.flow_last.pop(five_tuple, None)
        if fid is None:
            return
        records = self.flows.pop(fid, [])
        flow_key = self.flow_keys.pop(fid, five_tuple)
        if not records or not self.expire_callback:
            return
        try:
            self.expire_callback(flow_key, records, fid)
        except Exception:
            pass

    def get_expired_flows(self, now: float) -> list:
        """Check for idle timeouts and return expired flow_keys."""
        expired = []
        with self.lock:
            to_check = list(self.flow_last.items())
            for key, last_ts in to_check:
                if (now - last_ts) > self.timeout:
                    if key in self.active_flow:
                        self._expire(key, now)
                        expired.append(key)
        return expired


class FlowTimeoutWatcher:
    """Daemon thread that periodically checks for expired flows."""

    def __init__(self, flow_manager: FlowManager, interval: float = 5.0):
        self.flow_manager = flow_manager
        self.interval = interval
        self._running = False

    def run(self):
        self._running = True
        while self._running:
            time.sleep(self.interval)
            now = time.time()
            try:
                self.flow_manager.get_expired_flows(now)
            except Exception:
                pass

    def stop(self):
        self._running = False
