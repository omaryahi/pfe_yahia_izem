# Architecture & Bug Fixes

## Thread Pool Architecture

The dashboard uses a **three-tier threading model** to process captured packets without blocking the UI.

```
┌────────────────────────────────────────────────────────────┐
│                   Streamlit Main Thread                     │
│  app.py: tick() → process_events_from_bus() → update UI    │
│  (reruns every 2s via st_autorefresh)                      │
└──────────────────────┬─────────────────────────────────────┘
                       │ drain_all()
                       ▼
┌────────────────────────────────────────────────────────────┐
│                    EventBus (shared queue)                   │
│  Holds ClassifiedPacketEvent / ClassifiedFlowEvent          │
└──────────────────────┬─────────────────────────────────────┘
                       │ publish()
                       ▼
┌────────────────────────────────────────────────────────────┐
│              TrafficProcessor (background thread)           │
│  _run():                                                   │
│   ├── starts FlowTimeoutWatcher-dnp3 (daemon thread)       │
│   ├── starts FlowTimeoutWatcher-iec104 (daemon thread)     │
│   └── calls capture_engine.run() (blocking loop)           │
│                                                             │
│  PcapCaptureEngine.run() / CaptureEngine.run():             │
│   ├── polls 3 pcap files (modbus, dnp3, iec104) every 500ms│
│   └── calls on_packet (process_raw_packet) for each packet │
└──────────────────────┬─────────────────────────────────────┘
                       │ process_raw_packet()
                       ▼
┌────────────────────────────────────────────────────────────┐
│              ThreadPoolExecutor dispatch                    │
│                                                             │
│  process_raw_packet() routes by protocol:                   │
│   Modbus  → _executor_modbus (4 workers)                    │
│   DNP3    → _executor_others (4 workers)                    │
│   IEC104  → _executor_others (4 workers)                    │
│                                                             │
│  Each worker: parse → extract_features → classify → publish │
│                                                             │
│  ┌──────────────────────────────────────────────────┐      │
│  │ Modbus (packet-based, synchronous classification) │      │
│  │ 1. parse_modbus_tcp(payload) → dict               │      │
│  │ 2. modbus_features.extract_features() → vector    │      │
│  │ 3. classifier.predict("Modbus", features)          │      │
│  │ 4. publish(ClassifiedPacketEvent)                  │      │
│  └──────────────────────────────────────────────────┘      │
│                                                             │
│  ┌──────────────────────────────────────────────────┐      │
│  │ DNP3 / IEC104 (flow-based, deferred classification)│     │
│  │ 1. parse frames/APDUs from TCP payload             │      │
│  │ 2. add_packet() to FlowManager                     │      │
│  │ 3. publish(ClassifiedFlowEvent, "Analyzing...")    │      │
│  │ 4. FlowTimeoutWatcher calls expire_callback         │      │
│  │    → compute_features() → classify() → publish()    │      │
│  └──────────────────────────────────────────────────┘      │
└─────────────────────────────────────────────────────────────┘
```

### Threads summary

| Thread / Pool | Count | Role |
|---|---|---|
| Streamlit main thread | 1 | Renders UI, calls `tick()` → `process_events_from_bus()` every 2s |
| Capture engine (`_run`) | 1 | Polls pcap files or sniffs interface, dispatches raw packets |
| `_executor_modbus` | up to 4 | Parse → features → classify → publish Modbus packets |
| `_executor_others` | up to 4 | Parse → flow-manage → publish "Analyzing..." for DNP3/IEC104 |
| `FlowTimeoutWatcher` DNP3 | 1 | Every 10s, expire stale DNP3 flows → classify → publish |
| `FlowTimeoutWatcher` IEC104 | 1 | Every 5s, expire stale IEC104 flows → classify → publish |

**Rationale for separate pools:** Modbus is packet-based and can be classified synchronously per-packet. DNP3 and IEC104 are flow-based — individual packets are partial data; the full classification happens when the flow expires (no new packets for `FLOW_TIMEOUT` seconds). Keeping Modbus on a dedicated pool prevents a DNP3/IEC104 burst from starving Modbus classification.

### Data flow

```
Pcap file / Network interface
         │
         ▼
RawPacketEvent(protocol, src_ip, dst_ip, port, payload, …)
         │
         ▼
TrafficProcessor.process_raw_packet()
         │
         ├── Modbus ──────────────────────────────────────────┐
         │   parse_modbus_tcp() → extract_features() →        │
         │   classifier.predict() → ClassifiedPacketEvent     │
         │                                                    │
         ├── DNP3 ───────────────────────────────────────────┐
         │   extract_dnp3_frames() → flow_manager.add_packet()│
         │   → ClassifiedFlowEvent("Analyzing...")            │
         │   → (later) FlowTimeoutWatcher → compute_features()│
         │   → classifier.predict() → ClassifiedFlowEvent     │
         │                                                    │
         └── IEC104 ─────────────────────────────────────────┐
             extract_iec104_apdus() → flow_manager.add_packet()│
             → (same flow-based pattern as DNP3)               │
                                                              │
                              │ publish()
                              ▼
                         EventBus
                              │ drain_all()
                              ▼
               Streamlit tick() → process_events_from_bus()
                              │
                              ▼
                    st.session_state.modbus_df / dnp3_df / …
```

---

## Bug #1: Stop & restart loses traffic

### Symptoms

- Stop Streamlit (Ctrl+C or crash)
- Start Streamlit again
- No traffic arrives in the dashboard
- User must manually stop the data sender and re-run `recive.sh`

### Root cause

**The old `recive.sh` had no listener-recovery loop:**

```bash
# OLD — exits after ONE connection
nc -l 9999 > modbus.pcap &
nc -l 9998 > dnp3.pcap &
nc -l 9996 > iec104.pcap &
```

`nc -l` exits after accepting a single connection. After the sender disconnects, the port is dead.

On restart:
1. `_cleanup_pcap` tried `_pcap_proc.terminate()` but the bash script had already exited (no `while true`). The old orphaned `nc` processes remained alive, still holding port 9999.
2. The port check in `app.py` saw the port was open and skipped starting `recive.sh`.
3. But the orphaned `nc` had already received its one connection and exited — no new data flows.

Alternatively, if the ports were closed (nc exited cleanly), new `nc -l` processes started but the sender had already stopped retrying, so no data arrived.

### Fix

**`recive.sh` — wrap in `while true` loop:**

```bash
#!/bin/bash
trap 'pkill -P $$ 2>/dev/null; exit 0' SIGTERM SIGINT EXIT
while true; do nc -l 9999 > modbus.pcap; done &
while true; do nc -l 9998 > dnp3.pcap; done &
while true; do nc -l 9996 > iec104.pcap; done &
wait
```

| Change | Effect |
|---|---|
| `while true; do …; done &` | After sender disconnects, `nc -l` exits, `while` immediately starts a new listener on the same port |
| `trap 'pkill -P $$' SIGTERM` | When bash receives SIGTERM (from `os.killpg`), it kills all child `nc` processes before exiting |
| `wait` | Keeps bash alive and responsive to signals |

**`app.py` — use `os.setsid` + `os.killpg`:**

```python
# OLD: orphaned children survived
preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN)
_cleanup_pcap: _pcap_proc.terminate()  # only kills bash

# NEW: entire process group dies
preexec_fn=os.setsid
_cleanup_pcap:
    pgid = os.getpgid(_pcap_proc.pid)
    os.killpg(pgid, signal.SIGTERM)  # kills bash + all children
```

`os.setsid` creates a new session with the bash process as group leader. `os.killpg` sends the signal to every process in the group, ensuring no orphaned `nc` survives.

---

## Bug #2: Starting DNP3 kills Modbus (both stop)

### Symptoms

- Modbus sender sends data → Dashboard shows Modbus traffic
- User starts DNP3 sender
- Both Modbus **and** DNP3 stop appearing on the dashboard

### Root cause

Same as Bug #1 — `nc -l` exits after one connection.

Timeline:
1. Modbus sender connects to port 9999 → `nc -l 9999` accepts, data flows to `modbus.pcap`
2. Dashboard processes Modbus packets
3. Modbus sender disconnects → **`nc -l 9999` exits**. Port 9999 is dead.
4. User starts DNP3 sender → connects to port 9998 → `nc -l 9998` works, data flows to `dnp3.pcap`
5. Dashboard processes DNP3 packets. But Modbus appears "stopped" because no new data arrives on port 9999.
6. DNP3 sender disconnects → **`nc -l 9998` exits**. Both ports are dead.
7. User sees both stopped.

The user perceives this as "starting DNP3 broke Modbus", but really Modbus died first (when its sender finished), and DNP3 also died (when its sender finished).

### Fix

Same `while true` loop from Bug #1. After each sender disconnects, `nc -l` restarts immediately. The next time the Modbus sender sends data (e.g., a new connection from the PLC), `nc -l 9999` accepts it and the data flows again.

```
Timeline with fix:

Modbus sender ──connect──► nc 9999 accepts ──data──► modbus.pcap
                    │
Modbus sender ──disconnect──► nc 9999 exits
                    │
                    ▼ while true restarts
              nc 9999 listens again
                    │
Modbus sender ──reconnect──► nc 9999 accepts ──data──► modbus.pcap
                    │
DNP3 sender ──connect──► nc 9998 accepts ──data──► dnp3.pcap
```

Both protocols work independently and recover from disconnects.
