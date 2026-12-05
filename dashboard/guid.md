# ICS IDS Dashboard — Developer Guide

## Overview

A Streamlit-based Industrial Control System (ICS) Intrusion Detection System
(IDS) that monitors **Modbus TCP**, **DNP3**, and **IEC 60870-5-104** traffic in
real time. Traffic is captured live via **Scapy** or simulated, processed through
protocol-specific parsers, fed into **TensorFlow/Keras** models, and visualized
on a dark SOC-themed dashboard. An integrated **ONOS + Atomix** cluster health
panel shows container and API status.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    app.py (main thread)                     │
│  Streamlit entry point · st_autorefresh(2000ms)            │
│  Sidebar nav · Page router · CSS injection                 │
└────────┬────────────────────────────────────────┬───────────┘
         │  tick() every 2s                       │ .render()
         ▼                                        ▼
┌──────────────────────┐          ┌───────────────────────────┐
│ data/simulator.py    │          │ pages/*.py (8 pages)      │
│  process_events_from │          │  overview, modbus, dnp3,  │
│  _bus() → st.session │          │  iec104, alerts, etc.     │
│  _state DataFrames   │          │  → components/cards.py    │
│                      │          │  → components/charts.py   │
│  traffic/protocol    │          │  → components/tables.py   │
│  time series         │          │                           │
└────┬─────────────────┘          └───────────────────────────┘
     │ drains EventBus
     ▼
┌──────────────────────────────────────────────────────────────┐
│              EventBus (thread-safe queue.Queue)               │
│  RawPacketEvent / ClassifiedPacketEvent / ClassifiedFlowEvent│
└──────────┬───────────────────────────────────────────────────┘
           │ .publish()
           ▼
╔══════════════════════════════════════════════════════════════╗
║        TrafficProcessor (background daemon thread)          ║
║                                                              ║
║  1. CaptureEngine — Scapy sniff() on interface              ║
║     → extract_packet_fields() → RawPacketEvent              ║
║                                                              ║
║  2. process_raw_packet()  (per-packet callback)             ║
║     ├─ detect protocol by port                              ║
║     ├─ ARP → Modbus (for MITM detection)                    ║
║     └─ route to per-protocol handler                        ║
║                                                              ║
║  3. Protocol handlers:                                      ║
║     ┌────────────────────────────────────────────────────┐   ║
║     │ Modbus (per-packet)   │ DNP3 (per-flow) │ IEC104   │   ║
║     │                       │                 │ (per-flow│   ║
║     │ parse_modbus_tcp()    │ extract_dnp3_   │ extract_ │   ║
║     │ → 31 features         │ frames()        │ iec104_  │   ║
║     │ → predict()           │ → FlowManager   │ apdus()  │   ║
║     │ → ClassifiedPacket    │ → expire cb     │ → Flow   │   ║
║     │   Event               │ → 50 features   │ Manager  │   ║
║     │                       │ → predict()     │ → expire │   ║
║     │                       │ → Classified    │ → 113    │   ║
║     │                       │   FlowEvent     │ features │   ║
║     │                       │                 │ → predic│   ║
║     │                       │                 │ → Class. │   ║
║     │                       │                 │ FlowEvent│   ║
║     └────────────────────────────────────────────────────┘   ║
║                                                              ║
║  4. ClassifierService — loads .keras + scaler.pkl            ║
║     → features in FEATURE_COLS order → predict → label+conf  ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
         ▲
         │ container status
╔══════════════════════════════════════════════════════════════╗
║        services/cluster_health.py (called on rerender)      ║
║  docker ps --format json → ONOS REST API check per node     ║
║  docker start/stop/compose start/stop                       ║
╚══════════════════════════════════════════════════════════════╝
```

---

## Directory Structure

```
dashboard/
├── app.py                          # Streamlit entry point
├── config.py                       # Colors, ports, attack types, model paths
├── requirements.txt                # Python dependencies
├── run.sh                          # Launch script (syntax check + streamlit)
├── setup.sh                        # venv creation + pip install
├── guid.md                         # ← this file
│
├── services/                       # Core detection engine (11 files)
│   ├── __init__.py
│   ├── event_bus.py                # Thread-safe pub/sub + event dataclasses
│   ├── protocol_detector.py        # Port → protocol mapping
│   ├── capture_engine.py           # Scapy live capture thread
│   ├── flow_manager.py             # Bidirectional flow tracking w/ timeout
│   ├── classifier_service.py       # TF model loading + prediction
│   ├── traffic_processor.py        # Main orchestrator (parser → features → classify)
│   ├── modbus_features.py          # 31-feature extractor (per-packet)
│   ├── dnp3_features.py            # 50-feature extractor (per-flow)
│   ├── iec104_features.py          # 113-feature extractor (per-flow)
│   └── cluster_health.py           # Docker + ONOS REST API health checks
│
├── components/                     # Reusable UI components
│   ├── cards.py                    # KPI cards, status indicators, badges
│   ├── charts.py                   # Plotly chart factories (dark theme)
│   └── tables.py                   # Styled packet/alert tables
│
├── data/
│   └── simulator.py                # Data layer: EventBus drain → DataFrames
│
├── pages/                          # Streamlit page modules (8 pages)
│   ├── overview.py                 # Main landing page
│   ├── modbus.py                   # Modbus TCP monitor
│   ├── dnp3.py                     # DNP3 monitor
│   ├── iec104.py                   # IEC104 monitor
│   ├── alerts.py                   # SIEM-style alert viewer
│   ├── analytics.py                # ML performance metrics
│   ├── pcap_analysis.py            # Offline PCAP analysis
│   └── system_status.py            # System + ONOS cluster health
│
├── styles/
│   └── theme.css                   # Dark SOC theme (350+ lines)
│
├── controller/                     # ONOS + Atomix Docker cluster
│   ├── docker-compose.yml          # 6 containers (3 ONOS + 3 Atomix)
│   └── config/
│       ├── cluster1-3.json         # ONOS node configs
│       └── atomix1-3.json          # Atomix partition configs
│
├── modbus/                         # Modbus model + training tools
│   ├── modbus.keras                # Trained model (4 classes)
│   ├── standard_scaler.pkl         # StandardScaler
│   ├── ids.py                      # Standalone PyShark-based IDS
│   ├── modbus_client.py            # Async Modbus TCP client
│   ├── modbus_server.py            # Async Modbus TCP server
│   └── simulate_attacks.py         # Attack traffic generator
│
├── dnp3/                           # DNP3 model + training tools
│   ├── dnp3_4.keras                # Trained model (7 classes)
│   ├── dnp_scaler_4.pkl            # StandardScaler
│   └── test.py                     # Standalone PyShark-based IDS
│
└── iec/                            # IEC104 model + training tools
    ├── model.keras                 # Trained model (7 classes)
    ├── scaler.pkl                  # StandardScaler
    └── iec104_ids.py               # Standalone PyShark-based IDS
```

---

## Quick Start

```bash
# 1. Setup (one time)
./setup.sh                          # Creates venv_tf, installs deps

# 2. Start the ONOS cluster (optional)
cd controller
sudo docker compose up -d            # Starts 3 ONOS + 3 Atomix nodes
cd ..

# 3. Run the dashboard
sudo ./run.sh                        # Root needed for live packet capture
```

The dashboard runs on **http://localhost:8501**.

Without `sudo`, live capture via Scapy is unavailable, and the dashboard falls
back to simulated data (still fully functional for UI testing).

---

## Modules Explained

### `config.py` — Central Configuration

All shared constants in one place:

| Constant | Purpose |
|---|---|
| `COLORS` | SOC-themed palette (cyan, green, purple, orange, red backgrounds) |
| `SEVERITY_COLORS` | LOW→CRITICAL color mapping |
| `PROTOCOL_COLORS` | Modbus=DNP3=IEC104 colors |
| `MODBUS_PORT`, `IEC104_PORT`, `DNP3_PORT` | Standard ICS port numbers |
| `MODBUS_SCAN_PORTS` | Extended ports 500-504 for scan detection |
| `CAPTURE_INTERFACE`, `CAPTURE_ENABLED` | Default capture settings |
| `FLOW_TIMEOUT` | 120s idle timeout for flow-based detection |
| Model paths | `modbus/modbus.keras`, `iec/model.keras`, `dnp3/dnp3_4.keras` |
| Protocol constants | `DNP3_FUNCTION_CODES`, `MODBUS_FUNCTION_CODES`, `IEC104_ASDU_TYPES`, `IEC104_COT` |
| Attack enumerations | `DNP3_ATTACKS`, `MODBUS_ATTACKS`, `IEC104_ATTACKS` |

### `services/event_bus.py` — Thread-Safe Message Bus

Three event dataclasses carry data through the pipeline:

```
RawPacketEvent (Scapy → processor)
  ├── src_ip, dst_ip, src_port, dst_port, protocol
  ├── tcp_flags, tcp_seq, tcp_ack, tcp_window, tcp_checksum
  ├── eth_src, eth_dst, ip_ttl
  ├── arp_opcode, arp_hw_size (ARP packets only)
  ├── packet_len
  └── payload (raw bytes)

ClassifiedPacketEvent (per-packet — Modbus)
  ├── inherits RawPacketEvent fields
  ├── function_code, unit_id, register_addr
  ├── prediction (attack label string)
  ├── confidence (float 0.0–1.0)
  └── severity (LOW/MEDIUM/HIGH/CRITICAL)

ClassifiedFlowEvent (per-flow — DNP3 / IEC104)
  ├── src_ip, dst_ip, src_port, dst_port, protocol
  ├── features (list of floats in FEATURE_COLS order)
  ├── prediction, confidence, severity
  ├── flow_duration, num_packets
  └── packets (list of per-packet records for charting)
```

`EventBus.publish(event)` puts the event on a `queue.Queue`.
`EventBus.drain_all()` returns everything queued since last call — called every
2s from `simulator.py`.

### `services/capture_engine.py` — Scapy Capture Thread

- **`CaptureEngine(interface, on_packet)`** — runs Scapy `sniff()` in a daemon
  thread with a BPF filter targeting ICS ports (502, 2404, 20000, 500-504) plus
  ARP. On `lo` (loopback), the BPF filter is skipped.
- **`extract_packet_fields(pkt)`** — the bridge between Scapy and the dashboard.
  Extracts IP/TCP/ARP fields, normalizes types, determines the protocol via
  port, and returns a dict suitable for `RawPacketEvent`. ARP packets are tagged
  as `protocol="Modbus"` so they reach the Modbus classifier for MITM detection.

### `services/flow_manager.py` — Bidirectional Flow Tracking

- **`FlowManager(timeout, expire_callback)`** — tracks flows by 5-tuple
  (src_ip, dst_ip, src_port, dst_port, protocol). Each flow accumulates packet
  records and tracks forward/backward direction.
- **`add_packet()`** — returns a `flow_key`. Automatically expires stale flows
  (duration > timeout) before adding.
- **`FlowTimeoutWatcher`** — daemon thread that periodically calls
  `get_expired_flows()` to detect idle timeouts and trigger the expire callback.

Used by DNP3 and IEC104 (two independent managers).

### `services/modbus_features.py` — 31 Per-Packet Features

Extracts exactly the same 31 features as the PyShark reference script
(`modbus/ids.py`):

| Category | Features |
|---|---|
| ARP | `arp.opcode`, `arp.hw.size` |
| TCP | `tcp.ack`, `tcp.checksum`, `tcp.dstport`, `tcp.flags`, `tcp.len`, `tcp.seq`, `tcp.srcport`, `tcp.time_delta`, `tcp.window_size`, `tcp.connection.syn` |
| IP | `ip.dst`, `ip.len`, `ip.proto`, `ip.src`, `ip.ttl` |
| Ethernet | `eth.dst`, `eth.src`, `eth.type` |
| MBTCP | `mbtcp.len`, `mbtcp.trans_id`, `mbtcp.unit_id`, `mbtcp.proto_id`, `mbtcp.func_code`, `mbtcp.exception`, `mbtcp.coil_val` |

Key detail: `tcp.connection.syn` uses `(flags & 0x02)` only (matching
Wireshark's computed field, not `SYN && !ACK`).

### `services/dnp3_features.py` — 50 Per-Flow Features

Matches the retrained 50-feature / 7-class model (`dnp3/test.py`). Computed when
a flow expires:

- Packet counts (fwd/bwd)
- Data-link and transport layer lengths (max/min/mean/std per direction)
- Flow bytes/sec, packet bytes/sec
- IAT statistics (flow-wide, fwd, bwd)
- Active/idle time stats
- Frame addresses (src/dst)
- Function code mode/most common
- Master vs slave counts

### `services/iec104_features.py` — 113 Per-Flow Features

93 base + 20 derived features matching the reference (`iec/iec104_ids.py`):

- Ports, idle/active times
- IAT stats (min, max, mean, std)
- Packet/byte rates
- APDU lengths per direction (I, S, U frames)
- TCP flags counts
- COT counts, Type ID categories
- Window sizes, bulk stats
- 20 derived ratios (fw/bw, message types, APDU CV, IAT regularity,
  COT density, control/monitor ratio, burst energy features)

### `services/classifier_service.py` — ML Inference

- **`load_all()`** — called once at startup. Loads three `.keras` models and
  three `.pkl` scalers using `tf.keras.models.load_model()` and `joblib.load()`.
- **`predict(protocol, features)`** — builds a feature vector as a 2D numpy
  array in the exact `FEATURE_COLS` order from the corresponding
  `*_features.py`, scales it with the fitted `StandardScaler`, runs
  `model.predict()`, and returns `(label_string, confidence)`.
- **Fallback**: if a model fails to load, returns a weighted random prediction
  biased toward "Normal" (so the dashboard stays functional).

### `services/traffic_processor.py` — Main Orchestrator

The most complex module. Connects capture → parse → features → classify → publish.

- **`process_raw_packet(event)`** — protocol dispatch:
  - ARP → Modbus (MITM detection)
  - Port 502, 500-504 → Modbus
  - Port 20000 → DNP3
  - Port 2404 → IEC104
- **`_process_modbus(event)`**: parse MBAP → extract 31 features →
  predict → publish `ClassifiedPacketEvent`
- **`_process_dnp3(event)`**: parse link/transport/app layers → extract frames →
  add to flow manager → on expire: compute 50 features → predict →
  publish `ClassifiedFlowEvent` with per-packet records
- **`_process_iec104(event)`**: parse APDUs → add to flow manager →
  on expire: compute 113 features → predict →
  publish `ClassifiedFlowEvent` with per-APDU records
- **`_assign_severity(label)`**: CRITICAL for RESTART/STOP/Unauthorized/
  Flooding/MITM; MEDIUM for others

### `services/cluster_health.py` — ONOS + Atomix Liveness

Checks the Docker Compose cluster on the System Status page.

- **`check_all()`**: runs `docker ps --format json` once, then for each ONOS
  node: hits `http://localhost:{port}/onos/v1/cluster` (auth `onos:rocks`) to
  get member count and API status. Atomix nodes checked via Docker status only.
  Results cached for 5 seconds.
- **`start_container(name)` / `stop_container(name)`**: wraps `docker start/stop`.
- **`start_cluster()` / `stop_cluster()`**: wraps `docker compose up -d / down`
  from the `controller/` directory.
- **`_sudo_cmd()`**: auto-detects whether `sudo -n` is needed (checks if the
  current user can run `docker ps` directly).

### `data/simulator.py` — Data Layer

The bridge between the background detection pipeline and the Streamlit UI.

- **`init_session_state()`**: initializes all `st.session_state` keys:
  - DataFrames: `packets_df`, `modbus_df`, `dnp3_df`, `iec104_df`, `alerts_df`
  - Time series: `traffic_ts`, `traffic_modbus_ts`, `traffic_dnp3_ts`,
    `traffic_iec104_ts`
  - Counters, system metrics, logs
- **`process_events_from_bus()`**: drains `EventBus` and converts each event to
  DataFrame rows. DNP3/IEC104 flow events are expanded via
  `_flow_event_to_rows()` — one row per frame/APDU (not per flow).
- **`tick()`**: called every 2s by `app.py` via `st_autorefresh`. Reads events,
  updates session state, updates system metrics and time series.
- **Capping**: all DataFrames capped at 5000 rows to prevent memory issues.

### Page Modules — UI

Each page follows the same pattern:

1. Render a styled header with protocol name
2. Read its DataFrame from `st.session_state`
3. Render KPI cards, charts, and tables
4. Provide tabs for detail views (packet table, alerts, inspector)

| Page | Monitors | Key Charts |
|---|---|---|
| `overview.py` | All | Traffic timeline, protocol pie, stacked area, attack timeline, severity bar, top IPs |
| `modbus.py` | Modbus | FC histogram, read/write donut, register heatmap, FC timeline, unit ID bar, source IP bar |
| `dnp3.py` | DNP3 | FC histogram, attack type donut, sequence scatter, FC timeline, master/slave donut, duration scatter |
| `iec104.py` | IEC104 | Frame type donut, ASDU bar, sequence scatter, COT bar, frame type area, COT gauge, APDU length bar |
| `alerts.py` | All | Severity/protocol bars, filter controls, alert table, detail expander |
| `analytics.py` | All | ML gauges, confusion matrix, per-protocol performance bars, attack distribution |
| `pcap_analysis.py` | Offline | Upload → simulated analysis → protocol pie, severity bar, timeline, tables |
| `system_status.py` | Cluster | Service health indicators, ONOS/Atomix node cards, system gauges, CPU history, model info, settings |

---

## Data Flow (End to End)

```
1. Packet arrives on interface
         │
2. Scapy sniff() → CaptureEngine
         │
3. extract_packet_fields() → RawPacketEvent
         │
4. TrafficProcessor.process_raw_packet()
         │
   ┌─────┴─────────────────────────────┐
   │                                    │
   ▼                                    ▼
Modbus:                          DNP3 / IEC104:
 parse → 31 features             parse → FlowManager.add_packet()
 predict                         ... time passes ...
 publish ClassifiedPacketEvent   FlowTimeoutWatcher triggers expire
                                 compute features (50 / 113)
                                 predict
                                 publish ClassifiedFlowEvent
   │                                    │
   └─────┬──────────────────────────────┘
         │
         ▼
5. EventBus (queue.Queue)
         │ (drained every 2s)
         ▼
6. simulator.process_events_from_bus()
   → convert to DataFrame rows
   → append to st.session_state.*
         │
         ▼
7. Page re-render (every 2s auto-refresh)
   → read st.session_state
   → plotly + streamlit → browser
```

---

## Detection Models

| Protocol | Model | Classes | Features | Granularity |
|---|---|---|---|---|
| Modbus | `modbus.keras` | Normal, Backdoor, MITM, Port_Scanning | 31 | Per-packet |
| DNP3 | `dnp3_4.keras` | Normal, DISABLE_UNSOLICITED, INIT_DATA, RECONNAISSANCE, REPLAY, RESTART, STOP_APP | 50 | Per-flow (120s timeout) |
| IEC104 | `model.keras` | NORMAL, C_CI, C_RD, C_RP, C_SC, C_SE, M_SP | 113 | Per-flow (120s timeout) |

The scalers (`standard_scaler.pkl`, `dnp_scaler_4.pkl`, `scaler.pkl`) were fitted
on the original training data. Feature vectors are transformed before inference.

---

## Detection Modes

**Modbus — Per-packet.** Each Modbus ADU is independently classified. This
catches individual malicious writes (unauthorized register changes), port scans
(connection attempts on ports 500-504), and ARP spoofing (MITM).

**DNP3 & IEC104 — Per-flow.** Packets accumulate in bidirectional flows. When a
flow expires (idle > 120s or duration > 120s), the full sequence is classified.
This catches multi-packet attacks like Replay, Stop Application, Restart, and
initiate data maneuvers that span multiple frames.

---

## Running the ONOS Cluster

The `controller/docker-compose.yml` starts 6 containers on its own bridge
network (`onos-net`, `10.0.1.0/24`):

```
Container   | IP           | Host Port Mappings         | Role
------------|--------------|---------------------------|---|--------
atomix1     | 10.0.1.11    | (none)                    | Raft member
atomix2     | 10.0.1.12    | (none)                    | Raft member
atomix3     | 10.0.1.13    | (none)                    | Raft member
onos1       | 10.0.1.21    | 8181 → 8181  8101 → 8101 | Controller
onos2       | 10.0.1.22    | 8182 → 8181  8102 → 8101 | Controller
onos3       | 10.0.1.23    | 8183 → 8181  8103 → 8101 | Controller
```

ONOS REST API is checked via `http://localhost:818[1-3]/onos/v1/cluster`
with HTTP Basic auth `onos:rocks`.

From the **System Status** page you can:
- View container running status + uptime for all 6 nodes
- See API online/offline + active member count per ONOS node
- Start/Stop individual containers
- Start/Stop the entire cluster

---

## How to Extend

### Add a New Attack Type
1. Add the label to the appropriate `*_ATTACKS` list in `config.py`
2. Retrain the model with the new class
3. Regenerate the scaler
4. Update `classifier_service.py` `LABEL_MAP`

### Add a New Visualization
1. Add a chart factory in `components/charts.py`
2. Find the relevant page module in `pages/`
3. Read the corresponding DataFrame from `st.session_state`
4. Render the chart with `st.plotly_chart()`

### Add a New Protocol
1. Create `services/<proto>_features.py` with `FEATURE_COLS` +
   `extract_features()` / `compute_features()`
2. Add parser functions to `traffic_processor.py`
3. Add a `ClassifiedPacketEvent` or `ClassifiedFlowEvent` case in `simulator.py`
4. Create `services/<proto>_model.keras` + `scaler.pkl`
5. Register in `classifier_service.py`
6. Create `pages/<proto>.py` with visualizations
7. Add nav entry in `app.py`

### Customize the Theme
Edit `styles/theme.css` CSS variables:
```css
:root {
  --bg-primary: #0a0e1a;
  --cyan:       #00d4ff;
  --green:      #00ff88;
  ...
}
```
