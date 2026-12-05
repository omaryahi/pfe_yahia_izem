# ICS IDS Dashboard

A real-time **Industrial Control System (ICS) Intrusion Detection System (IDS)** SOC dashboard built with **Streamlit**, **Scapy**, **Plotly**, and **TensorFlow/Keras**. It monitors **Modbus TCP**, **DNP3**, and **IEC 60870-5-104** traffic, runs ML-based attack classification (per-packet for Modbus; per-flow for DNP3 and IEC104), and provides integrated Docker health & lifecycle management for an **ONOS + Atomix** SDN cluster.

---

## Table of Contents

- [Project Structure](#project-structure)
- [Architecture & Detection Pipeline](#architecture--detection-pipeline)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [How to Run](#how-to-run)
- [Operating Modes & Configuration](#operating-modes--configuration)
  - [1. PCAP Receiver Mode (Default)](#1-pcap-receiver-mode-default)
  - [2. Live Network Interface Capture Mode](#2-live-network-interface-capture-mode)
  - [3. Simulated Fallback Mode](#3-simulated-fallback-mode)
- [How to Use the Dashboard](#how-to-use-the-dashboard)
- [Standalone Protocol Scripts & Models](#standalone-protocol-scripts--models)

---

## Project Structure

```text
dashboard/
├── app.py                      # Main Streamlit entry point, sidebar nav, auto-refresh (2s)
├── config.py                   # Central config: capture mode, ports, colors, model paths
├── requirements.txt            # Python dependencies (Streamlit, TF, Scapy, Plotly, etc.)
├── setup.sh                    # Creates Python 3.11 venv (venv_tf) and installs dependencies
├── run.sh                      # Runs syntax checks, verifies TensorFlow, launches Streamlit
├── guid.md                     # Developer reference guide
├── docs/
│   └── architecture.md         # Thread pool architecture & PCAP listener recovery notes
│
├── services/                   # Detection engine & cluster health backend
│   ├── __init__.py
│   ├── event_bus.py            # Thread-safe Queue & event dataclasses
│   ├── capture_engine.py       # Live Scapy NIC sniffer (CaptureEngine)
│   ├── pcap_engine.py          # Incremental PCAP file poller (PcapCaptureEngine)
│   ├── protocol_detector.py    # Port-to-protocol mapping (502, 2404, 20000)
│   ├── flow_manager.py         # Bidirectional 5-tuple flow tracker + FlowTimeoutWatcher
│   ├── traffic_processor.py    # Protocol parsers, thread pools, classification orchestrator
│   ├── classifier_service.py   # Loads Keras models & StandardScalers, runs inference
│   ├── modbus_features.py      # 31 per-packet features for Modbus TCP / ARP
│   ├── dnp3_features.py        # 50 per-flow features for DNP3
│   ├── iec104_features.py      # 113 per-flow features (93 base + 20 derived) for IEC104
│   └── cluster_health.py       # Docker & ONOS REST API status + container start/stop
│
├── data/
│   ├── __init__.py
│   └── simulator.py            # Drains EventBus into session DataFrames (5,000-row cap) or simulates
│
├── components/                 # Reusable dark-SOC UI widgets
│   ├── __init__.py
│   ├── cards.py                # KPI cards, status badges, section headers
│   ├── charts.py               # Plotly chart factories (timelines, pies, heatmaps, gauges)
│   └── tables.py               # Styled packet & alert DataFrame tables
│
├── pages/                      # Dashboard pages (8 views)
│   ├── __init__.py
│   ├── overview.py             # Global traffic timeline, protocol split, severity & top IPs
│   ├── dnp3.py                 # DNP3 function codes, master/slave activity, sequence & flows
│   ├── modbus.py               # Modbus function codes, read/write ratio, register heatmap
│   ├── iec104.py               # IEC104 I/S/U frames, ASDU types, COT & APDU lengths
│   ├── alerts.py               # Filterable SIEM-style alert table & packet inspector
│   ├── analytics.py            # ML model metrics, confusion matrix & attack distributions
│   ├── pcap_analysis.py        # Offline PCAP upload view
│   └── system_status.py        # System CPU/RAM/network + ONOS & Atomix cluster controls
│
├── styles/
│   └── theme.css               # Custom dark SOC CSS styling
│
├── recive/                     # PCAP receiver directory (used when PCAP_MODE = True)
│   ├── recive.sh               # Persistent nc listeners on ports 9999, 9998, 9996
│   ├── modbus.pcap             # Appended/written by port 9999 listener
│   ├── dnp3.pcap               # Appended/written by port 9998 listener
│   └── iec104.pcap             # Appended/written by port 9996 listener
│
├── controller/                 # ONOS + Atomix Docker Compose stack managed by System Status
│   ├── docker-compose.yml      # 3 Atomix (3.1.5) + 3 ONOS (2.5.0) containers on 10.0.1.0/24
│   └── config/                 # atomix1-3.json & cluster1-3.json
│
├── modbus/                     # Modbus model, scaler & standalone utilities
│   ├── modbus.keras            # 4-class Keras model (Backdoor, MITM, Normal, Port_Scanning)
│   ├── standard_scaler.pkl     # Fitted StandardScaler
│   ├── ids.py                  # Standalone PyShark Modbus IDS
│   ├── modbus_server.py        # Async pymodbus test server
│   ├── modbus_client.py        # Async pymodbus test client
│   └── simulate_attacks.py     # Port scan & ARP spoofing generator
│
├── dnp3/                       # DNP3 model, scaler & standalone IDS
│   ├── dnp3_4.keras            # 7-class Keras model
│   ├── dnp_scaler_4.pkl        # Fitted StandardScaler (50 features)
│   └── test.py                 # Standalone Scapy DNP3 IDS
│
└── iec/                        # IEC104 model, scaler & standalone IDS
    ├── model.keras             # 7-class Keras model
    ├── scaler.pkl              # Fitted StandardScaler (113 features)
    └── iec104_ids.py           # Standalone Scapy IEC104 IDS
```

---

## Architecture & Detection Pipeline

The dashboard uses a multi-threaded background pipeline decoupled from the Streamlit UI via a thread-safe `EventBus`:

1. **Ingestion (`CaptureEngine` or `PcapCaptureEngine`)**: Captures raw TCP/IP (and ARP) frames and emits `RawPacketEvent` objects.
2. **Dispatch (`TrafficProcessor`)**:
   - **Modbus TCP (ports `502`, `500–504`, plus ARP for MITM detection)** → dispatched to `_executor_modbus` (up to 4 workers) for **per-packet** classification using 31 features (`ClassifiedPacketEvent`).
   - **DNP3 (port `20000`) & IEC 60870-5-104 (port `2404`)** → dispatched to `_executor_others` (up to 4 workers), parsed into frames/APDUs, and grouped by bidirectional 5-tuple in `FlowManager`. When a flow expires (`FLOW_TIMEOUT = 120.0` seconds), `FlowTimeoutWatcher` triggers feature extraction (50 features for DNP3, 113 for IEC104) and ML classification (`ClassifiedFlowEvent`).
3. **ML Inference (`ClassifierService`)**: Scales feature vectors with the protocol's `StandardScaler` (`.pkl`) and predicts class + confidence using the `.keras` model.
4. **UI Refresh (`app.py` + `data/simulator.py`)**: Every `2000 ms` (`st_autorefresh`), `tick()` drains `EventBus` into `st.session_state` DataFrames (capped at 5,000 rows) and re-renders charts and tables.

### Detection Models

| Protocol | Model File | Scaler File | Features | Granularity | Classes |
|---|---|---|---|---|---|
| **Modbus** | `modbus/modbus.keras` | `modbus/standard_scaler.pkl` | 31 | Per-packet | `Backdoor`, `MITM`, `Normal`, `Port_Scanning` |
| **DNP3** | `dnp3/dnp3_4.keras` | `dnp3/dnp_scaler_4.pkl` | 50 | Per-flow (120s timeout) | `DISABLE_UNSOLICITED`, `INIT_DATA`, `NORMAL`, `RECONNAISSANCE`, `REPLAY`, `RESTART`, `STOP_APP` |
| **IEC104** | `iec/model.keras` | `iec/scaler.pkl` | 113 | Per-flow (120s timeout) | `C_CI`, `C_RD`, `C_RP`, `C_SC`, `C_SE`, `M_SP`, `NORMAL` |

---

## Prerequisites

- **Python 3.11** (`python3.11`, `python3.11-venv`, `python3.11-dev`) — required by `setup.sh` and TensorFlow dependencies.
- **Linux utilities**: `nc` (`netcat`) and `ss` (used when `PCAP_MODE = True` to auto-start `recive/recive.sh`).
- **Root / `CAP_NET_RAW`** (only required when using **Live Network Interface Capture Mode** with Scapy).
- **Docker & Docker Compose** (optional — required if managing the ONOS + Atomix cluster from the **System Status** page).

---

## Installation

Run the one-time setup script from inside `dashboard/`:

```bash
cd dashboard
chmod +x setup.sh run.sh
./setup.sh
```

This creates the `venv_tf` Python 3.11 virtual environment and installs all packages listed in `requirements.txt` (`streamlit`, `plotly`, `pandas`, `streamlit-autorefresh`, `numpy`, `scapy`, `psutil`, `scikit-learn`, `joblib`, `tensorflow`, `requests`).

---

## How to Run

### Standard Launch

```bash
cd dashboard
source venv_tf/bin/activate
sudo ./run.sh
```

`run.sh` performs an AST syntax check on all modules, verifies TensorFlow availability, and launches Streamlit on:

- **URL:** `http://localhost:8501`

> If you are running in **PCAP Receiver Mode** (`PCAP_MODE = True`, the default) or **Simulated Mode**, `sudo` is not strictly required for capture, though `sudo` may still be needed if your user lacks Docker socket permissions for the **System Status** page.

### Starting the ONOS + Atomix Cluster (Optional)

You can start the 6-node SDN cluster from the terminal:

```bash
cd dashboard/controller
sudo docker compose up -d
```

Or directly inside the dashboard UI on the **⚙️ System Status** page using the **Start Cluster** / **Stop Cluster** and per-node **▶ Start** / **⏹ Stop** buttons.

---

## Operating Modes & Configuration

All mode flags live in [`config.py`](config.py):

```python
CAPTURE_INTERFACE = "wlp0s20f3"    # Network interface for live capture
CAPTURE_ENABLED = True             # Enable live capture on startup
PCAP_MODE = True                   # Read from PCAP files instead of network interface
PCAP_DIR = os.path.join(_PROJECT_ROOT, "recive")
FLOW_TIMEOUT = 120.0               # Flow idle timeout in seconds (DNP3/IEC104)
```

### 1. PCAP Receiver Mode (Default)

When `PCAP_MODE = True`:
- On startup, `app.py` checks if ports `9999`, `9998`, and `9996` are listening (`ss -tlnp`). If not, it launches `recive/recive.sh` in its own process group (automatically cleaned up on exit).
- `PcapCaptureEngine` polls `recive/modbus.pcap`, `recive/dnp3.pcap`, and `recive/iec104.pcap` every `0.5s`, incrementally reading newly appended packets by byte offset and shifting timestamps to `datetime.now()`.
- The sidebar displays **`📁 PCAP MODE`**.

**How to feed traffic in PCAP Mode:**  
Stream PCAP files from any terminal or remote machine to the receiver ports:

```bash
nc <dashboard_host_ip> 9999 < modbus.pcap    # Port 9999 -> recive/modbus.pcap
nc <dashboard_host_ip> 9998 < dnp3.pcap      # Port 9998 -> recive/dnp3.pcap
nc <dashboard_host_ip> 9996 < iec104.pcap    # Port 9996 -> recive/iec104.pcap
```

`recive/recive.sh` wraps each `nc -l` in a `while true` loop so listeners automatically recover after each sender disconnects.

### 2. Live Network Interface Capture Mode

To sniff live traffic directly from a network interface (e.g., `wlp0s20f3`, `lo`, `mirror1`, or `any`):
1. Edit `config.py`: set `PCAP_MODE = False` and `CAPTURE_ENABLED = True`.
2. Run with root privileges (`sudo ./run.sh`).
3. The sidebar displays **`● LIVE CAPTURE`** along with a **Capture Interface** dropdown to switch interfaces dynamically at runtime.

### 3. Simulated Fallback Mode

If `PCAP_MODE = False` and `CAPTURE_ENABLED = False` (or if Scapy/capture is unavailable without `sudo`), the sidebar displays **`⚠ SIMULATED`** and `data/simulator.py` generates synthetic Modbus, DNP3, and IEC104 events every 2 seconds for UI demonstration and testing.

---

## How to Use the Dashboard

Navigate between the 8 views using the left sidebar (live packet, attack, and alert counters update every 2 seconds):

| Page | Purpose & Key Features |
|---|---|
| **🏠 Overview** | Real-time global packet timeline, protocol distribution pie chart, stacked protocol area chart, attack timeline, severity breakdown, and top source/destination IPs. |
| **🔷 DNP3 Monitor** | DNP3 KPIs, function code histogram, attack classification donut, sequence scatter plot, master vs. slave activity, and flow duration analysis. |
| **🟢 Modbus Monitor** | Modbus TCP KPIs, function code histogram, read/write ratio donut, register access heatmap, unit ID distribution, and source IP breakdown. |
| **🟣 IEC104 Monitor** | IEC 60870-5-104 KPIs, I/S/U frame type distribution, ASDU type bar chart, Cause of Transmission (COT) breakdown & gauge, sequence tracking, and APDU lengths. |
| **🚨 Alerts & Events** | SIEM-style alert console with severity/protocol filters, alert table, and expandable packet/flow detail inspector. |
| **📊 Analytics** | ML performance gauges, confusion matrix, per-protocol classification performance, and attack type distributions. |
| **📁 PCAP Analysis** | Drag-and-drop uploader for `.pcap`, `.pcapng`, and `.cap` files (currently runs a simulated inspection summary for uploaded files; use `PCAP_MODE` + `recive/` for real TensorFlow inference on PCAP streams). |
| **⚙️ System Status** | Host CPU/RAM/network gauges & history, service health indicators, loaded ML model status, and live **ONOS (`onos1`–`onos3`) + Atomix (`atomix1`–`atomix3`)** Docker container & REST API controls. |

---

## Standalone Protocol Scripts & Models

Each protocol directory also includes standalone CLI tools that can be run independently inside `venv_tf`:

- **DNP3 standalone IDS (`dnp3/test.py`)**:
  ```bash
  sudo ./venv_tf/bin/python dnp3/test.py --iface lo --model dnp3/dnp3_4.keras --scaler dnp3/dnp_scaler_4.pkl
  ```
- **IEC104 standalone IDS (`iec/iec104_ids.py`)**:
  ```bash
  sudo ./venv_tf/bin/python iec/iec104_ids.py --iface wlp0s20f3 --model iec/model.keras --scaler iec/scaler.pkl
  ```
- **Modbus standalone server / client / attack generator**:
  ```bash
  sudo ./venv_tf/bin/python modbus/modbus_server.py
  ./venv_tf/bin/python modbus/modbus_client.py
  sudo ./venv_tf/bin/python modbus/simulate_attacks.py
  ```
