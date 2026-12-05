# ONOS SDN & ICS Intrusion Detection System (IDS) Testbed

An integrated Software-Defined Networking (SDN) and Industrial Control System (ICS) cybersecurity testbed combining a **3-node ONOS + Atomix controller cluster**, a **Mininet OpenFlow 1.3 topology** with automated traffic mirroring, **TensorFlow/Keras ML-based IDS engines** for **Modbus TCP**, **DNP3**, and **IEC 60870-5-104**, traffic/attack simulators, and a real-time **Streamlit SOC Dashboard**.

---

## Table of Contents

- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [How to Run](#how-to-run)
  - [1. Start the ONOS + Atomix SDN Cluster](#1-start-the-onos--atomix-sdn-cluster)
  - [2. Launch the Mininet Topology](#2-launch-the-mininet-topology)
  - [3. Run the ICS IDS Dashboard](#3-run-the-ics-ids-dashboard)
  - [4. Run the Standalone Multi-Protocol IDS](#4-run-the-standalone-multi-protocol-ids)
- [How to Use (Traffic & Attack Simulation)](#how-to-use-traffic--attack-simulation)
  - [Modbus TCP Simulation & Attacks](#modbus-tcp-simulation--attacks)
  - [DNP3 Simulation & Attacks](#dnp3-simulation--attacks)
  - [PCAP Replay & Streaming](#pcap-replay--streaming)
  - [Flask CoreUI Starter (Optional)](#flask-coreui-starter-optional)

---

## Project Structure

```text
onos/
├── docker-compose.yml          # Root 6-container cluster (3 Atomix + 3 ONOS 2.5.0 nodes)
├── config/                     # Cluster bootstrap configs mounted by docker-compose.yml
│   ├── atomix1.json            # Atomix node 10.0.1.11 Raft & bootstrap config
│   ├── atomix2.json            # Atomix node 10.0.1.12 Raft & bootstrap config
│   ├── atomix3.json            # Atomix node 10.0.1.13 Raft & bootstrap config
│   ├── cluster1.json           # ONOS node 10.0.1.21 cluster config
│   ├── cluster2.json           # ONOS node 10.0.1.22 cluster config
│   └── cluster3.json           # ONOS node 10.0.1.23 cluster config
│
├── topo.py                     # Mininet topology (s1-s3, h1-h9) + OVS port mirroring
├── capture.sh                  # Replay modbus.pcap, dnp3.pcap, iec104.pcap via tcpreplay
├── recive.sh                   # Listen on TCP ports 9999/9998/9996 to receive PCAP streams
├── modbus.pcap                 # Sample Modbus TCP capture
├── dnp3.pcap                   # Sample DNP3 capture
├── iec104.pcap                 # Sample IEC 60870-5-104 capture
│
├── dashboard/                  # Real-time Streamlit ICS IDS SOC Dashboard (see dashboard/README.md)
│   ├── app.py                  # Main Streamlit application
│   ├── config.py               # Ports, capture mode, model paths, UI theme constants
│   ├── setup.sh / run.sh       # Python 3.11 venv setup and launch scripts
│   ├── services/               # Capture engines, flow managers, feature extractors, ML inference
│   ├── pages/                  # 8 SOC monitoring pages (Overview, Modbus, DNP3, IEC104, etc.)
│   ├── controller/             # Self-contained ONOS + Atomix Docker Compose for dashboard controls
│   └── recive/                 # Persistent netcat PCAP receiver script & target .pcap files
│
├── ids/                        # Standalone multi-protocol IDS & DNP3 testbed
│   ├── ids.py                  # Live Scapy/VXLAN multi-protocol IDS CLI (Modbus, DNP3, IEC104)
│   ├── ids_config.json         # Interface, model, scaler, and ONOS endpoint configuration
│   ├── capture.py              # Offline DNP3 PCAP-to-CSV flow feature extractor
│   ├── models/                 # Trained .keras models (modbus.keras, dnp3.keras, iec104.keras)
│   ├── scaller/                # Fitted scalers (scaler_dnp3.pkl, scaler_iec104.pkl)
│   ├── dnp3/                   # pydnp3 master, slave, attack scripts, and source build
│   ├── test_ids/               # Experimental models, scalers, and protocol IDS test scripts
│   └── *.pcap / *.csv          # Captured datasets and classification outputs
│
├── modbus/                     # Standalone Modbus TCP lab & PyShark IDS
│   ├── modbus_server.py        # Async pymodbus TCP server on 127.0.0.1:502
│   ├── modbus_client.py        # Async pymodbus client (reads/writes holding registers)
│   ├── simulate_attacks.py     # Scapy attack generator (SYN/FIN/XMAS/NULL port scans, ARP MITM)
│   ├── ids.py                  # Standalone PyShark-based 31-feature Modbus IDS
│   ├── modbus.keras            # Trained 4-class Modbus Keras model
│   ├── standard_scaler.pkl     # Fitted scikit-learn StandardScaler
│   └── test_*.py / inspect_scaler.py  # Model, parser, ARP, and scaler inspection scripts
│
└── flask-coreui/               # AppSeed Flask + CoreUI starter web template
    ├── run.py                  # Flask application entrypoint
    ├── apps/                   # Blueprints (authentication, home), SQLite DB, CoreUI templates
    ├── Dockerfile              # Container build for Flask app
    └── docker-compose.yml      # Standalone Compose setup for Flask + Nginx
```

---

## Prerequisites

Depending on which parts of the workspace you run, ensure the following are installed on Linux:

- **Docker & Docker Compose** — required for the ONOS + Atomix cluster (`docker-compose.yml`).
- **Mininet & Open vSwitch (`ovs-vsctl`)** — required for `topo.py`.
- **Python 3.11+** — `dashboard/` requires **Python 3.11** (see `dashboard/setup.sh`); `ids/` and `modbus/` use virtual environments (`venv` / `venv_dnp3` / `tf-env`) with TensorFlow, Scapy, `scikit-learn`, `joblib`, `numpy`, and `pymodbus`/`pyshark`/`pydnp3` as needed.
- **Networking tools** — `tcpreplay` (for `capture.sh`), `nc` / `netcat` (for `recive.sh`), and `tshark` (for PyShark in `modbus/ids.py`).
- **Root privileges (`sudo`)** — required for Mininet, raw packet sniffing (Scapy/PyShark), and `tcpreplay`.

---

## How to Run

### 1. Start the ONOS + Atomix SDN Cluster

From the repository root, launch the 3 Atomix nodes (`10.0.1.11`–`10.0.1.13`) and 3 ONOS 2.5.0 controllers (`10.0.1.21`–`10.0.1.23`) on the `onos-net` (`10.0.1.0/24`) bridge network:

```bash
docker compose up -d
```

Check container status:

```bash
docker compose ps
```

| Service | Container IP | Exposed Host Ports | Role |
|---|---|---|---|
| `atomix1`–`atomix3` | `10.0.1.11`–`10.0.1.13` | Internal (`5679`) | Distributed Raft state store |
| `onos1` | `10.0.1.21` | `8181` (REST/UI), `8101` (CLI), `6633`, `6653` (OpenFlow) | Primary controller node |
| `onos2` | `10.0.1.22` | `8182` (REST/UI), `8102` (CLI), `6634`, `6645` (OpenFlow) | Controller node 2 |
| `onos3` | `10.0.1.23` | `8183` (REST/UI), `8103` (CLI), `6635`, `6655` (OpenFlow) | Controller node 3 |

- **ONOS Web GUI:** `http://localhost:8181/onos/ui` (default credentials: `onos` / `rocks`)
- **ONOS REST API:** `http://localhost:8181/onos/v1/cluster` (and ports `8182`, `8183`)

To stop the cluster:

```bash
docker compose down
```

---

### 2. Launch the Mininet Topology

`topo.py` creates a 3-switch OpenFlow 1.3 topology (`s1`, `s2`, `s3`) with 9 hosts (`h1`–`h9`, IPs `10.0.0.1/24`–`10.0.0.9/24`), connects every switch to all 3 ONOS OpenFlow ports (`6653`, `6645`, `6655`) for High Availability mastership, and configures OVS port mirrors (`mirror1`, `mirror2`, `mirror3`) for packet inspection.

> **Note on Controller IP:** `topo.py` currently sets `ONOS_OF_IP = '192.168.100.21'` and `ONOS_REST_IP = '192.168.100.21'`. If your ONOS Docker cluster runs locally on the same machine, update those constants in `topo.py` to `'127.0.0.1'` (or your Docker host's reachable IP) before running.

```bash
sudo python3 topo.py
```

Once inside the Mininet CLI:

```text
mininet> pingall
mininet> nodes
mininet> exit
```

Mirrored traffic can be captured on Linux interfaces `mirror1`, `mirror2`, and `mirror3` (e.g., via Wireshark or Scapy).

---

### 3. Run the ICS IDS Dashboard

The Streamlit SOC dashboard lives in `dashboard/`. For full setup, configuration, and page-by-page documentation, see [`dashboard/README.md`](dashboard/README.md).

Quick launch:

```bash
cd dashboard
./setup.sh          # One-time setup (creates Python 3.11 venv_tf & installs requirements)
sudo ./run.sh       # Launches Streamlit at http://localhost:8501
```

---

### 4. Run the Standalone Multi-Protocol IDS

`ids/ids.py` provides a terminal-based real-time IDS that sniffs live traffic (or VXLAN-encapsulated traffic on UDP port `4789`) across Modbus (`502`), DNP3 (`20000`), and IEC 104 (`2404`) using TensorFlow/Keras models defined in `ids/ids_config.json`.

Review `ids/ids_config.json` first (set `"interfaces"` and verify model/scaler paths), then run with an environment that has TensorFlow, Scapy, NumPy, and `joblib` installed:

```bash
cd ids
sudo python3 ids.py ids_config.json
```

To extract flow-level DNP3 features from an offline `.pcap` file into CSV:

```bash
python3 ids/capture.py <input.pcap> <output.csv>
```

---

## How to Use (Traffic & Attack Simulation)

### Modbus TCP Simulation & Attacks

Using the environment in `modbus/` (or `modbus/venv`):

1. **Start the Modbus TCP Server** (binds to `127.0.0.1:502`, requires `sudo` for port `< 1024`):
   ```bash
   cd modbus
   sudo ./venv/bin/python modbus_server.py
   ```
2. **Generate Normal Modbus Traffic** (in a second terminal):
   ```bash
   cd modbus
   ./venv/bin/python modbus_client.py
   ```
3. **Simulate Attacks** (in a third terminal):
   ```bash
   cd modbus
   sudo ./venv/bin/python simulate_attacks.py
   ```
   Supports SYN/FIN/XMAS/NULL port scans against ports `500`–`504` and ARP spoofing (MITM) frames.
4. **Run Standalone PyShark Modbus IDS**:
   ```bash
   cd modbus
   sudo ./venv/bin/python ids.py
   ```

### DNP3 Simulation & Attacks

Using `ids/dnp3/` (`venv_dnp3` with `pydnp3`):

- **Start the DNP3 Outstation (Slave)** (defaults to port `20001`; pass `--port 20000` for direct master connections):
  ```bash
  cd ids/dnp3
  ./venv_dnp3/bin/python dnp3_slave.py --port 20000
  ```
- **Start Normal DNP3 Master Traffic** (1-second Class 1 polling generating 60 fwd + 60 bwd packets per 60s flow):
  ```bash
  ./venv_dnp3/bin/python dnp3_master.py
  # Or over WiFi NIC:
  ./venv_dnp3/bin/python dnp3_master.py --wifi --slave-ip <SLAVE_IP>
  ```
- **Launch DNP3 Attacks** (`DISABLE_UNSOLICITED`, `INIT_DATA`, `RECONNAISSANCE`, `REPLAY`, `RESTART`, `STOP_APP`):
  ```bash
  ./venv_dnp3/bin/python attack.py <ATTACK_NAME>
  ```
  > For `RESTART`, start `dnp3_slave.py` on port `20001` first, then run `python attack.py RESTART` (which starts a proxy on port `20000` and injects restart frames into the session).

### PCAP Replay & Streaming

- **Replay sample PCAPs onto a network interface** (edit interface `wlp0s20f3` in `capture.sh` if needed):
  ```bash
  bash capture.sh
  ```
- **Receive streamed PCAPs via netcat** (listens on ports `9999` → `modbus.pcap`, `9998` → `dnp3.pcap`, `9996` → `iec104.pcap`):
  ```bash
  bash recive.sh
  ```
  From a sender machine, stream a capture with:
  ```bash
  nc <receiver_ip> 9999 < modbus.pcap
  nc <receiver_ip> 9998 < dnp3.pcap
  nc <receiver_ip> 9996 < iec104.pcap
  ```

### Flask CoreUI Starter (Optional)

`flask-coreui/` contains a standalone Flask CoreUI dashboard template (with SQLite authentication and Bootstrap UI):

```bash
cd flask-coreui
source venv/bin/activate
python run.py
```
Or run via Docker Compose:
```bash
cd flask-coreui
docker compose up -d
```
