"""
cluster_health.py — ONOS + Atomix cluster liveness checks (Docker + REST API)
"""

import json
import logging
import subprocess
import time
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

ONOS_NODES = [
    ("onos1", 8181),
    ("onos2", 8182),
    ("onos3", 8183),
]

ATOMIX_NODES = ["atomix1", "atomix2", "atomix3"]

ONOS_AUTH = ("onos", "rocks")

COMPOSE_DIR = "/home/omar/Desktop/onos/dashboard/controller"


@dataclass
class NodeStatus:
    name: str
    docker_running: bool = False
    docker_uptime: str = ""
    api_online: bool = False
    node_id: str = ""
    node_ip: str = ""
    members_active: int = 0
    members_total: int = 0
    error: str = ""


@dataclass
class AtomixStatus:
    name: str
    docker_running: bool = False
    docker_uptime: str = ""
    error: str = ""


def _sudo_cmd(cmd: list[str]) -> list[str]:
    """Prepend sudo if needed (check if user can run docker directly)."""
    try:
        subprocess.run(["docker", "ps"], capture_output=True, timeout=3)
        return cmd
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    try:
        subprocess.run(
            ["sudo", "-n", "docker", "ps"], capture_output=True, timeout=3
        )
        return ["sudo", "-n"] + cmd
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return cmd


def _run_docker_ps() -> dict[str, dict]:
    """Get running container info via docker ps (single call)."""
    try:
        cmd = _sudo_cmd(["docker", "ps", "--format", "{{json .}}", "--no-trunc"])
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        if result.returncode != 0:
            logger.warning(f"docker ps failed: {result.stderr.strip()}")
            return {}
        containers: dict[str, dict] = {}
        for line in result.stdout.strip().split("\n"):
            if not line:
                continue
            try:
                info = json.loads(line)
                containers[info.get("Names", "")] = info
            except json.JSONDecodeError:
                continue
        return containers
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        logger.warning(f"Docker not available: {e}")
        return {}


def check_onos_node(
    name: str, host_port: int, containers: dict[str, dict]
) -> NodeStatus:
    """Check a single ONOS node: Docker status + REST API health."""
    info = containers.get(name)
    running = info is not None and info.get("State") == "running"

    st = NodeStatus(
        name=name,
        docker_running=running,
        docker_uptime=info.get("Status", "") if info else "",
    )

    if not running:
        return st

    try:
        import requests

        resp = requests.get(
            f"http://localhost:{host_port}/onos/v1/cluster",
            auth=ONOS_AUTH,
            timeout=3,
        )
        if resp.status_code == 200:
            data = resp.json()
            st.api_online = True
            st.node_id = data.get("nodeId", "")
            st.node_ip = data.get("ip", "")
            members = data.get("members", [])
            st.members_active = sum(
                1 for m in members if m.get("active", False)
            )
            st.members_total = len(members)
        else:
            st.error = f"HTTP {resp.status_code}"
    except requests.exceptions.ConnectTimeout:
        st.error = "Connection timeout"
    except requests.exceptions.ConnectionError:
        st.error = "Connection refused"
    except Exception as e:
        st.error = str(e)[:80]

    return st


def check_atomix(
    name: str, containers: dict[str, dict]
) -> AtomixStatus:
    """Check Docker status for an Atomix container."""
    info = containers.get(name)
    running = info is not None and info.get("State") == "running"
    return AtomixStatus(
        name=name,
        docker_running=running,
        docker_uptime=info.get("Status", "") if info else "",
    )


@dataclass
class ClusterStatus:
    onos: list[NodeStatus] = field(default_factory=list)
    atomix: list[AtomixStatus] = field(default_factory=list)
    timestamp: float = 0.0
    error: str = ""


_CACHE: ClusterStatus | None = None
_CACHE_TTL = 5.0


def check_all() -> ClusterStatus:
    """Run all checks with a short TTL cache."""
    global _CACHE
    now = time.time()
    if _CACHE and (now - _CACHE.timestamp) < _CACHE_TTL:
        return _CACHE

    containers = _run_docker_ps()
    result = ClusterStatus(
        onos=[check_onos_node(name, port, containers) for name, port in ONOS_NODES],
        atomix=[check_atomix(name, containers) for name in ATOMIX_NODES],
        timestamp=now,
    )
    _CACHE = result
    return result


# ── Start / Stop actions ──────────────────────────────────────


def _docker_action(action: str, container: str) -> str:
    """Start or stop a single container. Returns error message or empty string."""
    try:
        cmd = _sudo_cmd(["docker", action, container])
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if result.returncode != 0:
            return result.stderr.strip() or f"docker {action} failed"
        _CACHE = None
        return ""
    except subprocess.TimeoutExpired:
        return f"Timeout running docker {action} {container}"
    except FileNotFoundError:
        return "Docker not found"
    except OSError as e:
        return str(e)


def start_container(name: str) -> str:
    return _docker_action("start", name)


def stop_container(name: str) -> str:
    return _docker_action("stop", name)


def _compose_action(action: str) -> str:
    try:
        cmd = _sudo_cmd(
            ["docker", "compose", "-f", "docker-compose.yml", action]
        )
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=30, cwd=COMPOSE_DIR
        )
        if result.returncode != 0:
            return result.stderr.strip() or f"docker compose {action} failed"
        _CACHE = None
        return ""
    except subprocess.TimeoutExpired:
        return f"Timeout running docker compose {action}"
    except FileNotFoundError:
        return "Docker not found"
    except OSError as e:
        return str(e)


def start_cluster() -> str:
    return _compose_action("up -d")


def stop_cluster() -> str:
    return _compose_action("down")
