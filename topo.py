# -*- coding: utf-8 -*-
import time
import json
import base64
import os
try:
    from urllib.request import urlopen, Request
except ImportError:
    from urllib2 import urlopen, Request

from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topo import Topo
from mininet.log import setLogLevel, info
from mininet.cli import CLI

# ─────────────────────────────────────────────
# NETWORK CONFIGURATION
# ─────────────────────────────────────────────
ONOS_OF_IP   = '192.168.100.21'
ONOS_REST_IP = '192.168.100.21'
ONOS_REST    = 'http://{}:8181/onos/v1'.format(ONOS_REST_IP)
ONOS_USER    = 'onos'
ONOS_PASS    = 'rocks'

SWITCH_PORTS = {
    's1': 6653,
    's2': 6645,
    's3': 6655,
}

# ─────────────────────────────────────────────
# AUTOMATED MIRRORING ENGINE
# ─────────────────────────────────────────────
def setup_mirrors(net):
    info('\n*** [MIRROR] Initializing Linux Tap Interfaces...\n')
    mirrors = {
        's1': ('mirror_s1', 'mirror1'),
        's2': ('mirror_s2', 'mirror2'),
        's3': ('mirror_s3', 'mirror3')
    }

    for sw_name, (m_name, m_intf) in mirrors.items():
        if sw_name in net:
            sw = net[sw_name]
            info('    -> Configuring {} to {}... '.format(sw_name, m_intf))

            # 1. Create the internal port in Linux if it doesn't exist
            sw.cmd('ovs-vsctl add-port {} {} -- set Interface {} type=internal'.format(sw_name, m_intf, m_intf))
            sw.cmd('ip link set {} up'.format(m_intf))

            # 2. Clear old mirrors and apply new one with correct ID ordering
            sw.cmd('ovs-vsctl clear Bridge {} mirrors'.format(sw_name))
            mirror_cmd = (
                'ovs-vsctl -- --id=@mir get Port {0} '
                '-- --id=@m create Mirror name={1} select_all=true output-port=@mir '
                '-- set Bridge {2} mirrors=@m'
            ).format(m_intf, m_name, sw_name)

            sw.cmd(mirror_cmd)
            info('OK\n')
    info('*** [MIRROR] All interfaces are UP. Ready for Wireshark.\n')


# ─────────────────────────────────────────────
# ONOS REST API & HEALTH UTILITIES
# ─────────────────────────────────────────────
def onos_get(path):
    url = '{}/{}'.format(ONOS_REST, path)
    creds = base64.b64encode(
        '{}:{}'.format(ONOS_USER, ONOS_PASS).encode('utf-8')
    ).decode('utf-8')
    req = Request(url)
    req.add_header('Authorization', 'Basic {}'.format(creds))
    try:
        resp = urlopen(req, timeout=5)
        return json.loads(resp.read().decode('utf-8'))
    except Exception as e:
        info('    [GET ERROR] {}: {}\n'.format(path, e))
        return None


def check_ports():
    import socket
    info('*** Checking OpenFlow ports\n')
    all_ok = True
    for sw, port in SWITCH_PORTS.items():
        try:
            s = socket.create_connection((ONOS_OF_IP, port), timeout=3)
            s.close()
            info('    {} port {} -> OK\n'.format(sw, port))
        except Exception:
            info('    {} port {} -> FAILED (forward missing?)\n'.format(sw, port))
            all_ok = False
    return all_ok


def check_onos_reachable():
    info('*** Checking ONOS REST at {}...\n'.format(ONOS_REST))
    data = onos_get('cluster')
    if data:
        nodes = data.get('nodes', [])
        info('    Reachable - {} node(s)\n'.format(len(nodes)))
        for n in nodes:
            info('    node={} status={}\n'.format(n.get('id'), n.get('status')))
        return True
    info('    ERROR: Cannot reach ONOS REST\n')
    return False


def wait_for_devices(expected=3, timeout=60):
    info('*** Waiting for {} switches...\n'.format(expected))
    for i in range(timeout):
        data = onos_get('devices')
        if data:
            devices = data.get('devices', [])
            found = len(devices)
            info('    [{}/{}s] {}/{} switches\n'.format(i, timeout, found, expected))
            if found >= expected:
                info('*** All switches connected\n')
                return [d['id'] for d in devices]
        time.sleep(1)
    data = onos_get('devices')
    return [d['id'] for d in data.get('devices', [])] if data else []


def print_summary():
    info('\n*** ONOS Summary\n')
    d = onos_get('devices')
    h = onos_get('hosts')
    l = onos_get('links')
    info('    Switches : {}\n'.format(len(d.get('devices', [])) if d else 0))
    info('    Hosts    : {}\n'.format(len(h.get('hosts', [])) if h else 0))
    info('    Links    : {}\n'.format(len(l.get('links', [])) if l else 0))
    info('\n*** Mastership distribution\n')
    data = onos_get('cluster')
    if data:
        for n in data.get('nodes', []):
            info('    node={} status={}\n'.format(n.get('id'), n.get('status')))
    info('\n    GUI: http://{}:8181/onos/ui\n'.format(ONOS_REST_IP))


# ─────────────────────────────────────────────
# TOPOLOGY DEFINITION
# ─────────────────────────────────────────────
class TestTopo(Topo):
    def build(self):
        # Add OpenFlow 1.3 core switches
        s1 = self.addSwitch('s1', protocols='OpenFlow13')
        s2 = self.addSwitch('s2', protocols='OpenFlow13')
        s3 = self.addSwitch('s3', protocols='OpenFlow13')

        # Standard Hosts
        h1 = self.addHost('h1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
        h2 = self.addHost('h2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
        h3 = self.addHost('h3', ip='10.0.0.3/24', mac='00:00:00:00:00:03')
        h4 = self.addHost('h4', ip='10.0.0.4/24', mac='00:00:00:00:00:04')
        h5 = self.addHost('h5', ip='10.0.0.5/24', mac='00:00:00:00:00:05')
        h6 = self.addHost('h6', ip='10.0.0.6/24', mac='00:00:00:00:00:06')

        # Bind standard hosts to respective switches
        self.addLink(h1, s1)
        self.addLink(h2, s1)

        self.addLink(h3, s2)
        self.addLink(h4, s2)

        self.addLink(h5, s3)
        self.addLink(h6, s3)

        # Inter-switch links
        self.addLink(s1, s2)
        self.addLink(s2, s3)

        # Add remaining network hosts (h7, h8, h9)
        info("*** Adding secondary hosts (h7, h8, h9)\n")
        h7 = self.addHost('h7', ip='10.0.0.7/24')
        h8 = self.addHost('h8', ip='10.0.0.8/24')
        h9 = self.addHost('h9', ip='10.0.0.9/24')

        # Link secondary hosts across switches
        self.addLink(h7, s1)
        self.addLink(h8, s2)
        self.addLink(h9, s3)


# ─────────────────────────────────────────────
# MAIN RUNTIME ENGINE
# ─────────────────────────────────────────────
def run():
    setLogLevel('info')

    if not check_onos_reachable():
        info('Aborting: ONOS not reachable.\n')
        return

    if not check_ports():
        info('\n*** Some OpenFlow ports are unreachable.\n')
        info('    Add missing Windows port forwards then retry.\n')
        return

    topo = TestTopo()

    # Controller configurations for HA mastership distribution
    c1 = RemoteController('c1', ip=ONOS_OF_IP, port=6653)
    c2 = RemoteController('c2', ip=ONOS_OF_IP, port=6645)
    c3 = RemoteController('c3', ip=ONOS_OF_IP, port=6655)

    net = Mininet(topo=topo, switch=OVSSwitch,
                  controller=None, autoSetMacs=False)
    net.addController(c1)
    net.addController(c2)
    net.addController(c3)
    net.start()

    info('*** Configuring OVS switches (ALL controllers for HA)\n')

    # Construct the clustering control string
    all_controllers_str = " ".join([
        "tcp:{}:{}".format(ONOS_OF_IP, p) for p in SWITCH_PORTS.values()
    ])

    for sw_name, _ in SWITCH_PORTS.items():
        sw = net[sw_name]
        sw.cmd('ovs-vsctl set bridge {} protocols=OpenFlow13'.format(sw_name))

        # Direct OVS switch instance to all cluster endpoints simultaneously
        sw.cmd('ovs-vsctl set-controller {} {}'.format(sw_name, all_controllers_str))
        sw.cmd('ovs-vsctl set-fail-mode {} secure'.format(sw_name))
        info('    {} -> {}\n'.format(sw_name, all_controllers_str))

    device_ids = wait_for_devices(expected=3, timeout=60)

    if device_ids:
        print_summary()
    else:
        info('*** WARNING: No devices found in ONOS yet, continuing anyway...\n')

    # Activates the independent port mirrors on s1, s2, and s3
    setup_mirrors(net)

    info('*** Network setup complete. All hosts (h1-h9) are initialized.\n')
    info('*** Type "pingall" inside the CLI to evaluate topology flow paths.\n\n')
    
    CLI(net)
    net.stop()


if __name__ == '__main__':
    run()
