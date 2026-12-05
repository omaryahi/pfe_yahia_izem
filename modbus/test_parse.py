import pyshark
from scapy.all import Ether, ARP, wrpcap

pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, pdst="127.0.0.1", psrc="127.0.0.1", hwsrc="00:11:22:33:44:55")
wrpcap('test.pcap', [pkt])

cap = pyshark.FileCapture('test.pcap')
for packet in cap:
    if hasattr(packet, 'arp'):
        opcode = packet.arp.get_field_value('arp.opcode')
        hw_size = packet.arp.get_field_value('arp.hw.size')
        print(f"opcode: {opcode}, hw_size: {hw_size}")
