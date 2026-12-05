import time
from scapy.all import Ether, ARP, sendp
from threading import Thread
import pyshark

def send_arp():
    time.sleep(2)
    fake_mac = "00:11:22:33:44:55"
    arp_packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, pdst="127.0.0.1", psrc="127.0.0.1", hwsrc=fake_mac)
    for _ in range(3):
        sendp(arp_packet, iface="lo", verbose=False)
        time.sleep(1)

Thread(target=send_arp).start()

capture = pyshark.LiveCapture(interface="lo")
capture.sniff(timeout=5)
for packet in capture:
    if hasattr(packet, 'arp'):
        print(f"ARP Packet Captured: {packet.arp.opcode}")
print("Done sniffing")
