#!/bin/bash
trap 'pkill -P $$ 2>/dev/null; exit 0' SIGTERM SIGINT EXIT
while true; do nc -l 9999 > modbus.pcap; done &
while true; do nc -l 9998 > dnp3.pcap; done &
while true; do nc -l 9996 > iec104.pcap; done &
wait
