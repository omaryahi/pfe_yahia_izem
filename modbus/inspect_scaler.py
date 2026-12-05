import joblib

scaler = joblib.load('standard_scaler.pkl')
features = ['arp.opcode', 'arp.hw.size', 'tcp.ack', 'tcp.ack_raw', 'tcp.checksum',
 'tcp.connection.fin', 'tcp.connection.rst', 'tcp.connection.syn',
 'tcp.connection.synack', 'tcp.dstport', 'tcp.flags', 'tcp.flags.ack',
 'tcp.len', 'tcp.seq', 'tcp.srcport', 'udp.port', 'udp.stream',
 'udp.time_delta', 'dns.qry.name', 'dns.qry.name.len', 'dns.qry.qu',
 'dns.retransmission', 'dns.retransmit_request', 'mqtt.conflag.cleansess',
 'mqtt.hdrflags', 'mqtt.len', 'mqtt.msgtype', 'mqtt.topic_len', 'mbtcp.len',
 'mbtcp.trans_id', 'mbtcp.unit_id']

for i, f in enumerate(features):
    print(f"{f}: mean={scaler.mean_[i]:.4f}, var={scaler.var_[i]:.4f}")
