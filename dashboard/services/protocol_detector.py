from config import PROTOCOLS

MODBUS_PORT = 502
IEC104_PORT = 2404
DNP3_PORT = 20000

PORT_MAP = {
    MODBUS_PORT: "Modbus",
    IEC104_PORT: "IEC104",
    DNP3_PORT: "DNP3",
}


def detect_protocol(src_port: int, dst_port: int) -> str | None:
    for port in (src_port, dst_port):
        proto = PORT_MAP.get(port)
        if proto:
            return proto
    return None
