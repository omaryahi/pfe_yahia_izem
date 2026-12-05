import asyncio
import logging
from pymodbus.datastore import ModbusSequentialDataBlock, ModbusDeviceContext, ModbusServerContext
from pymodbus.server import StartAsyncTcpServer

# Configure logging
logging.basicConfig(level=logging.INFO)
_logger = logging.getLogger(__name__)

async def run_server():
    print("Initializing Modbus datastore...")
    # Setup Data Store
    # Creating a data block with 100 registers initialized to 0
    # di = Discrete Inputs, co = Coils, hr = Holding Registers, ir = Input Registers
    store = ModbusDeviceContext(
        di=ModbusSequentialDataBlock(1, [0]*100),
        co=ModbusSequentialDataBlock(1, [0]*100),
        hr=ModbusSequentialDataBlock(1, [0]*100),
        ir=ModbusSequentialDataBlock(1, [0]*100)
    )
    # single=True means this is a single slave server (slave ID 1)
    context = ModbusServerContext(devices=store, single=True)

    print("Starting Modbus TCP server (Master/Slave) on localhost:5020...")
    # Start the Server asynchronously
    await StartAsyncTcpServer(
        context=context, 
        address=("127.0.0.1", 502)
    )

if __name__ == "__main__":
    try:
        asyncio.run(run_server())
    except KeyboardInterrupt:
        print("Server stopped by user.")
