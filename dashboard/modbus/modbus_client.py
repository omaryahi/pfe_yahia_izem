import asyncio
from pymodbus.client import AsyncModbusTcpClient

async def run_async_client():
    print("Configuring Modbus Client...")
    
    client = AsyncModbusTcpClient(
        "127.0.0.1", 
        port=502
    )

    print("Connecting to Modbus Server...")
    await client.connect()
    
    if client.connected:
        print("Successfully connected to Modbus Server (localhost:5020)!")
        
        try:
            while True:
                # 1. Read Holding Registers (Function Code 03)
                print("\n--- Reading Holding Registers ---")
                read_resp = await client.read_holding_registers(address=0, count=10, device_id=1)
                if not read_resp.isError():
                    print(f"Read initial registers (0-9): {read_resp.registers}")
                else:
                    print(f"Modbus Error reading: {read_resp}")
                
                # 2. Write Multiple Registers (Function Code 16)
                print("\n--- Writing to Holding Registers ---")
                new_values = [10, 20, 30, 40, 50]
                print(f"Writing values {new_values} to registers 0-4")
                write_resp = await client.write_registers(address=0, values=new_values, device_id=1)
                
                if not write_resp.isError():
                    print("Write successful!")
                else:
                    print(f"Modbus Error writing: {write_resp}")
                
                # 3. Read back to verify
                print("\n--- Verifying Data ---")
                verify_resp = await client.read_holding_registers(address=0, count=10, device_id=1)
                if not verify_resp.isError():
                    print(f"Registers (0-9) after write: {verify_resp.registers}")
                else:
                    print(f"Modbus Error verifying: {verify_resp}")

                # Wait for 5 seconds before the next loop iteration
                await asyncio.sleep(20)

        except asyncio.CancelledError:
            pass
        except Exception as e:
            print(f"An error occurred during Modbus communication: {e}")
        finally:
            print("\nClosing connection...")
            client.close()
    else:
        print("Failed to connect to Modbus Server. Is the server running?")

if __name__ == "__main__":
    try:
        asyncio.run(run_async_client())
    except KeyboardInterrupt:
        print("Client stopped.")
