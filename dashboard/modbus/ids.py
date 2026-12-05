import os
import pyshark
import numpy as np
import joblib
import warnings
from tensorflow import keras

# Suppress scikit-learn feature names warning
warnings.filterwarnings("ignore", message="X does not have valid feature names")

# ---------------- CONFIGURATION ----------------
# TODO: Update these paths to point to your actual model and scaler files
MODEL_PATH = "modbus.keras"  # or model.h5
SCALER_PATH = "standard_scaler.pkl"  # assuming joblib was used to save it
INTERFACE = "any"            # 'any' captures on all interfaces (lo, wlp0s20f3, etc.)

# The classes in the exact order specified
CLASSES = ["Backdoor", "MITM", "Normal", "Port_Scanning"]

# The 31 features to extract
FEATURES = [
    "arp.opcode", "arp.hw.size", "tcp.ack", "tcp.ack_raw", "tcp.checksum",
    "tcp.connection.fin", "tcp.connection.rst", "tcp.connection.syn",
    "tcp.connection.synack", "tcp.dstport", "tcp.flags", "tcp.flags.ack",
    "tcp.len", "tcp.seq", "tcp.srcport", "udp.port", "udp.stream",
    "udp.time_delta", "dns.qry.name", "dns.qry.name.len", "dns.qry.qu",
    "dns.retransmission", "dns.retransmit_request", "mqtt.conflag.cleansess",
    "mqtt.hdrflags", "mqtt.len", "mqtt.msgtype", "mqtt.topic_len",
    "mbtcp.len", "mbtcp.trans_id", "mbtcp.unit_id"
]
# -----------------------------------------------

def load_ml_components():
    """Loads the pre-trained Keras model and the Scikit-Learn Scaler."""
    print("[*] Loading Keras model...")
    if not os.path.exists(MODEL_PATH):
        print(f"[!] Model not found at {MODEL_PATH}. Please update the script with the correct path.")
        exit(1)
    model = keras.models.load_model(MODEL_PATH)
    
    print("[*] Loading Scaler...")
    if not os.path.exists(SCALER_PATH):
        print(f"[!] Scaler not found at {SCALER_PATH}. Please update the script with the correct path.")
        exit(1)
    
    # Try to load the scaler. Pickle can also be used if joblib fails.
    try:
        scaler = joblib.load(SCALER_PATH)
    except Exception as e:
        import pickle
        with open(SCALER_PATH, 'rb') as f:
            scaler = pickle.load(f)
            
    print("[+] Model and Scaler loaded successfully!")
    return model, scaler

def get_field_value(packet, field_name):
    """
    Safely extracts a field from a PyShark packet.
    If the field doesn't exist, returns 0.0.
    """
    layer_name = field_name.split('.')[0] # e.g., 'tcp', 'arp', 'mbtcp'
    try:
        # Check if the packet has the required layer
        if hasattr(packet, layer_name):
            layer = getattr(packet, layer_name)
            # PyShark stores fields usually replacing '.' with '_' or they are accessible via get_field()
            # The safest way is to use get_field_value since the field names exactly match Wireshark's display filters
            val = layer.get_field_value(field_name)
            if val is not None:
                # Some fields like flags might be hex strings (e.g., '0x0018').
                # We attempt to convert to float. 
                if isinstance(val, str) and val.startswith("0x"):
                    return float(int(val, 16))
                return float(val)
    except Exception:
        # Catch value errors (e.g. if the string cannot be cast to float)
        pass
    
    return 0.0

def start_capture():
    """Starts live packet capture and classification."""
    model, scaler = load_ml_components()
    
    print(f"\n[*] Starting live capture on interface '{INTERFACE}'...")
    print("[*] Waiting for Modbus traffic...\n")
    
    capture = pyshark.LiveCapture(interface=INTERFACE)
    
    # Process packets continuously
    for packet in capture.sniff_continuously():
        
        # Filter out localhost noise. We only want:
        # 1. ARP packets (MITM)
        # 2. TCP packets on Modbus port 502 (Normal & Backdoor)
        # 3. TCP packets on ports 500-504 (Port Scanning)
        is_arp = hasattr(packet, 'arp')
        is_target_tcp = False
        if hasattr(packet, 'tcp'):
            target_ports = ['500', '501', '502', '503', '504']
            if packet.tcp.srcport in target_ports or packet.tcp.dstport in target_ports:
                is_target_tcp = True
                
        if is_arp or is_target_tcp:
            
            # 1. Extract Features
            raw_features = []
            for f in FEATURES:
                val = get_field_value(packet, f)
                raw_features.append(val)
                
            # 2. Reshape and Scale
            feature_array = np.array(raw_features).reshape(1, -1)
            try:
                scaled_features = scaler.transform(feature_array)
            except Exception as e:
                print(f"[!] Error scaling features: {e}")
                continue
                
            # 3. Predict
                predictions = model.predict(scaled_features, verbose=0)
                percentages = predictions[0] * 100  # Convert to percentages
                
                # Get the highest probability class
                predicted_class_index = np.argmax(predictions[0])
                predicted_class_name = CLASSES[predicted_class_index]
            
            # 4. Display Results
            pkt_summary = "Unknown"
            if hasattr(packet, 'tcp'):
                pkt_summary = f"TCP {packet.tcp.srcport} -> {packet.tcp.dstport} (Flags: {packet.tcp.flags})"
            elif hasattr(packet, 'arp'):
                pkt_summary = f"ARP Opcode: {packet.arp.opcode}"
                
            print("-" * 50)
            print(f"[+] Captured: {pkt_summary}")
            print(f"    -> Predicted Class: {predicted_class_name}")
            print("Confidence Breakdown:")
            for idx, cls_name in enumerate(CLASSES):
                print(f"    - {cls_name}: {percentages[idx]:.2f}%")
            print("-" * 50)

if __name__ == "__main__":
    try:
        start_capture()
    except KeyboardInterrupt:
        print("\n[*] IDS Stopped by user.")
    except Exception as e:
        print(f"\n[!] Fatal Error: {e}")
