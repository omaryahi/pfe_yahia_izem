import numpy as np
import joblib
from tensorflow import keras
import warnings

warnings.filterwarnings("ignore", message="X does not have valid feature names")

model = keras.models.load_model("modbus.keras")
scaler = joblib.load("standard_scaler.pkl")

CLASSES = ["Backdoor", "MITM", "Normal", "Port_Scanning"]

# Base all-zeros
features = np.zeros(31)

# Test 1: opcode=2, hw_size=6 (Standard ARP Reply)
features[0] = 2.0
features[1] = 6.0
scaled = scaler.transform(features.reshape(1, -1))
pred = model.predict(scaled, verbose=0)[0]
print(f"Test 1 (op=2, hw=6): {CLASSES[np.argmax(pred)]} - {pred*100}")

# Test 2: opcode=1, hw_size=6 (Standard ARP Request)
features[0] = 1.0
scaled = scaler.transform(features.reshape(1, -1))
pred = model.predict(scaled, verbose=0)[0]
print(f"Test 2 (op=1, hw=6): {CLASSES[np.argmax(pred)]} - {pred*100}")

# Test 3: opcode=2, hw_size=0 (Maybe hw_size was missing in dataset?)
features[0] = 2.0
features[1] = 0.0
scaled = scaler.transform(features.reshape(1, -1))
pred = model.predict(scaled, verbose=0)[0]
print(f"Test 3 (op=2, hw=0): {CLASSES[np.argmax(pred)]} - {pred*100}")

# Test 4: opcode=0, hw_size=0 (No ARP)
features[0] = 0.0
features[1] = 0.0
scaled = scaler.transform(features.reshape(1, -1))
pred = model.predict(scaled, verbose=0)[0]
print(f"Test 4 (op=0, hw=0): {CLASSES[np.argmax(pred)]} - {pred*100}")

