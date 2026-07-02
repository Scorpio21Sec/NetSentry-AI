#!/usr/bin/env python3
"""
NetSentry-AI Quick Demo Script
Tests all modules and shows basic functionality
"""

import sys
from pathlib import Path

# Add current directory to path
sys.path.insert(0, str(Path(__file__).parent))

print("="*70)
print("🛰️  NetSentry-AI - Module Demo & Health Check")
print("="*70 + "\n")

# Test 1: Import all modules
print("✓ Testing module imports...")
try:
	import numpy as np
	print("  ✓ NumPy")
	
	from sklearn.ensemble import IsolationForest
	print("  ✓ Scikit-Learn")
	
	import scapy
	print("  ✓ Scapy")
	
	from capture import PacketCapture
	print("  ✓ capture.py - PacketCapture")
	
	from features import FeatureExtractor
	print("  ✓ features.py - FeatureExtractor")
	
	from model import AnomalyDetectionModel
	print("  ✓ model.py - AnomalyDetectionModel")
	
	from utils import AlertLogger, ConsoleFormatter, NetworkAssistant
	print("  ✓ utils.py - AlertLogger, ConsoleFormatter, NetworkAssistant")
	
	print("\n✅ All modules imported successfully!\n")
except ImportError as e:
	print(f"\n❌ Import Error: {e}")
	print("Run: pip install -r requirements.txt")
	sys.exit(1)

# Test 2: Feature Extractor
print("✓ Testing FeatureExtractor...")
extractor = FeatureExtractor(window_size=10)

test_packets = [
	{'src_ip': '192.168.1.1', 'dst_ip': '10.0.0.1', 'dst_port': 80, 'is_syn': True},
	{'src_ip': '192.168.1.1', 'dst_ip': '10.0.0.2', 'dst_port': 443, 'is_syn': False},
	{'src_ip': '192.168.1.2', 'dst_ip': '10.0.0.1', 'dst_port': 22, 'is_syn': True},
]

for pkt in test_packets:
	extractor.add_packet(pkt)

features = extractor.extract_features(packet_count=len(test_packets), timestamp=1712589825)
print(f"  Extracted {len(features)} features")
print(f"  Sample: packet_rate={features['packet_rate']:.2f}, syn_ratio={features['syn_ratio']:.4f}")
print("  ✓ FeatureExtractor works!\n")

# Test 3: Model Training
print("✓ Testing AnomalyDetectionModel...")
model = AnomalyDetectionModel(contamination=0.1)
print("  Training on synthetic data...")
model.train()

# Test prediction on normal data
normal_features = {
	'packet_rate': 85.5,
	'syn_ratio': 0.05,
	'unique_ips': 12,
	'unique_ports': 25,
	'avg_packets_per_ip': 3.5,
	'avg_packets_per_port': 2.1,
	'ip_entropy': 1.2,
	'port_entropy': 1.8,
}

score, is_anom, threat = model.predict(normal_features)
print(f"  Normal sample: score={score:.4f}, threat={threat}")

# Test prediction on anomalous data
anomalous_features = {
	'packet_rate': 850.5,
	'syn_ratio': 0.45,
	'unique_ips': 152,
	'unique_ports': 287,
	'avg_packets_per_ip': 5.5,
	'avg_packets_per_port': 3.1,
	'ip_entropy': 2.4,
	'port_entropy': 2.7,
}

score, is_anom, threat = model.predict(anomalous_features)
print(f"  Anomalous sample: score={score:.4f}, threat={threat}")
print("  ✓ AnomalyDetectionModel works!\n")

# Test 4: Utilities
print("✓ Testing Utility Functions...")

logger = AlertLogger(log_file='demo_alerts.json')
_ = logger.log_alert(anomalous_features, score, threat)
print("  ✓ AlertLogger - Alert logged")

formatter = ConsoleFormatter()
report = formatter.format_detection_report(anomalous_features, score, True, threat)
print(f"  ✓ ConsoleFormatter - Report formatted ({len(report)} chars)")

attack_type = NetworkAssistant.get_attack_type(anomalous_features, score)
print(f"  ✓ NetworkAssistant - Attack type: {attack_type}\n")

# Summary
print("="*70)
print("✅ MODULE HEALTH CHECK COMPLETE")
print("="*70)
print("\n📊 Architecture Summary:")
print("""
  capture.py ──→ PacketCapture (sniffs packets)
       ↓
  features.py ──→ FeatureExtractor (converts to numerical features)
       ↓
  model.py ──→ AnomalyDetectionModel (Isolation Forest)
       ↓
  utils.py ──→ AlertLogger, ConsoleFormatter, NetworkAssistant
       ↓
  main.py ──→ NetSentryAI (orchestrates all)
""")

print("\n🚀 Next Steps:")
print("  1. Demo mode:      python main.py --demo")
print("  2. Live detection: sudo python3 main.py")
print("  3. Custom interface: sudo python3 main.py -i eth0")
print("\n" + "="*70 + "\n")
