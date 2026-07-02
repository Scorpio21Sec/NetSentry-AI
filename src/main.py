"""
NetSentry-AI: Main Application
Real-time network intrusion detection using Isolation Forest
"""

import numpy as np
import threading
import time
import sys
from capture import PacketCapture
from model import AnomalyDetectionModel
from utils import AlertLogger, ConsoleFormatter, NetworkAssistant


class NetSentryAI:
	"""Main NetSentry-AI application"""

	def __init__(self, interface=None):
		"""Initialize NetSentry-AI"""
		self.interface = interface
		self.packet_capturer = PacketCapture(window_size=10)
		self.model = AnomalyDetectionModel(contamination=0.1)
		self.alert_logger = AlertLogger(log_file='alerts.json')
		self.running = False

	def feature_extraction_loop(self):
		"""Continuously extract features and detect anomalies"""
		print("🔄 Starting feature extraction loop...")
		
		while self.running:
			try:
				# Extract features from packet capture
				features = self.packet_capturer.extract_features()
				
				# Run anomaly detection
				anomaly_score, is_anomaly, threat_level = self.model.predict(features)
				
				# Display results
				self.display_results(features, anomaly_score, is_anomaly, threat_level)
				
				# Log alerts
				if is_anomaly:
					self.alert_logger.log_alert(features, anomaly_score, threat_level)
					
					# Try to infer attack type
					attack_type = NetworkAssistant.get_attack_type(features, anomaly_score)
					print(f"🎯 Possible Attack Type: {attack_type}\n")
				
				# Reset counters for next window
				self.packet_capturer.reset_counters()
				
				# Wait for next window
				time.sleep(self.packet_capturer.window_size)
				
			except Exception as e:
				print(f"❌ Error in feature extraction: {e}")

	def display_results(self, features, score, is_anomaly, threat_level):
		"""Display detection results"""
		report = ConsoleFormatter.format_detection_report(
			features, score, is_anomaly, threat_level
		)
		print(report)

	def start(self):
		"""Start NetSentry-AI"""
		print("\n" + "="*70)
		print("🛰️  NetSentry-AI v1.0 - Network Intrusion Detection System")
		print("="*70)
		print("📚 Module Architecture:")
		print("  ✓ capture.py    - Packet capture (Scapy)")
		print("  ✓ features.py   - Feature extraction")
		print("  ✓ model.py      - Isolation Forest")
		print("  ✓ utils.py      - Logging & formatting")
		print("="*70)
		print("🚀 Starting real-time threat detection...\n")
		
		# Train model on synthetic data
		print("🧠 Training Isolation Forest model on synthetic data...")
		self.model.train()
		print("✅ Model trained successfully!\n")
		
		self.running = True
		
		# Start packet capture in background thread
		capture_thread = threading.Thread(
			target=self.packet_capturer.start_capture,
			args=(self.interface,)
		)
		capture_thread.daemon = True
		capture_thread.start()
		
		try:
			# Start feature extraction and detection in main thread
			self.feature_extraction_loop()
		except KeyboardInterrupt:
			print("\n\n⏹️  Shutting down NetSentry-AI...")
			self.running = False
			self.print_summary()

	def print_summary(self):
		"""Print detection summary"""
		summary_stats = self.alert_logger.get_alert_summary()
		summary_text = ConsoleFormatter.format_summary(
			summary_stats['total_alerts'],
			summary_stats['critical'],
			summary_stats['high'],
			summary_stats['medium']
		)
		print(summary_text)
		
		if summary_stats['total_alerts'] > 0:
			print(f"📋 Detailed logs saved to: alerts.json\n")


def run_demo_mode():
	"""Run NetSentry-AI in demo mode with synthetic data"""
	print("📋 Demo Mode: Testing Anomaly Detector")
	print("="*70 + "\n")
	
	# Initialize model
	model = AnomalyDetectionModel()
	model.train()
	
	# Generate synthetic normal samples
	print("Generating normal traffic patterns...")
	normal_data = model.generate_synthetic_training_data(100)
	
	# Generate anomalous samples (port scanning pattern)
	print("Generating port scanning attack patterns...\n")
	anomalies = []
	for _ in range(20):
		anomaly = np.array([[
			np.random.uniform(500, 1000),  # Very high packet rate
			np.random.uniform(0.4, 0.8),   # High SYN ratio
			np.random.uniform(50, 200),    # Many unique IPs
			np.random.uniform(100, 500),   # Many unique ports
			np.random.uniform(5, 15),
			np.random.uniform(5, 15),
			np.random.uniform(1.5, 2.5),   # IP entropy
			np.random.uniform(1.5, 2.5)    # Port entropy
		]])
		anomalies.append(anomaly[0])
	
	anomalies = np.array(anomalies)
	
	# Test predictions
	print("📊 NORMAL TRAFFIC SAMPLES:")
	print("-" * 70)
	for i in range(3):
		score, is_anom, threat = model.predict({
			'packet_rate': normal_data[i][0],
			'syn_ratio': normal_data[i][1],
			'unique_ips': normal_data[i][2],
			'unique_ports': normal_data[i][3],
			'avg_packets_per_ip': normal_data[i][4],
			'avg_packets_per_port': normal_data[i][5],
			'ip_entropy': normal_data[i][6],
			'port_entropy': normal_data[i][7],
		})
		status = "⚠️ ANOMALY" if is_anom else "✓ Normal"
		print(f"  Sample {i+1}: Score={score:.4f:>8} | {threat:>12} | {status}")
	
	print("\n⚠️ ANOMALOUS TRAFFIC SAMPLES (Port Scanning):")
	print("-" * 70)
	for i in range(3):
		score, is_anom, threat = model.predict({
			'packet_rate': anomalies[i][0],
			'syn_ratio': anomalies[i][1],
			'unique_ips': anomalies[i][2],
			'unique_ports': anomalies[i][3],
			'avg_packets_per_ip': anomalies[i][4],
			'avg_packets_per_port': anomalies[i][5],
			'ip_entropy': anomalies[i][6],
			'port_entropy': anomalies[i][7],
		})
		status = "⚠️ ANOMALY" if is_anom else "✓ Normal"
		print(f"  Sample {i+1}: Score={score:.4f:>8} | {threat:>12} | {status}")
	
	print("\n" + "="*70)
	print("✅ Demo Complete!\n")


def main():
	"""Main entry point"""
	import argparse
	
	parser = argparse.ArgumentParser(
		description='NetSentry-AI: Network Intrusion Detection System'
	)
	parser.add_argument(
		'-i', '--interface',
		help='Network interface to monitor (e.g., eth0, wlan0)',
		default=None
	)
	parser.add_argument(
		'-d', '--demo',
		action='store_true',
		help='Run in demo mode with synthetic data'
	)
	
	args = parser.parse_args()
	
	if args.demo:
		run_demo_mode()
		return
	
	# Run live detection
	app = NetSentryAI(interface=args.interface)
	app.start()


if __name__ == '__main__':
	main()
