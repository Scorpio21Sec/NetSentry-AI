"""
NetSentry-AI: Utility Functions Module
Logging, alerting, formatting, and helper functions
"""

import json
import time
from datetime import datetime
from pathlib import Path


class AlertLogger:
	"""Handles logging and storage of security alerts"""

	def __init__(self, log_file='alerts.json'):
		"""Initialize alert logger"""
		self.log_file = log_file
		self.alerts = []
		self.load_existing_alerts()

	def log_alert(self, features_dict, anomaly_score, threat_level):
		"""
		Log a security alert
		features_dict: dict with network features
		anomaly_score: ML model anomaly score
		threat_level: threat level description
		"""
		alert = {
			'timestamp': time.time(),
			'datetime': datetime.now().isoformat(),
			'anomaly_score': float(anomaly_score),
			'threat_level': threat_level,
			'packet_rate': float(features_dict.get('packet_rate', 0)),
			'syn_ratio': float(features_dict.get('syn_ratio', 0)),
			'unique_ips': int(features_dict.get('unique_ips', 0)),
			'unique_ports': int(features_dict.get('unique_ports', 0)),
			'avg_packets_per_ip': float(features_dict.get('avg_packets_per_ip', 0)),
			'avg_packets_per_port': float(features_dict.get('avg_packets_per_port', 0)),
		}
		
		self.alerts.append(alert)
		self._save_alert(alert)
		return alert

	def _save_alert(self, alert):
		"""Save alert to JSON log file"""
		try:
			with open(self.log_file, 'a') as f:
				json.dump(alert, f)
				f.write('\n')
		except Exception as e:
			print(f"❌ Error saving alert: {e}")

	def load_existing_alerts(self):
		"""Load existing alerts from log file"""
		if Path(self.log_file).exists():
			try:
				with open(self.log_file, 'r') as f:
					for line in f:
						if line.strip():
							self.alerts.append(json.loads(line))
			except Exception as e:
				print(f"⚠️  Error loading alerts: {e}")

	def get_alert_summary(self):
		"""Get summary statistics of all alerts"""
		if not self.alerts:
			return {
				'total_alerts': 0,
				'critical': 0,
				'high': 0,
				'medium': 0,
				'low': 0
			}
		
		summary = {
			'total_alerts': len(self.alerts),
			'critical': sum(1 for a in self.alerts if 'CRITICAL' in a['threat_level']),
			'high': sum(1 for a in self.alerts if 'HIGH' in a['threat_level']),
			'medium': sum(1 for a in self.alerts if 'MEDIUM' in a['threat_level']),
			'low': sum(1 for a in self.alerts if 'LOW' in a['threat_level']),
			'average_anomaly_score': np.mean([a['anomaly_score'] for a in self.alerts]),
			'max_packet_rate': max([a['packet_rate'] for a in self.alerts]),
			'max_syn_ratio': max([a['syn_ratio'] for a in self.alerts])
		}
		
		return summary

	def clear_alerts(self):
		"""Clear all alerts"""
		self.alerts.clear()
		Path(self.log_file).unlink(missing_ok=True)


class ConsoleFormatter:
	"""Formats console output for detection results"""

	@staticmethod
	def format_detection_report(features, score, is_anomaly, threat_level):
		"""Format a detection report for console display"""
		status = "⚠️ ANOMALY DETECTED" if is_anomaly else "✓ Normal"
		
		report = f"\n{'='*70}\n"
		report += f"📊 DETECTION REPORT | {status}\n"
		report += f"{'='*70}\n"
		report += f"Packet Rate:        {features['packet_rate']:.2f} pkt/sec\n"
		report += f"SYN Ratio:          {features['syn_ratio']:.4f} (Port scan indicator)\n"
		report += f"Unique IPs:         {features['unique_ips']}\n"
		report += f"Unique Ports:       {features['unique_ports']}\n"
		report += f"IP Entropy:         {features.get('ip_entropy', 0):.4f}\n"
		report += f"Port Entropy:       {features.get('port_entropy', 0):.4f}\n"
		report += f"Anomaly Score:      {score:.4f}\n"
		report += f"Threat Level:       {threat_level}\n"
		report += f"Timestamp:          {datetime.fromtimestamp(features['timestamp']).strftime('%Y-%m-%d %H:%M:%S')}\n"
		report += f"{'='*70}\n"
		
		return report

	@staticmethod
	def format_summary(total_alerts, critical, high, medium):
		"""Format session summary"""
		summary = f"\n{'='*70}\n"
		summary += f"📈 SESSION SUMMARY\n"
		summary += f"{'='*70}\n"
		summary += f"Total Detections:       {total_alerts}\n"
		summary += f"Critical Alerts:        {critical}\n"
		summary += f"High Severity:          {high}\n"
		summary += f"Medium Severity:        {medium}\n"
		summary += f"{'='*70}\n\n"
		
		return summary

	@staticmethod
	def format_demo_results(samples_normal, samples_anomalous, predictions_normal, predictions_anomalous):
		"""Format demo mode test results"""
		output = "\n" + "="*70 + "\n"
		output += "🧪 Testing Anomaly Detector\n"
		output += "="*70 + "\n\n"
		
		output += "📊 Normal Traffic Samples:\n"
		for i, (score, is_anom, threat) in enumerate(predictions_normal[:3]):
			status = "⚠️ ANOMALY" if is_anom else "✓ Normal"
			output += f"  Sample {i+1}: Score={score:.4f} | {threat} | {status}\n"
		
		output += "\n⚠️ Anomalous Traffic Samples (Port Scanning):\n"
		for i, (score, is_anom, threat) in enumerate(predictions_anomalous[:3]):
			status = "⚠️ ANOMALY" if is_anom else "✓ Normal"
			output += f"  Sample {i+1}: Score={score:.4f} | {threat} | {status}\n"
		
		output += f"\n{'='*70}\n\n"
		
		return output


class NetworkAssistant:
	"""Helper functions for network analysis"""

	@staticmethod
	def is_suspicious_traffic(features):
		"""
		Quick heuristic check for suspicious traffic
		Returns: (is_suspicious, reason)
		"""
		checks = []
		
		if features['syn_ratio'] > 0.2:
			checks.append("High SYN ratio (potential port scan)")
		
		if features['packet_rate'] > 500:
			checks.append("Very high packet rate (potential DDoS)")
		
		if features['unique_ips'] > 100:
			checks.append("Contacting many unique IPs")
		
		if features['unique_ports'] > 200:
			checks.append("Accessing many unique ports")
		
		is_suspicious = len(checks) > 0
		reason = " | ".join(checks) if checks else "Normal behavior"
		
		return is_suspicious, reason

	@staticmethod
	def get_attack_type(features, anomaly_score):
		"""Infer attack type from features"""
		if features['syn_ratio'] > 0.15 and features['unique_ports'] > 50:
			return "🔫 Port Scan Attack"
		elif features['packet_rate'] > 1000 and features['unique_ips'] < 5:
			return "🌊 DDoS Attack"
		elif features['unique_ips'] > 50 and features['unique_ports'] > 100:
			return "🕷️ Botnet Activity"
		elif features['syn_ratio'] > 0.1 and features['packet_rate'] > 100:
			return "🔓 Connection Probing"
		else:
			return "❓ Unknown Anomaly"


# Import numpy for alert logger
import numpy as np
