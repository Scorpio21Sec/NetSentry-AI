"""
NetSentry-AI: Feature Extraction Module
Converts raw packet data into numerical features for ML analysis
"""

import numpy as np
from collections import defaultdict


class FeatureExtractor:
	"""Extracts behavioral features from network traffic"""

	def __init__(self, window_size=10):
		"""
		Initialize feature extractor
		window_size: time window in seconds for aggregation
		"""
		self.window_size = window_size
		self.ip_flows = defaultdict(int)
		self.port_flows = defaultdict(int)
		self.syn_packets = 0
		self.total_packets = 0

	def add_packet(self, packet_data):
		"""
		Add packet data to feature accumulator
		packet_data: dict with keys like 'src_ip', 'dst_ip', 'dst_port', 'is_syn', 'is_icmp'
		"""
		self.total_packets += 1

		if packet_data.get('src_ip'):
			self.ip_flows[packet_data['src_ip']] += 1
		if packet_data.get('dst_ip'):
			self.ip_flows[packet_data['dst_ip']] += 1
		
		if packet_data.get('dst_port'):
			self.port_flows[packet_data['dst_port']] += 1
		
		if packet_data.get('is_syn'):
			self.syn_packets += 1
		
		if packet_data.get('is_icmp'):
			self.port_flows['ICMP'] += 1

	def extract_features(self, packet_count=0, timestamp=None):
		"""
		Extract feature vector from accumulated data
		Returns: dict with all computed features
		"""
		# Calculate metrics
		packet_rate = packet_count / self.window_size if self.window_size > 0 else 0
		syn_ratio = self.syn_packets / max(self.total_packets, 1)
		
		unique_ips = len(self.ip_flows)
		unique_ports = len([p for p in self.port_flows.keys() if p != 'ICMP'])
		
		# Traffic distribution metrics
		ip_dist = list(self.ip_flows.values()) if self.ip_flows else [0]
		port_dist = list(self.port_flows.values()) if self.port_flows else [0]
		
		avg_packets_per_ip = np.mean(ip_dist) if ip_dist else 0
		avg_packets_per_port = np.mean(port_dist) if port_dist else 0
		
		# Compute entropy-like metrics (concentration)
		ip_entropy = self._entropy(ip_dist)
		port_entropy = self._entropy(port_dist)
		
		features = {
			'packet_rate': max(0, packet_rate),
			'syn_ratio': np.clip(syn_ratio, 0, 1),
			'unique_ips': unique_ips,
			'unique_ports': unique_ports,
			'avg_packets_per_ip': max(0, avg_packets_per_ip),
			'avg_packets_per_port': max(0, avg_packets_per_port),
			'ip_entropy': ip_entropy,
			'port_entropy': port_entropy,
			'timestamp': timestamp or 0
		}
		
		return features

	@staticmethod
	def _entropy(distribution):
		"""Calculate Shannon entropy of traffic distribution"""
		if not distribution or len(distribution) == 0:
			return 0
		
		# Normalize to probabilities
		total = sum(distribution)
		if total == 0:
			return 0
		
		probs = np.array(distribution) / total
		# Filter out zero probabilities
		probs = probs[probs > 0]
		
		# Shannon entropy: -sum(p * log2(p))
		entropy = -np.sum(probs * np.log2(probs))
		return entropy

	def reset(self):
		"""Reset accumulators for next window"""
		self.ip_flows.clear()
		self.port_flows.clear()
		self.syn_packets = 0
		self.total_packets = 0

	def get_stats(self):
		"""Get current accumulator statistics"""
		return {
			'total_packets': self.total_packets,
			'syn_packets': self.syn_packets,
			'unique_ips': len(self.ip_flows),
			'unique_ports': len(self.port_flows)
		}
