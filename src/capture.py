"""
NetSentry-AI: Packet Capture Module
Captures live network traffic and extracts behavioral features
"""

from scapy.all import sniff, IP, TCP, ICMP
from collections import deque
import time
import threading
from features import FeatureExtractor


class PacketCapture:
	"""Captures and processes network packets in real-time"""

	def __init__(self, window_size=10):
		"""
		Initialize packet capture
		window_size: time window in seconds for feature extraction
		"""
		self.window_size = window_size
		self.packet_buffer = deque(maxlen=1000)
		self.lock = threading.Lock()
		self.running = False
		self.packet_times = deque(maxlen=1000)
		
		# Feature extractor instance
		self.feature_extractor = FeatureExtractor(window_size=window_size)

	def packet_callback(self, packet):
		"""Process each captured packet"""
		try:
			with self.lock:
				current_time = time.time()
				self.packet_times.append(current_time)
				
				packet_data = {}

				# Extract IP layer info
				if IP in packet:
					ip_layer = packet[IP]
					packet_data['src_ip'] = ip_layer.src
					packet_data['dst_ip'] = ip_layer.dst

					# Extract TCP/UDP info
					if TCP in packet:
						tcp_layer = packet[TCP]
						packet_data['dst_port'] = tcp_layer.dport
						
						# Check for SYN flag (port scanning indicator)
						if tcp_layer.flags & 0x02:  # SYN flag
							packet_data['is_syn'] = True

					# Track ICMP (ping floods)
					if ICMP in packet:
						packet_data['is_icmp'] = True

				# Add packet data to feature extractor
				self.feature_extractor.add_packet(packet_data)
				self.packet_buffer.append(packet)

		except Exception as e:
			print(f"❌ Error processing packet: {e}")

	def extract_features(self):
		"""Extract behavioral features from captured traffic"""
		with self.lock:
			current_time = time.time()
			
			# Calculate packet rate from recent packets
			recent_packets = [t for t in self.packet_times 
							  if current_time - t <= self.window_size]
			packet_count = len(recent_packets)
			
			# Get features from extractor
			features = self.feature_extractor.extract_features(
				packet_count=packet_count,
				timestamp=current_time
			)
			
			return features

	def reset_counters(self):
		"""Reset traffic counters after feature extraction"""
		with self.lock:
			self.feature_extractor.reset()

	def start_capture(self, interface=None, packet_count=0):
		"""Start packet capture (blocking)"""
		print(f"🔍 Starting packet capture on interface: {interface or 'default'}")
		self.running = True
		try:
			# Use filter to reduce noise
			bpf_filter = "ip"
			sniff(
				prn=self.packet_callback,
				iface=interface,
				filter=bpf_filter,
				store=False,
				count=packet_count or 0
			)
		except PermissionError:
			print("❌ Error: This script requires root/admin privileges!")
			print("   Run with: sudo python3 main.py")
		except KeyboardInterrupt:
			print("\n⏹️  Capture stopped by user")
		finally:
			self.running = False

	def get_packet_buffer(self):
		"""Get recent packets"""
		with self.lock:
			return list(self.packet_buffer)

	def get_stats(self):
		"""Get current traffic statistics"""
		with self.lock:
			return self.feature_extractor.get_stats()
