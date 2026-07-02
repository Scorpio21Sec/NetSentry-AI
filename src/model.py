"""
NetSentry-AI: Machine Learning Model Module
Anomaly detection using Isolation Forest
"""

import numpy as np
from sklearn.ensemble import IsolationForest


class AnomalyDetectionModel:
	"""Machine Learning-based anomaly detection model"""

	def __init__(self, contamination=0.1, random_state=42):
		"""
		Initialize anomaly detection model
		contamination: expected ratio of anomalies in data
		random_state: for reproducibility
		"""
		self.contamination = contamination
		self.random_state = random_state
		self.model = IsolationForest(
			contamination=contamination,
			random_state=random_state,
			n_estimators=100,
			max_samples='auto'
		)
		self.is_trained = False
		self.feature_names = [
			'packet_rate', 'syn_ratio', 'unique_ips', 'unique_ports',
			'avg_packets_per_ip', 'avg_packets_per_port', 'ip_entropy', 'port_entropy'
		]
		self.threshold_score = -0.5

	def generate_synthetic_training_data(self, samples=1000):
		"""
		Generate synthetic "normal" network behavior for training
		Returns: ndarray of shape (samples, n_features)
		"""
		normal_data = []
		
		for _ in range(samples):
			# Normal traffic characteristics
			packet_rate = np.random.normal(100, 30)
			syn_ratio = np.random.uniform(0.02, 0.08)
			unique_ips = np.random.uniform(5, 20)
			unique_ports = np.random.uniform(10, 40)
			avg_packets_per_ip = np.random.exponential(5)
			avg_packets_per_port = np.random.exponential(3)
			ip_entropy = np.random.uniform(0.5, 2.0)
			port_entropy = np.random.uniform(0.5, 2.0)
			
			# Clamp values to realistic ranges
			packet_rate = max(0, packet_rate)
			syn_ratio = np.clip(syn_ratio, 0, 1)
			unique_ips = max(1, unique_ips)
			unique_ports = max(1, unique_ports)
			
			normal_data.append([
				packet_rate, syn_ratio, unique_ips, unique_ports,
				avg_packets_per_ip, avg_packets_per_port, ip_entropy, port_entropy
			])
		
		return np.array(normal_data)

	def train(self, training_data=None):
		"""
		Train the Isolation Forest model
		training_data: optional numpy array. If None, generates synthetic data
		"""
		if training_data is None:
			training_data = self.generate_synthetic_training_data(samples=1000)
		
		self.model.fit(training_data)
		self.is_trained = True

	def predict(self, features_dict):
		"""
		Predict if traffic is anomalous
		features_dict: dict with feature keys
		Returns: (anomaly_score, is_anomaly, threat_level_description)
		"""
		if not self.is_trained:
			return 0, False, "UNKNOWN"
		
		# Build feature vector in correct order
		feature_vector = np.array([[
			features_dict.get('packet_rate', 0),
			features_dict.get('syn_ratio', 0),
			features_dict.get('unique_ips', 0),
			features_dict.get('unique_ports', 0),
			features_dict.get('avg_packets_per_ip', 0),
			features_dict.get('avg_packets_per_port', 0),
			features_dict.get('ip_entropy', 0),
			features_dict.get('port_entropy', 0)
		]])
		
		# Get anomaly score and prediction
		anomaly_score = self.model.score_samples(feature_vector)[0]
		is_anomaly = anomaly_score < self.threshold_score
		
		# Determine threat level
		threat_level = self._get_threat_level(anomaly_score)
		
		return anomaly_score, is_anomaly, threat_level

	def predict_batch(self, features_list):
		"""
		Predict anomalies for multiple feature vectors
		features_list: list of dicts
		Returns: list of (score, is_anomaly, threat_level) tuples
		"""
		results = []
		for features_dict in features_list:
			results.append(self.predict(features_dict))
		return results

	@staticmethod
	def _get_threat_level(anomaly_score):
		"""Convert anomaly score to threat level description"""
		if anomaly_score < -1.0:
			return "🔴 CRITICAL"
		elif anomaly_score < -0.5:
			return "🟠 HIGH"
		elif anomaly_score < 0:
			return "🟡 MEDIUM"
		else:
			return "🟢 LOW"

	def set_threshold(self, threshold):
		"""Adjust anomaly detection threshold"""
		self.threshold_score = threshold

	def get_model_info(self):
		"""Get information about trained model"""
		return {
			'is_trained': self.is_trained,
			'contamination': self.contamination,
			'n_features': len(self.feature_names),
			'feature_names': self.feature_names,
			'threshold_score': self.threshold_score
		}
