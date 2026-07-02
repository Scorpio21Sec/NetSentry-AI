# 🛰️ NetSentry-AI — Intelligent Network Intrusion Detection System

**Real-time AI-based network threat detection using Python, Scapy, and Machine Learning**

![Architecture](https://img.shields.io/badge/Architecture-Modular%20Pipeline-blue) ![Python](https://img.shields.io/badge/Python-3.7%2B-green) ![ML](https://img.shields.io/badge/ML-Isolation%20Forest-orange)

---

## 📋 Overview

**NetSentry-AI** is a real-time network intrusion detection system that:

- 🔍 **Captures** live network traffic using Scapy
- 🔢 **Extracts** behavioral features (packet rate, SYN ratio, IP/port statistics)
- 🧠 **Detects** anomalies using Isolation Forest (unsupervised ML)
- 🚨 **Alerts** on threats (port scanning, DDoS, suspicious patterns)
- 📊 **Logs** all detections to JSON for analysis

### Threats Detected

| Threat | Indicators |
|--------|-----------|
| **Port Scanning** | High SYN ratio + many unique ports |
| **DDoS Attacks** | Abnormally high packet rate |
| **Connection Probing** | Unusual IP/port combinations |
| **Botnet Activity** | Many unique IPs + many unique ports |

---

## 🏗️ Modular Architecture

The project is organized into focused modules for maintainability:

```
NetSentry-AI/
├── main.py           # Main application orchestrator
├── capture.py        # Packet capture using Scapy
├── features.py       # Feature extraction from packets
├── model.py          # Isolation Forest anomaly detection
├── utils.py          # Logging, formatting, helpers
├── requirements.txt  # Dependencies
├── INSTALLATION.md   # Setup guide
└── README.md         # This file
```

### Module Responsibilities

| Module | Purpose | Key Classes |
|--------|---------|-------------|
| **capture.py** | Network packet sniffing | `PacketCapture` |
| **features.py** | Convert packets → features | `FeatureExtractor` |
| **model.py** | ML anomaly detection | `AnomalyDetectionModel` |
| **utils.py** | Logging & formatting | `AlertLogger`, `ConsoleFormatter`, `NetworkAssistant` |
| **main.py** | Orchestration | `NetSentryAI` |

---

## 🚀 Quick Start

### Installation

```bash
# Clone repository
git clone <repo-url>
cd NetSentry-AI

# Install dependencies
pip install -r requirements.txt
```

### Demo Mode (No Root Required)
Test the system with synthetic data:
```bash
python main.py --demo
```

**Output:**
```
🧪 Testing Anomaly Detector
=======================================
📊 NORMAL TRAFFIC SAMPLES:
  Sample 1: Score=0.3452	  | 🟢 LOW		| ✓ Normal
  Sample 2: Score=0.1234	  | 🟢 LOW		| ✓ Normal
  Sample 3: Score=0.2891	  | 🟢 LOW		| ✓ Normal

⚠️ ANOMALOUS TRAFFIC SAMPLES (Port Scanning):
  Sample 1: Score=-1.5234	  | 🔴 CRITICAL	| ⚠️ ANOMALY
  Sample 2: Score=-0.8901	  | 🟠 HIGH		| ⚠️ ANOMALY
  Sample 3: Score=-1.2345	  | 🔴 CRITICAL	| ⚠️ ANOMALY
```

### Live Monitoring (Linux/Mac - Requires Root)

```bash
# Monitor default interface
sudo python3 main.py

# Monitor specific interface
sudo python3 main.py -i eth0
```

### Windows

Install [Npcap](https://nmap.org/npcap/) first, then:
```bash
python main.py
```

---

## 📊 Features Explained

The system tracks 8 behavioral features per 10-second window:

| Feature | Description | Normal Range | Alert When |
|---------|-------------|--------------|-----------|
| `packet_rate` | Packets per second | 50-150 | > 500 |
| `syn_ratio` | Fraction of SYN packets | 0.02-0.08 | > 0.2 |
| `unique_ips` | Different IPs contacted | 5-20 | > 100 |
| `unique_ports` | Different ports accessed | 10-40 | > 200 |
| `avg_packets_per_ip` | Traffic per IP (distribution metric) | 2-8 | Variable |
| `avg_packets_per_port` | Traffic per port (distribution metric) | 1-5 | Variable |
| `ip_entropy` | Randomness in IP distribution | 0.5-2.0 | > 2.5 |
| `port_entropy` | Randomness in port distribution | 0.5-2.0 | > 2.5 |

---

## 🧠 How It Works

```
1. PACKET CAPTURE (Scapy)
   ↓ Sniff live traffic from network interface
   ↓ Extract IP, TCP/UDP, ICMP headers
   ↓ Track SYN flags and connection patterns
   
2. FEATURE EXTRACTION (10-second windows)
   ↓ Group packets by time window
   ↓ Compute statistical features
   ↓ Calculate entropy metrics
   
3. ANOMALY DETECTION (Isolation Forest)
   ↓ ML model trained on synthetic "normal" data
   ↓ Detects outliers in feature space
   ↓ Returns anomaly score (-1 to +1)
   
4. DECISION & ALERT
   ↓ If score < -0.5: Flag as anomaly
   ↓ Log alert to JSON
   ↓ Display threat level (LOW/MEDIUM/HIGH/CRITICAL)
   ↓ Infer attack type from feature patterns
```

---

## 🔴 Threat Levels

- **🔴 CRITICAL**: Anomaly score < -1.0 (highly suspicious)
- **🟠 HIGH**: -1.0 ≤ score < -0.5 (moderate concern)
- **🟡 MEDIUM**: -0.5 ≤ score < 0 (minor deviation)
- **🟢 LOW**: score ≥ 0 (normal behavior)

---

## 📈 Example Output

```
======================================================================
📊 DETECTION REPORT | ⚠️ ANOMALY DETECTED
======================================================================
Packet Rate:        487.23 pkt/sec
SYN Ratio:          0.4512 (Port scan indicator)
Unique IPs:         148
Unique Ports:       312
IP Entropy:         2.3456
Port Entropy:       2.8901
Anomaly Score:      -1.2345
Threat Level:       🔴 CRITICAL
Timestamp:          2024-04-08 14:23:45
======================================================================
🎯 Possible Attack Type: 🔫 Port Scan Attack
```

---

## 💾 Alert Logs

All detections saved to `alerts.json`:

```json
{
  "timestamp": 1712589825.123,
  "datetime": "2024-04-08T14:23:45.123456",
  "anomaly_score": -1.2345,
  "threat_level": "🔴 CRITICAL",
  "packet_rate": 487.23,
  "syn_ratio": 0.4512,
  "unique_ips": 148,
  "unique_ports": 312,
  "avg_packets_per_ip": 3.28,
  "avg_packets_per_port": 1.56
}
```

---

## 🧪 Test with Simulated Attacks

### Simulate Port Scanning
```bash
# In another terminal
nmap -sS -p 1-1000 localhost

# Watch NetSentry-AI detect it
```

### Simulate ICMP Flood
```bash
ping -c 10000 localhost
```

### Simulate High-Rate Connections
```bash
for i in {1..100}; do nc -zv localhost $i 2>/dev/null & done
```

---

## 🛠️ Module Details

### capture.py
- **PacketCapture class**: Sniffs packets with Scapy
- Thread-safe packet handling
- Integrates with FeatureExtractor for real-time processing
- Supports custom network interfaces

### features.py
- **FeatureExtractor class**: Converts raw packets → numerical features
- Computes packet rate, SYN ratio, IP/port statistics
- Calculates Shannon entropy for traffic distribution
- Resets accumulators per time window

### model.py
- **AnomalyDetectionModel class**: Isolation Forest wrapper
- Generates synthetic training data (normal behavior)
- Batch and single-sample prediction
- Configurable contamination and threshold

### utils.py
- **AlertLogger**: JSON logging with timestamp
- **ConsoleFormatter**: Pretty-print detection reports
- **NetworkAssistant**: Attack type inference

### main.py
- **NetSentryAI class**: Orchestrates all components
- CPU-efficient thread-based architecture
- Real-time 10-second detection windows
- Demo mode for testing

---

## 📚 Machine Learning Details

### Algorithm: Isolation Forest

**Why unsupervised learning?**
- No labeled attack data available in practice
- Network threats evolve constantly
- Isolation Forest detects statistical anomalies without labels

**How it works:**
1. Train on 1000 synthetic "normal" traffic samples
2. Model learns normal feature distributions
3. Points that are "easy to isolate" = anomalies
4. Anomaly score = normalized isolation path length

**Contamination Setting:**
- Set to 0.1 (assumes 10% anomalies possible)
- Tunable parameter in `model.py`

---

## ⚙️ Configuration

### Adjust Detection Sensitivity

In `model.py`:
```python
# More strict (fewer false negatives)
model = AnomalyDetectionModel(contamination=0.05)

# More lenient (fewer false positives)
model = AnomalyDetectionModel(contamination=0.15)

# Adjust threshold
model.set_threshold(-0.3)  # More sensitive
model.set_threshold(-0.7)  # Less sensitive
```

### Change Time Window

In `capture.py`:
```python
capturer = PacketCapture(window_size=5)  # 5-second windows
```

---

## 🐛 Troubleshooting

| Error | Solution |
|-------|----------|
| `This script requires root/admin privileges!` | Run with `sudo python3 main.py` |
| `No module named 'scapy'` | Run `pip install -r requirements.txt` |
| `No suitable interface found` | Specify interface with `-i eth0` |
| `Permission denied /dev/bpf*` (Mac) | Run with `sudo` |

---

## 📦 Dependencies

- **scapy** >= 2.4.5 — Packet capture
- **scikit-learn** >= 1.0.0 — Isolation Forest
- **numpy** >= 1.21.0 — Numerical computing

---

## 🚀 Future Enhancements

- [ ] Real-time dashboard (Grafana/Kibana integration)
- [ ] REST API for remote querying
- [ ] Deep learning ensemble (LSTM + Autoencoder)
- [ ] Network topology mapping
- [ ] Automated response (firewall rules, alerts)
- [ ] Support for encrypted traffic (TLS fingerprinting)

---

## 👨‍💻 Author

**Prashant Kumar Singh**

Built for IIT Madras Centre for Cybersecurity Trust and Reliability

---

## 📝 License

MIT License - See LICENSE file for details

---

## 🔗 References

- [Scapy Documentation](https://scapy.readthedocs.io/)
- [Scikit-Learn Isolation Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
- [Network Intrusion Detection Survey](https://arxiv.org/abs/1905.02269)

---

**Questions? Found a bug?** Open an issue on GitHub!
