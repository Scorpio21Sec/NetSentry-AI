# 🛰️ NetSentry-AI — Installation & Usage Guide

## 📦 Installation

```bash
# Install dependencies
pip install -r requirements.txt
```

## 🚀 Running NetSentry-AI

### Option 1: Demo Mode (No Root Required)
Test the system with synthetic data:
```bash
python main.py --demo
```
**Output:** Shows how normal vs. anomalous traffic is classified.

### Option 2: Live Network Monitoring (Linux/Mac)
Requires root/admin privileges to capture packets:
```bash
# On Linux/Mac
sudo python3 main.py

# Or specify network interface
sudo python3 main.py -i eth0
```

### Option 3: Windows
Windows requires Npcap (WinPcap replacement):
```bash
# Install Npcap from: https://nmap.org/npcap/
# Then run:
python main.py
```

## 📊 What It Detects

### 1. **Port Scanning**
- High SYN ratio (many SYN packets)
- Many unique ports contacted in short time
- Example: attacker probing for open services

### 2. **DDoS/Traffic Spikes**
- Abnormal packet rate
- Sudden increase in connections
- Flood of traffic from single source

### 3. **Suspicious Connection Behavior**
- Unusual number of unique IPs contacted
- Asymmetric patterns in communication
- Rapid state changes

## 📋 Feature Explanations

| Feature | Description | Threshold |
|---------|-------------|-----------|
| `packet_rate` | Packets per second | Normal: ~100 pkt/sec |
| `syn_ratio` | % of SYN packets | Normal: 2-8% |
| `unique_ips` | Different IPs contacted | Normal: 5-20 |
| `unique_ports` | Different ports accessed | Normal: 10-40 |
| `avg_packets_per_ip` | Traffic distribution | Indicates concentration |
| `avg_packets_per_port` | Traffic per port | Shows balanced/skewed |

## 🧠 How It Works

```
Live Network Traffic
        ↓
Scapy Packet Capture (capture.py)
        ↓
Feature Extraction (10-second windows)
        ↓
Isolation Forest Model (Unsupervised ML)
        ↓
Anomaly Score (-1 to +1)
        ↓
Alert if Score < -0.5
        ↓
Logged to alerts.json
```

## 📈 Output Example

```
======================================================================
📊 DETECTION REPORT | ✓ Normal
======================================================================
Packet Rate:        95.43 pkt/sec
SYN Ratio:          0.0512 (Port scan indicator)
Unique IPs:         12
Unique Ports:       24
Anomaly Score:      0.3452
Threat Level:       🟢 LOW
Timestamp:          2024-04-08 14:23:45
======================================================================
```

## 🎯 Threat Levels

- 🔴 **CRITICAL**: anomaly_score < -1.0
- 🟠 **HIGH**: -1.0 ≤ score < -0.5
- 🟡 **MEDIUM**: -0.5 ≤ score < 0
- 🟢 **LOW**: score ≥ 0

## 💾 Alert Logs

All alerts are saved to `alerts.json`:
```json
{
  "timestamp": 1649420625.123,
  "anomaly_score": -0.752,
  "threat_level": "🟠 HIGH",
  "packet_rate": 450.23,
  "syn_ratio": 0.412,
  "unique_ips": 156,
  "unique_ports": 289
}
```

## 🔬 Testing with Simulated Attacks

In another terminal, simulate suspicious traffic:

```bash
# Simulate port scanning
nmap -sS -p 1-65535 localhost

# Simulate ICMP flood
ping -c 10000 localhost

# Simulate high-rate TCP connections
timeout 30 bash -c 'while true; do nc -zv localhost 1-10000; done'
```

Then watch NetSentry-AI detect these attacks in real-time.

## 🛠️ Architecture

### capture.py
- **PacketCapture class**: Handles packet sniffing with Scapy
- **Feature extraction**: Converts raw packets into numerical features
- **Thread-safe**: Uses locks for concurrent access

### main.py
- **AnomalyDetector class**: Trains Isolation Forest model
- **NetSentryAI class**: Orchestrates capture + detection
- **Real-time pipeline**: Continuous 10-second detection windows
- **Alert logging**: Saves all anomalies to JSON

## 📚 Machine Learning Details

**Algorithm:** Isolation Forest
- Unsupervised learning (no labeled attack data needed)
- Detected anomalies = points that are "isolated" from normal patterns
- Works well for network traffic (high-dimensional, unlabeled)

**Training Data:**
- Synthetic "normal" behavior generated during startup
- Learns feature distributions of regular network activity
- Contamination parameter set to 10% (assumes ~10% anomalies possible)

## ⚠️ Requirements & Limitations

- **Root/Admin Access**: Packet capture requires elevated privileges
- **Python 3.7+**: Required for modern async features
- **Linux/Mac**: Native support. Windows needs Npcap
- **Performance**: Optimized for live networks with < 10,000 pkt/sec

## 🧹 Cleanup

```bash
# Remove old alerts
rm alerts.json

# Uninstall dependencies
pip uninstall -r requirements.txt -y
```

## 📞 Troubleshooting

**Error: "This script requires root/admin privileges!"**
```bash
sudo python3 main.py
```

**Error: "No module named 'scapy'"**
```bash
pip install -r requirements.txt --upgrade
```

**Error: "No suitable IPv4 address found"**
- Ensure network interface is active
- Try specifying interface: `sudo python3 main.py -i eth0`

---

**Made for IIT Madras Cybersecurity Research Program** 🎯
