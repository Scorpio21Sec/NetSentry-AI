# 🛰️ NetSentry-AI — Intelligent Network Intrusion Detection System

### 🚀 AI-Based Real-Time Network Threat Detection using Python & Machine Learning

---

## 📌 Overview

**NetSentry-AI** is a real-time network intrusion detection system that captures live traffic, extracts behavioral features, and detects anomalies using machine learning.

It identifies threats like:

* Port scanning
* Traffic spikes (DDoS patterns)
* Suspicious connection behavior

---

# 🎯 Learning Path (Watch → Build → Repeat)

> ⚠️ Follow this order. Don’t skip.

---

## 🧠 1. Networking Basics (MUST)

### Learn:

* TCP/IP
* Ports
* Packets
* SYN, ACK

### Why:

You can’t detect attacks if you don’t understand traffic.

---

## 📡 2. Packet Capture using Scapy

### Learn:

* Packet sniffing
* Extracting packet info
* Filtering traffic

### Mini Task:

Capture packets for 10 seconds and print source + destination IP.

---

## 📊 3. Feature Engineering (IMPORTANT)

### Learn:

* Converting raw data → numerical features

### Features you’ll use:

* packet_rate
* syn_ratio
* unique_ports
* unique_ips

---

## 🧠 4. Isolation Forest (ML Core)

### Learn:

* Anomaly detection
* Why unsupervised ML

### Why:

No labeled attack data → this is the best model

---

## 🐍 5. Python Implementation (Quick Refresher)

### Learn:

* NumPy
* Basic ML workflow

---

# 🧠 Architecture

```
Network Traffic
        ↓
Scapy Packet Capture
        ↓
Feature Extraction
        ↓
Isolation Forest Model
        ↓
Decision Engine
        ↓
Alert System
```

---

# ⚙️ Tech Stack

* Python
* Scapy
* Scikit-learn
* NumPy

---

# 🔍 Features

### 📡 Packet Monitoring

* Live traffic capture

### 📊 Feature Extraction

* packet_rate
* syn_ratio
* unique_ports
* unique_ips

### 🧠 AI Detection

* Isolation Forest

### 🚨 Alerts

* Real-time anomaly detection

---

# 🧪 How It Works

1. Capture packets
2. Group data in time window
3. Extract features
4. Run ML model
5. Detect anomaly
6. Trigger alert

---

# 📦 Project Structure

```
NetSentry-AI/
│── main.py
│── capture.py
│── features.py
│── model.py
│── utils.py
│── README.md
```

---

# ▶️ Setup

```bash
git clone https://github.com/your-username/NetSentry-AI.git
cd NetSentry-AI
pip install -r requirements.txt
sudo python main.py
```

---

# 🧪 Example Output

```
[INFO] Monitoring traffic...

⚠️ ALERT: Suspicious activity detected
Reason: High SYN ratio
```

---

# 🚀 Future Improvements

* Dashboard
* Real-time visualization
* Deep learning models

---

# 👨‍💻 Author

**Prashant Kumar Singh**

---

# ⭐ Final Note

This project demonstrates **AI in Cybersecurity** using real-time network behavior analysis and anomaly detection.

---
