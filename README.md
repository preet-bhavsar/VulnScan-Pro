# 🔐 VulnScanner Pro

![Python](https://img.shields.io/badge/Python-3.10%20|%203.11-blue?logo=python)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%20|%2011-informational)
![UI](https://img.shields.io/badge/UI-Streamlit-ff4b4b?logo=streamlit)
![Category](https://img.shields.io/badge/Category-Cybersecurity-red)
![Status](https://img.shields.io/badge/Status-Active-success)

---

## 📌 Project Overview

**VulnScanner Pro** is a Windows-based security scanning tool built with Python and Streamlit that integrates **Nmap** for network reconnaissance.  
It provides a simple web interface to perform port scans, host reachability checks, and controlled aggressive scans.

The tool enforces **administrator privilege detection** to ensure accurate and complete scan results, preventing misuse or misleading outputs when insufficient permissions are available.

To run the tool, open PowerShell as Administrator and then execute the application.

Ensure Nmap is installed in the same directory where the tool is located.

This project is intended for **educational purposes**, **authorized security testing**, and **local lab environments**.

Important: Before running the tool, update the NMAP_PATH variable in port.py (line 21) to point to your Nmap installation.

---

## ✨ Features

- Port scanning using Nmap
- Multiple scan modes (basic / aggressive)
- Host reachability (ping) check
- Administrator privilege detection
- Scan execution control based on privileges
- Clean and modern Streamlit UI
- Designed for Windows environments

---

## 🧰 Tech Stack

| Component | Technology |
|---------|-----------|
| Language | Python 3.10 – 3.11 |
| UI | Streamlit |
| Scanner Engine | Nmap |
| OS | Windows 10 / 11 |
| Environment | Python Virtual Environment |

---

## ⚙️ Prerequisites

Ensure the following are installed:

- **Python 
- **Nmap** (added to system PATH)
- Streamlit
- Administrator access

Verify installations:
```powershell
python --version
nmap --version

