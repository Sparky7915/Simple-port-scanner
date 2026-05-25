# 🛡️ SPS — Simple Port Scanner

A fast, cross-platform network reconnaissance tool built in Python.  
SPS discovers live hosts on a network via ICMP ping and scans them for open TCP ports — all from a clean command-line interface.

---

## 📌 Features

- 🔍 **Network-wide ping scan** with auto local IP/subnet detection
- ⚡ **Parallel scanning** — 100-thread ping sweep + 200-thread port scan
- 🗂️ **Named port profiles** — `quick` (17 ports) · `web` (10 ports) · `full` (1–1024)
- 🔢 **Flexible port input** — single, comma-separated, range, or mixed
- 🏷️ **Service name mapping** — 27+ well-known ports labeled (SSH, HTTP, MySQL, etc.)
- 🖥️ **Cross-platform** — Linux & Windows
- ⏱️ **Configurable timeout** for aggressive or reliable scanning
- 🚀 **Port-only mode** — skip ping, scan a host or network directly

---

## 🛠️ Requirements

- Python 3.6+
- No third-party packages — uses only the Python standard library

```
socket · ipaddress · subprocess · concurrent.futures · platform · re · sys · os
```

---

## 🚀 Installation

```bash
# Clone the repository
git clone https://github.com/your-username/SPS.git

# Navigate into the project folder
cd SPS

# Run directly — no install needed
python SPS.py -h
```

---

## 📖 Usage

```
python SPS.py [network] [options]

Options:
  -h, --help                  Show help message
  -p, --ports <ports>         Port profile or custom ports
                                Profiles : quick | web | full
                                Single   : 80
                                List     : 22,80,443
                                Range    : 1-1024
                                Mixed    : 22,80,8000-8100
  --port-only <target>        Skip host discovery; scan target directly
  --timeout <seconds>         Socket timeout for port scan (default: 0.5)
```

---

## 💡 Examples

### 1. Help Menu
```bash
python SPS.py -h
python SPS.py --help
```

### 2. Auto-detect Local Network (Ping Scan Only)
```bash
python SPS.py
```

### 3. Ping Scan — Various Network Formats
```bash
# Full CIDR
python SPS.py 192.168.1.0/24

# Dotted-decimal with host IP (auto /24)
python SPS.py 192.168.1.5

# Three-octet shorthand (auto /24)
python SPS.py 192.168.1

# Smaller subnet
python SPS.py 192.168.1.0/28
```

### 4. Ping Scan + Port Scan (Combined Mode)
```bash
# Named profile: quick (17 common ports)
python SPS.py 192.168.1.0/24 -p quick

# Named profile: web ports only
python SPS.py 192.168.1.0/24 -p web

# Named profile: full (ports 1–1024)
python SPS.py 192.168.1.0/24 -p full

# Single port
python SPS.py 192.168.1.0/24 -p 80

# Comma-separated list
python SPS.py 192.168.1.0/24 -p 22,80,443

# Port range
python SPS.py 192.168.1.0/24 -p 1-1024

# Mixed list + range
python SPS.py 192.168.1.0/24 -p 22,80,8000-8100
```

### 5. Port-Only Mode (Skip Ping, Single Host)
```bash
# Default quick profile
python SPS.py --port-only 192.168.1.1

# Web profile
python SPS.py --port-only 192.168.1.1 -p web

# Full port range 1–1024
python SPS.py --port-only 192.168.1.1 -p full

# Specific ports
python SPS.py --port-only 192.168.1.1 -p 22,80,443,3306,3389

# Custom range
python SPS.py --port-only 192.168.1.1 -p 8000-8100
```

### 6. Port-Only Mode (Skip Ping, Entire Network)
```bash
python SPS.py --port-only 192.168.1.0/24 -p quick
python SPS.py --port-only 192.168.1.0/24 -p 22,80,443
```

### 7. Custom Timeout
```bash
# Faster scan (aggressive)
python SPS.py --port-only 192.168.1.1 -p quick --timeout 0.2

# Slower scan (more reliable on slow networks)
python SPS.py --port-only 192.168.1.1 -p full --timeout 1.5

# Combined with network scan
python SPS.py 192.168.1.0/24 -p 22,80,443 --timeout 1
```

### 8. Localhost Scan (Safe, Always Available)
```bash
# Ping scan loopback
python SPS.py 127.0.0.1

# Port scan loopback — great for testing locally running services
python SPS.py --port-only 127.0.0.1 -p quick
python SPS.py --port-only 127.0.0.1 -p full
python SPS.py --port-only 127.0.0.1 -p 22,80,443,5432,3306,6379,8080
```

---

## 🖥️ Sample Output

```
Scanning network: 192.168.1.0/24

Online hosts:
192.168.1.1
192.168.1.5
192.168.1.12

Running port scan on 3 host(s)  [17 port(s)]
=======================================================

[192.168.1.1]

  PORT     STATE      SERVICE
  -------- ---------- --------------------
  22       open       SSH
  80       open       HTTP
  443      open       HTTPS

[192.168.1.5]

  PORT     STATE      SERVICE
  -------- ---------- --------------------
  3306     open       MySQL
  8080     open       HTTP-Alt

Port scan complete.
```

---

## 🗂️ Port Profiles

| Profile | Ports Scanned | Description |
|---------|--------------|-------------|
| `quick` | 17 ports | Most common services (SSH, HTTP, RDP, SMB, etc.) |
| `web`   | 10 ports | Web-focused (80, 443, 8080, 8443, 8000, 3000…) |
| `full`  | 1–1024 | All well-known/registered ports |

---

## 🏷️ Well-Known Port Mappings (sample)

| Port | Service | Port | Service |
|------|---------|------|---------|
| 21   | FTP     | 443  | HTTPS   |
| 22   | SSH     | 445  | SMB     |
| 23   | Telnet  | 3306 | MySQL   |
| 25   | SMTP    | 3389 | RDP     |
| 80   | HTTP    | 5900 | VNC     |
| 139  | NetBIOS | 6379 | Redis   |
| 143  | IMAP    | 8080 | HTTP-Alt|
| 389  | LDAP    | 27017| MongoDB |

---

## ⚠️ Legal Disclaimer

> SPS is intended for **authorized network security testing and educational purposes only**.  
> Always obtain explicit permission before scanning any network or system you do not own.  
> Unauthorized port scanning may be **illegal** in your jurisdiction.  
> The author is not responsible for any misuse of this tool.

---

## 📁 Project Structure

```
SPS/
├── SPS.py          # Main script
└── README.md       # This file
```

---

## 🔭 Planned Enhancements

- [ ] GUI (Tkinter / PyQt)
- [ ] SYN scan via Scapy
- [ ] Service / banner grabbing
- [ ] UDP port scanning
- [ ] Report export (JSON · CSV · HTML)
- [ ] OS fingerprinting via TTL analysis
- [ ] Real-time progress bar
- [ ] Configurable thread count via CLI

---

## 👤 Author

**Deepak P**  
USN: 4MH22CB012  
Maharaja Institute of Technology, Mysore  

Developed during the **Cyber Security & Ethical Hacking Internship**  
at **SuprMentr Technologies Pvt Ltd** in partnership with **Nasscom Future Skills**

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
