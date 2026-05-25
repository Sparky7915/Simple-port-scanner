# for command-line arguments and exiting
import sys
# for networking interface and ip operations
import socket
# for ip network calculations
import ipaddress
# for parallel thread execution
import concurrent.futures
# for detecting operation system
import platform
# for running os commands
import subprocess
# for regular expressions
import re
# for possible future os operations
import os

# =================================================================================================================
# WELL-KNOWN PORT NAMES
# =================================================================================================================
COMMON_PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3",
    111: "RPC", 119: "NNTP", 123: "NTP", 135: "MSRPC", 137: "NetBIOS",
    138: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 194: "IRC",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
    515: "LPD", 587: "SMTP", 631: "IPP", 636: "LDAPS", 993: "IMAPS",
    995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL",
    1521: "Oracle DB", 1723: "PPTP", 2049: "NFS", 2181: "Zookeeper",
    3306: "MySQL", 3389: "RDP", 4444: "Metasploit", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM", 6379: "Redis", 6443: "Kubernetes",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "Jupyter", 9200: "Elasticsearch",
    27017: "MongoDB",
}

# Common port ranges for quick scans
PORT_PROFILES = {
    "quick":  [21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,5900,8080,8443],
    "web":    [80,443,8080,8443,8000,8888,3000,4000,5000,9000],
    "full":   list(range(1, 1025)),
}

# =================================================================================================================


# =================================================================================================================
def get_local_ip_and_mask():
    """
    Detects the local IP address and subnet mask from the system.
    Works for both Windows and Unix-like systems.
    """
    system = platform.system().lower()                                         # detect the os type
    if system == 'windows':
        output = subprocess.check_output("ipconfig", universal_newlines=True)  # Run ipconfig and get output
        ip_match = re.search(r'IPv4 Address[. ]*: ([\d.]+)', output)           # Find the IPv4 address
        mask_match = re.search(r'Subnet Mask[. ]*: ([\d.]+)', output)          # Find the subnet mask
        if ip_match and mask_match:
            return ip_match.group(1), mask_match.group(1)                      # Return IP and mask if found
    else:
        # For Linux/macOS, use ifconfig and parse output
        output = subprocess.check_output("ifconfig", shell=True, universal_newlines=True)
        ip_match = re.search(r'inet ([\d.]+).*?netmask (0x[\da-f]+|[\d.]+)', output)
        if ip_match:
            ip = ip_match.group(1)                                             # Extract IP address
            mask = ip_match.group(2)                                           # Extract netmask
            if mask.startswith("0x"):                                          # If netmask is in hex
                mask = socket.inet_ntoa(int(mask,16).to_bytes(4, "big"))       # Convert hex to dotted decimal
            return ip, mask
    # Fallback: Try to infer IP, assume /24 mask
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))                                             # Dummy connect to get local IP
        ip = s.getsockname()[0]
    except Exception:
        ip = '127.0.0.1'
    finally:
        s.close()
    return ip, '255.255.255.0'                                                 # Default mask
# =================================================================================================================


# =================================================================================================================
def mask_to_cidr(mask):
    """
    Converts a dotted-decimal subnet mask (e.g., 255.255.255.0) to CIDR notation (e.g., 24).
    """
    return sum(bin(int(x)).count('1') for x in mask.split('.'))
# =================================================================================================================


# =================================================================================================================
def parse_network(arg=None):
    """
    Parses the network argument and returns an ipaddress.ip_network object.
    Handles no argument (auto-detect), /24, /16, etc.
    """
    if not arg:
        ip, mask = get_local_ip_and_mask()                                     # Get local IP and mask
        cidr = mask_to_cidr(mask)                                              # Convert mask to CIDR
        return ipaddress.ip_network(f"{ip}/{cidr}", strict=False)              # Create network object
    if '/' in arg:
        return ipaddress.ip_network(arg, strict=False)                         # User provided CIDR
    elif re.match(r'^\d+\.\d+\.\d+$', arg):
        return ipaddress.ip_network(arg + '.0/24', strict=False)               # e.g., 192.168.1 → 192.168.1.0/24
    elif re.match(r'^\d+\.\d+\.\d+\.\d+$', arg):
        return ipaddress.ip_network(arg + '/24', strict=False)                 # e.g., 192.168.1.5 → 192.168.1.5/24
    else:
        raise ValueError("Invalid network format")                             # Invalid input
# =================================================================================================================


# =================================================================================================================
def ping(ip):
    """
    Pings a single IP address.
    Returns the IP if online (responds to ping), otherwise None.
    """
    ip = str(ip)                                                               # Ensure IP is string
    system = platform.system().lower()                                         # Detect OS
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", "1000", ip]                            # Windows: 1 ping, 1s timeout
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]                               # Unix: 1 ping, 1s timeout
    try:
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=2)
        if re.search(r"ttl", result.stdout, re.IGNORECASE):                    # "ttl" in output = host responded
            return ip
    except subprocess.TimeoutExpired:
        return None                                                            # Timed out, host not online
    except Exception:
        return None                                                            # Other error, treat as offline
# =================================================================================================================


# =================================================================================================================
def scan_network(network):
    """
    Scans all hosts in the given network in parallel.
    Returns a list of online hosts.
    """
    print(f"Scanning network: {network}")                                      # Inform user what is being scanned
    online = []                                                                # List to store online hosts
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:   # Use 100 threads
            futures = {executor.submit(ping, ip): ip for ip in network.hosts()}   # Submit ping jobs
            for future in concurrent.futures.as_completed(futures):                # As each finishes
                try:
                    result = future.result()                                       # Get result
                    if result:
                        online.append(result)                                      # Add if online
                except Exception:
                    continue                                                       # Ignore errors
    except KeyboardInterrupt:
        print("\nScan interrupted by user. Showing results so far...")         # Handle Ctrl+C gracefully
    return online
# =================================================================================================================


# =================================================================================================================
# PORT SCANNER
# =================================================================================================================
def scan_port(ip, port, timeout=0.5):
    """
    Attempts a TCP connection to a single (ip, port).
    Returns the port number if open, otherwise None.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)                                              # Short timeout for speed
            result = s.connect_ex((ip, port))                                 # 0 = success (port open)
            return port if result == 0 else None
    except Exception:
        return None


def resolve_ports(port_arg):
    """
    Resolves a port argument string into a sorted list of port numbers.

    Accepted formats:
      quick | web | full          → named profile
      80                          → single port
      80,443,8080                 → comma-separated list
      1-1024                      → range
      80,443,8000-8100            → mixed list+range
    """
    port_arg = port_arg.strip().lower()

    # Named profiles
    if port_arg in PORT_PROFILES:
        return sorted(PORT_PROFILES[port_arg])

    ports = set()
    for token in port_arg.split(','):
        token = token.strip()
        if '-' in token:
            parts = token.split('-', 1)
            try:
                start, end = int(parts[0]), int(parts[1])
                if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
                    raise ValueError
                ports.update(range(start, end + 1))
            except ValueError:
                raise ValueError(f"Invalid port range: '{token}'")
        else:
            try:
                p = int(token)
                if not 1 <= p <= 65535:
                    raise ValueError
                ports.add(p)
            except ValueError:
                raise ValueError(f"Invalid port: '{token}'")

    return sorted(ports)


def scan_ports(ip, ports, max_workers=200, timeout=0.5):
    """
    Scans a list of ports on a single IP in parallel.
    Returns a sorted list of open port numbers.
    """
    open_ports = []
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(scan_port, ip, port, timeout): port for port in ports}
            for future in concurrent.futures.as_completed(futures):
                try:
                    result = future.result()
                    if result is not None:
                        open_ports.append(result)
                except Exception:
                    continue
    except KeyboardInterrupt:
        print("\nPort scan interrupted. Showing results so far...")
    return sorted(open_ports)


def print_port_results(ip, open_ports):
    """
    Prints open ports with their service names in a formatted table.
    """
    if not open_ports:
        print(f"  {ip}  →  No open ports found.")
        return

    print(f"\n  {'PORT':<8} {'STATE':<10} {'SERVICE'}")
    print(f"  {'-'*8} {'-'*10} {'-'*20}")
    for port in open_ports:
        service = COMMON_PORT_NAMES.get(port, "unknown")
        print(f"  {port:<8} {'open':<10} {service}")


def run_port_scan(target, port_arg="quick", timeout=0.5):
    """
    Top-level function: resolves target (single IP or network), resolves ports,
    runs port scan, and prints results.
    """
    ports = resolve_ports(port_arg)
    print(f"\nPort scanning {target}  [{len(ports)} port(s)]  profile/range: {port_arg}")
    print("=" * 55)

    # Determine if target is a single host or a network
    try:
        network = ipaddress.ip_network(target, strict=False)
        hosts = [str(h) for h in network.hosts()] if network.num_addresses > 1 else [str(network.network_address)]
    except ValueError:
        hosts = [target]                                                       # Plain IP string

    if len(hosts) > 1:
        # Multi-host: ping first, then port scan only online hosts
        print(f"Discovering live hosts in {target} before port scan...")
        online = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
            futures = {executor.submit(ping, h): h for h in hosts}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    online.append(result)
        online.sort(key=lambda x: tuple(map(int, x.split('.'))))
        print(f"Found {len(online)} live host(s).\n")

        for host in online:
            print(f"[{host}]")
            open_ports = scan_ports(host, ports, timeout=timeout)
            print_port_results(host, open_ports)
    else:
        # Single host
        host = hosts[0]
        open_ports = scan_ports(host, ports, timeout=timeout)
        print_port_results(host, open_ports)

    print("\nPort scan complete.")
# =================================================================================================================


# =================================================================================================================
def show_help():
    """
    Prints usage and help information.
    """
    print(
        "Usage: SPS [network] [options]\n"
        "Scan a network for online devices and open ports.\n\n"
        "Options:\n"
        "  -h, --help                    Show this help message\n"
        "  -p, --ports <ports>           Scan ports after host discovery\n"
        "                                  Profiles : quick | web | full\n"
        "                                  Single   : 80\n"
        "                                  List     : 22,80,443\n"
        "                                  Range    : 1-1024\n"
        "                                  Mixed    : 22,80,8000-8100\n"
        "  --port-only <target>          Skip host discovery; port-scan target directly\n"
        "  --timeout <seconds>           Socket timeout for port scan (default: 0.5)\n\n"
        "Examples:\n"
        "  SPS                            # Scan current local network (ping only)\n"
        "  SPS 192.168.1.0                # Ping scan 192.168.1.0/24\n"
        "  SPS 192.168.1.0 -p quick       # Ping scan + quick port scan\n"
        "  SPS 192.168.1.0 -p 22,80,443   # Ping scan + specific ports\n"
        "  SPS 192.168.1.0 -p 1-1024      # Ping scan + port range\n"
        "  SPS --port-only 192.168.1.5    # Port scan single host (quick profile)\n"
        "  SPS --port-only 192.168.1.5 -p web --timeout 1\n"
    )
# =================================================================================================================


# =================================================================================================================
# MAIN
# =================================================================================================================
def main():
    """
    Main function: parses arguments, runs scan, prints results.
    """
    args = sys.argv[1:]

    if not args:
        # No args: auto-detect network, ping scan only
        try:
            network = parse_network()
        except Exception as e:
            print(f"Error: {e}")
            show_help()
            return
        try:
            online_hosts = scan_network(network)
            print("\nOnline hosts:")
            for host in sorted(online_hosts, key=lambda x: tuple(map(int, x.split('.')))):
                print(host)
        except KeyboardInterrupt:
            print("\nScan interrupted by user.")
        return

    if args[0] in ['-h', '--help']:
        show_help()
        return

    # ── Parse flags ──────────────────────────────────────────────────────────
    port_arg   = None
    timeout    = 0.5
    port_only  = False
    network_arg = None
    port_only_target = None

    i = 0
    while i < len(args):
        token = args[i]
        if token in ('-p', '--ports'):
            if i + 1 >= len(args):
                print("Error: --ports requires a value.")
                show_help()
                return
            port_arg = args[i + 1]
            i += 2
        elif token == '--timeout':
            if i + 1 >= len(args):
                print("Error: --timeout requires a value.")
                show_help()
                return
            try:
                timeout = float(args[i + 1])
            except ValueError:
                print("Error: --timeout must be a number.")
                return
            i += 2
        elif token == '--port-only':
            port_only = True
            if i + 1 < len(args) and not args[i + 1].startswith('-'):
                port_only_target = args[i + 1]
                i += 2
            else:
                i += 1
        elif not token.startswith('-'):
            network_arg = token
            i += 1
        else:
            print(f"Unknown option: {token}")
            show_help()
            return

    # ── Port-only mode ───────────────────────────────────────────────────────
    if port_only:
        target = port_only_target or network_arg
        if not target:
            print("Error: --port-only requires a target IP or network.")
            show_help()
            return
        run_port_scan(target, port_arg or "quick", timeout=timeout)
        return

    # ── Normal mode: ping scan [+ optional port scan] ────────────────────────
    try:
        network = parse_network(network_arg)
    except Exception as e:
        print(f"Error: {e}")
        show_help()
        return

    try:
        online_hosts = scan_network(network)
        print("\nOnline hosts:")
        for host in sorted(online_hosts, key=lambda x: tuple(map(int, x.split('.')))):
            print(host)
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
        return

    # Optional port scan on discovered hosts
    if port_arg and online_hosts:
        try:
            ports = resolve_ports(port_arg)
        except ValueError as e:
            print(f"Port error: {e}")
            return

        print(f"\nRunning port scan on {len(online_hosts)} host(s)  [{len(ports)} port(s)]")
        print("=" * 55)
        for host in sorted(online_hosts, key=lambda x: tuple(map(int, x.split('.')))):
            print(f"\n[{host}]")
            open_ports = scan_ports(host, ports, timeout=timeout)
            print_port_results(host, open_ports)
        print("\nPort scan complete.")


if __name__ == "__main__":
    main()
