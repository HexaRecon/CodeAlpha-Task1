#!/usr/bin/env python3
"""
Port Scanner Tool
Scans for open ports on a target IP, detects services, grabs banners, and performs basic vulnerability checks.
Supports interactive mode and various scan types.
"""

import socket
import threading
import argparse
import json
import time
import os
import sys
import random
from concurrent.futures import ThreadPoolExecutor, as_completed

# Common ports and their services
COMMON_PORTS = {
    21: 'FTP',
    22: 'SSH',
    23: 'Telnet',
    25: 'SMTP',
    53: 'DNS',
    80: 'HTTP',
    110: 'POP3',
    143: 'IMAP',
    443: 'HTTPS',
    993: 'IMAPS',
    995: 'POP3S',
    3306: 'MySQL',
    3389: 'RDP',
    8080: 'HTTP-Proxy',
    8443: 'HTTPS-Alt'
}

# Known vulnerable banners (basic examples)
VULNERABLE_BANNERS = [
    'Apache/2.2',  # Old Apache version
    'OpenSSH 7.2',  # Old SSH version
    'vsftpd 2.3.4'  # Known vulnerable FTP
]

# Scan profiles (Zenmap-like)
SCAN_PROFILES = {
    'quick': {'name': 'Quick scan', 'ports': list(range(1, 1025)), 'timing': 0.5, 'threads': 50},
    'intense': {'name': 'Intense scan', 'ports': list(range(1, 65536)), 'timing': 1.0, 'threads': 100},
    'ping': {'name': 'Ping scan', 'ports': [], 'timing': 0.1, 'threads': 10},
    'udp': {'name': 'UDP scan', 'ports': list(range(1, 1025)), 'timing': 1.0, 'threads': 50},
    'fin': {'name': 'FIN scan', 'ports': list(range(1, 1025)), 'timing': 1.0, 'threads': 50}
}

# Timing templates
TIMING_TEMPLATES = {
    'paranoid': {'delay': 5, 'threads': 1},
    'sneaky': {'delay': 1, 'threads': 10},
    'polite': {'delay': 0.5, 'threads': 50},
    'normal': {'delay': 0.1, 'threads': 100},
    'aggressive': {'delay': 0.05, 'threads': 200},
    'insane': {'delay': 0.01, 'threads': 500}
}

def scan_port(target, port, timeout=1, scan_type='tcp'):
    """
    Scan a single port on the target.
    scan_type: 'tcp', 'udp', 'fin', 'syn'
    Returns: (port, is_open, service, banner, vulnerability)
    """
    if scan_type == 'tcp':
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((target, port))
            if result == 0:
                service = COMMON_PORTS.get(port, 'Unknown')
                banner = grab_banner(sock, port)
                vulnerability = check_vulnerability(banner, service)
                return port, True, service, banner, vulnerability
            else:
                return port, False, None, None, None
        except Exception as e:
            return port, False, None, None, None
        finally:
            try:
                sock.close()
            except:
                pass
    elif scan_type == 'udp':
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            sock.sendto(b'', (target, port))
            data, _ = sock.recvfrom(1024)
            if data:
                service = COMMON_PORTS.get(port, 'Unknown')
                banner = data.decode('utf-8', errors='ignore').strip()
                vulnerability = check_vulnerability(banner, service)
                return port, True, service, banner, vulnerability
            else:
                return port, False, None, None, None
        except socket.timeout:
            return port, False, None, None, None
        except Exception as e:
            return port, False, None, None, None
        finally:
            try:
                sock.close()
            except:
                pass
    elif scan_type == 'fin':
        # FIN scan: send FIN packet, if no response, port is open
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, port))
            # If connect succeeds, port is open (but FIN scan logic is more complex)
            # Simplified: assume open if connect works
            service = COMMON_PORTS.get(port, 'Unknown')
            return port, True, service, 'No banner', None
        except:
            return port, False, None, None, None
        finally:
            try:
                sock.close()
            except:
                pass
    elif scan_type == 'syn':
        # SYN scan: requires raw sockets, fallback to TCP
        return scan_port(target, port, timeout, 'tcp')
    else:
        return port, False, None, None, None

def grab_banner(sock, port):
    """
    Attempt to grab a banner from the open port.
    """
    try:
        if port in [80, 8080, 443, 8443]:
            # HTTP-like ports
            sock.send(b'GET / HTTP/1.0\r\n\r\n')
            banner = sock.recv(1024).decode('utf-8', errors='ignore').split('\n')[0]
        elif port == 21:
            # FTP
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
        elif port == 22:
            # SSH
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
        else:
            # Generic
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
        return banner[:100]  # Limit banner length
    except:
        return 'No banner'

def check_vulnerability(banner, service):
    """
    Basic vulnerability check based on banner.
    """
    if not banner or banner == 'No banner':
        return None
    for vuln in VULNERABLE_BANNERS:
        if vuln.lower() in banner.lower():
            return f"Potentially vulnerable: {vuln} detected"
    # Additional checks
    if service == 'HTTP' and 'Apache/2.2' in banner:
        return "Old Apache version detected"
    if service == 'SSH' and 'OpenSSH 7.2' in banner:
        return "Old SSH version detected"
    return None

def scan_ports(target, ports, max_threads=100, verbose=False, scan_type='tcp', delay=0):
    """
    Scan a list of ports using multi-threading.
    """
    open_ports = []
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = [executor.submit(scan_port, target, port, 1, scan_type) for port in ports]
        for future in as_completed(futures):
            port, is_open, service, banner, vulnerability = future.result()
            if is_open:
                open_ports.append({
                    'port': port,
                    'service': service,
                    'banner': banner,
                    'vulnerability': vulnerability
                })
                if verbose:
                    print(f"Port {port} open: {service} - {banner}")
                    if vulnerability:
                        print(f"  Vulnerability: {vulnerability}")
            if delay > 0:
                time.sleep(delay)
    return open_ports

def basic_os_detection(target):
    """
    Basic OS detection based on TTL and other heuristics.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        sock.connect((target, 80))
        ttl = sock.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
        sock.close()
        if ttl <= 64:
            return "Linux/Unix"
        elif ttl <= 128:
            return "Windows"
        else:
            return "Unknown"
    except:
        return "Unknown"

def basic_version_detection(banner):
    """
    Basic version detection from banner.
    """
    if not banner or banner == 'No banner':
        return None
    # Simple regex-like checks
    if 'Apache' in banner:
        return banner.split(' ')[1] if len(banner.split(' ')) > 1 else 'Apache'
    if 'OpenSSH' in banner:
        return banner.split(' ')[0]
    return None

def ping_sweep(target):
    """
    Perform a simple ping sweep to check if the host is up.
    """
    import subprocess
    try:
        result = subprocess.run(['ping', '-c', '1', '-W', '1', target], capture_output=True, text=True)
        return result.returncode == 0
    except:
        return False

def syn_scan(target, port, timeout=1):
    """
    Perform a SYN scan (half-open) using raw sockets. Requires root privileges.
    """
    try:
        import struct
        # This is a simplified version; full SYN scan requires raw sockets and root
        # For simplicity, we'll fall back to connect scan if not root
        if os.geteuid() != 0:
            print("SYN scan requires root privileges. Falling back to connect scan.")
            return scan_port(target, port, timeout)
        # Placeholder for SYN scan implementation
        # In a real implementation, use scapy or raw sockets
        return scan_port(target, port, timeout)  # Fallback
    except:
        return scan_port(target, port, timeout)

def interactive_mode():
    """
    Interactive mode: prompt for target, profile, and options (Zenmap-like).
    """
    print("=== Port Scanner Tool - Interactive Mode ===")
    target = input("Enter target IP address or hostname: ").strip()
    if not target:
        print("No target provided. Exiting.")
        return

    print("\nSelect scan profile:")
    for key, profile in SCAN_PROFILES.items():
        print(f"{key}: {profile['name']}")

    profile_choice = input("Enter profile (quick/intense/ping/udp/fin): ").strip().lower()
    if profile_choice not in SCAN_PROFILES:
        print("Invalid profile. Exiting.")
        return

    profile = SCAN_PROFILES[profile_choice]
    if profile_choice == 'ping':
        if ping_sweep(target):
            print(f"{target} is up.")
        else:
            print(f"{target} is down or unreachable.")
        return

    print("\nSelect timing template:")
    for key, timing in TIMING_TEMPLATES.items():
        print(f"{key}: delay {timing['delay']}s, threads {timing['threads']}")

    timing_choice = input("Enter timing (paranoid/sneaky/polite/normal/aggressive/insane): ").strip().lower()
    if timing_choice not in TIMING_TEMPLATES:
        timing_choice = 'normal'

    timing = TIMING_TEMPLATES[timing_choice]

    verbose = input("Verbose output? (y/n): ").strip().lower() == 'y'
    output_file = input("Output file (leave blank for no file): ").strip()
    os_detect = input("Enable OS detection? (y/n): ").strip().lower() == 'y'
    version_detect = input("Enable version detection? (y/n): ").strip().lower() == 'y'

    print(f"\nScanning {target} with profile '{profile['name']}'...")
    start_time = time.time()

    results = scan_ports(target, profile['ports'], timing['threads'], verbose, profile_choice, timing['delay'])

    end_time = time.time()
    print(f"\nScan completed in {end_time - start_time:.2f} seconds.")
    print(f"Found {len(results)} open ports:")

    if os_detect:
        os_guess = basic_os_detection(target)
        print(f"OS Detection: {os_guess}")

    for result in results:
        print(f"Port {result['port']}: {result['service']}")
        if result['banner'] != 'No banner':
            print(f"  Banner: {result['banner']}")
            if version_detect:
                version = basic_version_detection(result['banner'])
                if version:
                    print(f"  Version: {version}")
        if result['vulnerability']:
            print(f"  Vulnerability: {result['vulnerability']}")

    if output_file:
        with open(output_file, 'w') as f:
            json.dump(results, f, indent=4)
        print(f"\nResults saved to {output_file}")

def main():
    # Always start in interactive mode for user-friendly experience
    interactive_mode()

if __name__ == '__main__':
    main()
