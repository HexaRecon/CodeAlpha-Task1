# Port Scanner Tool (Zenmap-like)

A comprehensive Python-based security tool for scanning open ports on a target system, inspired by Zenmap (Nmap's GUI). It supports various scan profiles, timing options, service detection, banner grabbing, basic vulnerability checks, OS detection, version detection, and multiple output formats.

## Features
- **Scan Profiles**: Quick scan (common ports), Intense scan (all ports), Ping scan, UDP scan, FIN scan.
- **Timing Templates**: Paranoid, Sneaky, Polite, Normal, Aggressive, Insane (controls delay and threads).
- **Port Scanning**: Supports TCP, UDP, SYN (fallback), FIN scans.
- **Multi-Threading**: Configurable thread count for faster scanning.
- **Service Detection**: Identifies common services (e.g., HTTP on 80, SSH on 22).
- **Banner Grabbing**: Attempts to retrieve service banners for open ports.
- **Basic Vulnerability Checks**: Flags potential issues like outdated software versions (e.g., old Apache or SSH) based on banners.
- **OS Detection**: Basic OS fingerprinting based on TTL.
- **Version Detection**: Extracts version info from banners.
- **Output Formats**: JSON, XML, TXT.
- **Interactive Mode**: Prompts for target, profile, timing, and options.
- **CLI Options**: Verbose output, custom profiles, timing, detections, and output formats.
- **Cross-Platform**: Works on Linux, macOS, Windows (requires Python 3).

## Requirements
- Python 3.6+
- No external dependencies (uses built-in modules).

## Installation
1. Clone or download the project to `/home/hexarecon/Desktop/port_scanner`.
2. Make the script executable: `chmod +x port_scanner.py` (optional).

## Usage
Run the tool from the `port_scanner` directory:

```
python3 port_scanner.py [target] [options]
```

### Arguments
- `target`: Target IP address or hostname (optional; prompts in interactive mode).

### Options
- `-s, --start <PORT>`: Start port (default: 1).
- `-e, --end <PORT>`: End port (default: 65535).
- `-t, --threads <NUM>`: Maximum threads (default: 100).
- `-v, --verbose`: Enable verbose output.
- `-o, --output <FILE>`: Save results to file.
- `-i, --interactive`: Enter interactive mode.
- `-p, --profile <PROFILE>`: Scan profile (quick/intense/ping/udp/fin, default: quick).
- `--timing <TEMPLATE>`: Timing template (paranoid/sneaky/polite/normal/aggressive/insane, default: normal).
- `--os-detect`: Enable OS detection.
- `--version-detect`: Enable version detection.
- `--format <FORMAT>`: Output format (json/xml/txt, default: json).

### Examples
1. **Interactive mode**:
   ```
   python3 port_scanner.py
   ```
   Prompts for target, profile, timing, etc.

2. **Quick scan with OS detection**:
   ```
   python3 port_scanner.py 127.0.0.1 -p quick --os-detect -v
   ```

3. **Intense scan with XML output**:
   ```
   python3 port_scanner.py example.com -p intense --format xml -o results.xml
   ```

4. **UDP scan with aggressive timing**:
   ```
   python3 port_scanner.py 192.168.1.1 -p udp --timing aggressive -o udp_results.json
   ```

5. **Show help**:
   ```
   python3 port_scanner.py --help
   ```

## Output
- Displays open ports, services, banners, versions, vulnerabilities, and OS guess.
- Saves results in specified format for analysis.

## Testing
- Tested on localhost with small ranges. No open ports detected (expected).
- For full testing, use systems with open services.

## Limitations
- SYN/FIN scans are simplified; full implementation requires raw sockets/root.
- Detections are basic; not as advanced as Nmap.
- Respect legal guidelines: Only scan owned systems.

## License
Educational and security assessment purposes. Use responsibly.
# CodeAlpha-Task1
