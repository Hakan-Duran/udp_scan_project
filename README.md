
# UDP Scan Project

**Overview**
- **Purpose:** Simple UDP scanning and analysis utilities used with PCAP captures and scan result logs.
- **Contains:** a Python scanner script and example capture/output files.

**Requirements**
- **Python:** 3.8 or newer
- **Dependencies:** `scapy` (install with `pip install scapy`)
- **Windows users:** install Npcap and run the script with administrative privileges so Scapy can send raw packets.

**Files**
- [udp-scan.py](udp-scan.py): Main Python scanner/utility script.
- [port7_open.pcapng](port7_open.pcapng), [port_unreachable.pcapng](port_unreachable.pcapng): Example packet capture files.
- [before_and_after_port_opened.txt](before_and_after_port_opened.txt), [before_and_after_firewall_changed.txt](before_and_after_firewall_changed.txt): Example scan outputs / notes.
- [both_ip_and_port_range.txt](both_ip_and_port_range.txt): Example input or results showing ranges.

**Quick Install**

```powershell
python -m pip install --upgrade pip
pip install scapy
# On Windows: install Npcap from https://nmap.org/npcap/ and run PowerShell as Administrator
```

**Usage**
- Run the scanner (from project root):

```powershell
python udp-scan.py
```

The script is interactive and will prompt for a choice and input values.

**How the script works**

- The script is written using `scapy` and exposes two interactive modes (prompted at startup):
  1. UDP Host Discovery
  2. UDP Port Scan

- Key helper functions:
  - `hex_to_ip(hex_ip)`: converts a hex string (like `0xC0A80001`) to dotted-decimal IP (not used by the main flow but provided).
  - `int_to_ip(ip_int)`: converts a 32-bit integer to dotted-decimal IP (used to iterate ranges).
  - `ip_split(dst_ip)`: parses an input like `192.168.1.0/24` and returns integer forms: original IP int, subnet mask, network address int, last address int.
  - `extract_port_range(port_range)`: validates and extracts a port range string `start-end`, returning integers and basic validation (1-65535).

- UDP Host Discovery mode (`udp_host_discovery()`):
  - Prompts for a CIDR range (e.g. `192.168.1.0/24`).
  - Iterates each IP in the range and crafts a UDP packet `IP(dst=ip)/UDP(sport=40123,dport=1235)/"haloichbin9999"`.
  - Sends each packet with `sr1(..., timeout=2)` and classifies the result:
    - ICMP type 3, code 3 (Destination Unreachable — Port Unreachable): considered "closed" for that host/port.
    - ICMP type 3 with other codes: considered "filtered".
    - Any other response: considered "open".
    - No response within timeout: reported as no response (could mean filtered, or the host ignored UDP probes).
  - Prints lists of `open`, `closed`, and `filtered` hosts and the scanned address range at the end.

- UDP Port Scan mode (`udp_port_scan()`):
  - Prompts for a CIDR (single-host or range) and a destination port range in `start-end` format.
  - For each IP in the CIDR and each port in the requested range, sends the same UDP payload (sport `40123`) and waits for a response.
  - Classifies each port using ICMP responses similarly to host discovery and builds a dictionary mapping IP -> {port: status}.
  - Prints a summary dictionary and a readable listing of each IP and the status of scanned ports.

- Implementation notes & behavior
  - The scanner uses a fixed source port (`sport=40123`) and a fixed payload string; the receiver behavior can vary depending on target services and firewalls.
  - On many networks a lack of response is common for UDP probes — the script uses ICMP "port unreachable" replies to reliably detect closed ports.
  - Sending raw packets requires administrative privileges and proper packet capture driver (Npcap on Windows).

**Safety, legal & ethical**
- Only run scans on networks and hosts you own or are authorized to test. UDP scanning can trigger IDS/IPS alerts and may breach network policies.

**Examples / Typical Workflow**
- Host discovery for a /24 network:

```powershell
python udp-scan.py
# choose 1 and enter: 192.168.1.0/24
```

- Port scan a single host for ports 1-1024:

```powershell
python udp-scan.py
# choose 2 and enter: 192.168.1.10/32
# then enter: 1-1024
```

**License & Contact**
- For questions, open an issue or contact the repository owner.
