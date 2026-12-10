# TCP/UDP Packet Header Analyzer & Anomaly Detector

An intermediate-level Python packet inspection and network anomaly detection tool that decodes Ethernet, IPv4, TCP, and UDP headers from offline `.pcap` or `pcapng` files or live network interfaces (`--iface`), evaluates header validity and sliding-window traffic patterns, and persists structured records to SQLite and JSONL.

## Features

* **Offline & Live Packet Capture:** Reads standard `.pcap` files (microsecond/nanosecond timestamps, big/little endian) or captures live traffic on a network interface via Scapy or Linux `AF_PACKET` raw sockets.
* **Dynamic Header & Bitfield Decoding:** Handles variable IPv4 header lengths (`IHL * 4`) and TCP data offsets (`Data Offset * 4`), extracting ports, sequence/acknowledgment numbers, window sizes, checksums, payload lengths, and individual TCP control flags (`FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG`, `ECE`, `CWR`).
* **Malformed Header & Scan Detection:** Flags truncated headers, invalid IPv4/TCP offsets, UDP length mismatches, abnormal TCP flag combinations (`NULL`, `XMAS`, `SYN+FIN`, `SYN+RST`), `SYN` bursts, and port sweeps inside a configurable sliding time window with per-rule cooldown suppression.
* **Structured Persistence:** Writes normalized packets and alerts to SQLite (with indexes) and/or JSONL, with periodic flushing during real-time capture.

---

## Project Structure

```text
tcp-udp-header-analyzer/
├── analyzer/
│   ├── __init__.py
│   ├── models.py        # ParsedPacket and Alert dataclasses
│   ├── pcap_reader.py   # Native binary .pcap file parser
│   ├── live_capture.py  # Real-time capture backends (Scapy & Linux AF_PACKET)
│   ├── decoders.py      # Ethernet, IPv4, TCP, and UDP unpackers
│   ├── detector.py      # Header anomaly checks & sliding-window heuristics
│   └── storage.py       # SQLite and JSONL persistence with periodic flush
├── tests/
│   └── test_analyzer.py # Unit tests using synthetic raw frames
├── main.py              # CLI entry point
└── README.md

```

---

## Requirements & Privileges

* **Core runtime:** Python 3.9+ (uses standard library modules: `struct`, `socket`, `sqlite3`, `argparse`, `collections`, `dataclasses`, `signal`, `time`, `pathlib`).
* **Optional live capture (`--backend scapy`):** Install `scapy` (`pip install scapy`) plus `libpcap` (Linux/macOS) or Npcap (Windows).
* **Privileges:** Capturing live traffic on `--iface` typically requires root (`sudo`), `CAP_NET_RAW` on Linux, or an Administrator terminal on Windows.

---

## Usage

### 1. Run Unit Tests

```bash
python -m unittest discover -s tests -v

```

### 2. Analyze an Offline `.pcap` File

```bash
python main.py --pcap sample.pcap --db traffic.db --jsonl events.jsonl --window 10 --port-threshold 15 --syn-threshold 25

```

### 3. Capture & Analyze Live Traffic (`--iface`)

**Linux (`AF_PACKET` raw socket, no extra dependencies):**

```bash
sudo python main.py --iface eth0 --backend raw-linux --db live.db --jsonl live.jsonl

```

**Cross-platform (Scapy backend with optional BPF filter):**

```bash
python main.py --iface "Wi-Fi" --backend scapy --bpf "tcp or udp" --db live.db

```

Press `Ctrl+C` (`SIGINT`) to stop live capture cleanly; buffered SQLite and JSONL records flush periodically during capture and on exit.

---

## Querying SQLite Output

Inspect triggered alerts by rule and source IP:

```bash
sqlite3 traffic.db "SELECT rule_id, severity, src_ip, COUNT(*) AS hits FROM alerts GROUP BY rule_id, src_ip ORDER BY hits DESC;"

```

Inspect top TCP/UDP destination ports:

```bash
sqlite3 traffic.db "SELECT protocol, dst_port, COUNT(*) AS packets FROM packets GROUP BY protocol, dst_port ORDER BY packets DESC LIMIT 10;"

```

---

## Author(s)

Rashid Dewewe, Fayrat