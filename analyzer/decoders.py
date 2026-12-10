import socket
import struct
from typing import List, Optional, Tuple
from analyzer.models import Alert, ParsedPacket

ETH_HEADER_LEN = 14
ETH_TYPE_IPV4 = 0x0800
ETH_TYPE_VLAN = 0x8100

PROTO_TCP = 6
PROTO_UDP = 17

TCP_FLAG_MASKS = [
    ("FIN", 0x01),
    ("SYN", 0x02),
    ("RST", 0x04),
    ("PSH", 0x08),
    ("ACK", 0x10),
    ("URG", 0x20),
    ("ECE", 0x40),
    ("CWR", 0x80),
]


def parse_tcp_flags(flag_byte: int) -> Tuple[dict, str]:
    flags = {name: bool(flag_byte & mask) for name, mask in TCP_FLAG_MASKS}
    active = [name for name, is_set in flags.items() if is_set]
    return flags, "|".join(active) if active else "NONE"


def decode_ethernet_ipv4(
    timestamp: float, frame: bytes
) -> Tuple[Optional[ParsedPacket], List[Alert]]:
    """
    Unpacks Ethernet -> IPv4 -> TCP/UDP headers.
    Returns (ParsedPacket or None, list of header-level Alerts).
    """
    alerts: List[Alert] = []

    if len(frame) < ETH_HEADER_LEN:
        return None, alerts

    eth_type = struct.unpack("!H", frame[12:14])[0]
    offset = ETH_HEADER_LEN

    # Handle single 802.1Q VLAN tag if present
    if eth_type == ETH_TYPE_VLAN:
        if len(frame) < ETH_HEADER_LEN + 4:
            return None, alerts
        eth_type = struct.unpack("!H", frame[16:18])[0]
        offset += 4

    if eth_type != ETH_TYPE_IPV4:
        return None, alerts

    ip_bytes = frame[offset:]
    if len(ip_bytes) < 20:
        alerts.append(
            Alert(
                timestamp=timestamp,
                rule_id="HDR-IP-001",
                severity="MEDIUM",
                title="Truncated IPv4 Header",
                src_ip="0.0.0.0",
                dst_ip="0.0.0.0",
                protocol="IPv4",
                src_port=None,
                dst_port=None,
                details=f"IPv4 buffer length {len(ip_bytes)} is less than minimum 20 bytes.",
            )
        )
        return None, alerts

    ver_ihl, _, total_len, _, _, _, proto, _, src_raw, dst_raw = struct.unpack(
        "!BBHHHBBH4s4s", ip_bytes[:20]
    )
    version = ver_ihl >> 4
    ihl = ver_ihl & 0x0F
    ip_hdr_len = ihl * 4

    src_ip = socket.inet_ntoa(src_raw)
    dst_ip = socket.inet_ntoa(dst_raw)

    if version != 4 or ip_hdr_len < 20 or len(ip_bytes) < ip_hdr_len:
        alerts.append(
            Alert(
                timestamp=timestamp,
                rule_id="HDR-IP-002",
                severity="HIGH",
                title="Malformed IPv4 Header Length",
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol="IPv4",
                src_port=None,
                dst_port=None,
                details=f"Version={version}, IHL={ihl} ({ip_hdr_len}B), captured={len(ip_bytes)}B.",
            )
        )
        return None, alerts

    # Respect IPv4 total_len when frame contains Ethernet padding
    effective_ip_len = min(len(ip_bytes), total_len) if total_len >= ip_hdr_len else len(ip_bytes)
    transport_bytes = ip_bytes[ip_hdr_len:effective_ip_len]

    if proto == PROTO_TCP:
        return _decode_tcp(timestamp, src_ip, dst_ip, ip_hdr_len, transport_bytes, alerts)
    if proto == PROTO_UDP:
        return _decode_udp(timestamp, src_ip, dst_ip, ip_hdr_len, transport_bytes, alerts)

    return None, alerts


def _decode_tcp(
    timestamp: float,
    src_ip: str,
    dst_ip: str,
    ip_hdr_len: int,
    tcp_bytes: bytes,
    alerts: List[Alert],
) -> Tuple[Optional[ParsedPacket], List[Alert]]:
    if len(tcp_bytes) < 20:
        alerts.append(
            Alert(
                timestamp=timestamp,
                rule_id="HDR-TCP-001",
                severity="HIGH",
                title="Truncated TCP Header",
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol="TCP",
                src_port=None,
                dst_port=None,
                details=f"TCP segment length {len(tcp_bytes)}B is under minimum 20B.",
            )
        )
        return None, alerts

    src_port, dst_port, seq_num, ack_num, offset_res, flag_byte, window_size, checksum, _ = (
        struct.unpack("!HHIIBBHHH", tcp_bytes[:20])
    )
    data_offset_words = offset_res >> 4
    tcp_hdr_len = data_offset_words * 4
    flags, flags_str = parse_tcp_flags(flag_byte)

    if tcp_hdr_len < 20 or tcp_hdr_len > len(tcp_bytes):
        alerts.append(
            Alert(
                timestamp=timestamp,
                rule_id="HDR-TCP-002",
                severity="HIGH",
                title="Invalid TCP Data Offset",
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol="TCP",
                src_port=src_port,
                dst_port=dst_port,
                details=f"Data offset={data_offset_words} ({tcp_hdr_len}B) vs segment={len(tcp_bytes)}B.",
            )
        )
        return None, alerts

    payload_len = len(tcp_bytes) - tcp_hdr_len
    pkt = ParsedPacket(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol="TCP",
        src_port=src_port,
        dst_port=dst_port,
        ip_header_len=ip_hdr_len,
        transport_header_len=tcp_hdr_len,
        payload_len=payload_len,
        seq_num=seq_num,
        ack_num=ack_num,
        window_size=window_size,
        tcp_flags=flags,
        tcp_flags_str=flags_str,
        checksum=checksum,
    )
    return pkt, alerts


def _decode_udp(
    timestamp: float,
    src_ip: str,
    dst_ip: str,
    ip_hdr_len: int,
    udp_bytes: bytes,
    alerts: List[Alert],
) -> Tuple[Optional[ParsedPacket], List[Alert]]:
    if len(udp_bytes) < 8:
        alerts.append(
            Alert(
                timestamp=timestamp,
                rule_id="HDR-UDP-001",
                severity="HIGH",
                title="Truncated UDP Header",
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol="UDP",
                src_port=None,
                dst_port=None,
                details=f"UDP datagram length {len(udp_bytes)}B is under minimum 8B.",
            )
        )
        return None, alerts

    src_port, dst_port, udp_len, checksum = struct.unpack("!HHHH", udp_bytes[:8])

    if udp_len < 8 or udp_len != len(udp_bytes):
        alerts.append(
            Alert(
                timestamp=timestamp,
                rule_id="HDR-UDP-002",
                severity="MEDIUM",
                title="UDP Length Mismatch",
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol="UDP",
                src_port=src_port,
                dst_port=dst_port,
                details=f"UDP header length={udp_len}B, actual captured datagram={len(udp_bytes)}B.",
            )
        )

    payload_len = max(0, len(udp_bytes) - 8)
    pkt = ParsedPacket(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol="UDP",
        src_port=src_port,
        dst_port=dst_port,
        ip_header_len=ip_hdr_len,
        transport_header_len=8,
        payload_len=payload_len,
        udp_declared_len=udp_len,
        checksum=checksum,
    )
    return pkt, alerts