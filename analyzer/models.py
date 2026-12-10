from dataclasses import dataclass, asdict
from typing import Dict, List, Optional


@dataclass
class ParsedPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str  # "TCP" or "UDP"
    src_port: int
    dst_port: int
    ip_header_len: int
    transport_header_len: int
    payload_len: int
    # TCP-specific fields
    seq_num: Optional[int] = None
    ack_num: Optional[int] = None
    window_size: Optional[int] = None
    tcp_flags: Optional[Dict[str, bool]] = None
    tcp_flags_str: Optional[str] = None
    # UDP-specific fields
    udp_declared_len: Optional[int] = None
    checksum: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Alert:
    timestamp: float
    rule_id: str
    severity: str
    title: str
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: Optional[int]
    dst_port: Optional[int]
    details: str

    def to_dict(self) -> dict:
        return asdict(self)