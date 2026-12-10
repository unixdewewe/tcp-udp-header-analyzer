import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Tuple

# Legacy PCAP magic numbers
MAGIC_MICRO_LE = 0xA1B2C3D4
MAGIC_MICRO_BE = 0xD4C3B2A1
MAGIC_NANO_LE = 0xA1B23C4D
MAGIC_NANO_BE = 0x4D3CB2A1

# PCAPNG block types and byte-order magic
BLOCK_SHB = 0x0A0D0D0A
BLOCK_IDB = 0x00000001
BLOCK_EPB = 0x00000006
PCAPNG_BOM = 0x1A2B3C4D
PCAPNG_OPT_TSRESOL = 9


@dataclass
class _PcapngInterface:
    link_type: int
    ts_unit_seconds: float  # Seconds per timestamp tick


def _parse_idb_ts_resolution(options_bytes: bytes, endian: str) -> float:
    """
    Parse IDB options for if_tsresol (code 9).
    - MSB == 0: resolution is 10^(-val) seconds (default 6 -> 10^-6s = microseconds).
    - MSB == 1: resolution is 2^(-val) seconds.
    """
    default_unit = 1e-6
    pos = 0
    opt_hdr_fmt = f"{endian}HH"
    while pos + 4 <= len(options_bytes):
        opt_code, opt_len = struct.unpack(opt_hdr_fmt, options_bytes[pos : pos + 4])
        pos += 4
        if opt_code == 0:  # opt_endofopt
            break
        if pos + opt_len > len(options_bytes):
            break
        val_bytes = options_bytes[pos : pos + opt_len]
        if opt_code == PCAPNG_OPT_TSRESOL and opt_len >= 1:
            raw_res = val_bytes[0]
            if raw_res & 0x80:
                exp = raw_res & 0x7F
                return 2.0 ** (-exp)
            return 10.0 ** (-raw_res)
        # Options are padded to 32-bit boundaries
        padded_len = (opt_len + 3) & ~3
        pos += padded_len
    return default_unit


def _iter_legacy_pcap(file_path: Path, first_four: bytes) -> Iterator[Tuple[float, int, bytes]]:
    with file_path.open("rb") as f:
        rest_header = f.read(20)
        global_header = first_four + rest_header
        if len(global_header) < 24:
            raise ValueError("Invalid PCAP file: global header truncated.")

        magic = struct.unpack("<I", global_header[:4])[0]
        if magic in (MAGIC_MICRO_LE, MAGIC_NANO_LE):
            endian = "<"
            nano = magic == MAGIC_NANO_LE
        elif magic in (MAGIC_MICRO_BE, MAGIC_NANO_BE):
            endian = ">"
            nano = magic == MAGIC_NANO_BE
        else:
            raise ValueError(f"Unsupported PCAP magic number: 0x{magic:08x}")

        _, _, _, _, _, _, network = struct.unpack(f"{endian}IHHiIII", global_header)
        if network != 1:
            raise ValueError(f"Unsupported link-layer type {network}; expected Ethernet (1).")

        pkt_header_fmt = f"{endian}IIII"
        while True:
            pkt_header = f.read(16)
            if not pkt_header:
                break
            if len(pkt_header) < 16:
                raise ValueError("Truncated PCAP packet header.")

            ts_sec, ts_subsec, incl_len, orig_len = struct.unpack(pkt_header_fmt, pkt_header)
            frame_data = f.read(incl_len)
            if len(frame_data) < incl_len:
                raise ValueError("Truncated PCAP packet payload.")

            divisor = 1_000_000_000.0 if nano else 1_000_000.0
            timestamp = ts_sec + (ts_subsec / divisor)
            yield timestamp, orig_len, frame_data


def _iter_pcapng(file_path: Path) -> Iterator[Tuple[float, int, bytes]]:
    with file_path.open("rb") as f:
        endian: str | None = None
        interfaces: List[_PcapngInterface] = []

        while True:
            block_prefix = f.read(8)
            if not block_prefix:
                break
            if len(block_prefix) < 8:
                raise ValueError("Truncated PCAPNG block header.")

            # SHB block type (0x0A0D0D0A) is symmetric across endianness
            if endian is None:
                block_type = struct.unpack("<I", block_prefix[:4])[0]
                if block_type != BLOCK_SHB:
                    raise ValueError(f"PCAPNG must start with SHB (0x0A0D0D0A), got 0x{block_type:08x}")
                # Peek next 4 bytes (bytes 8..11) to detect byte-order magic (0x1A2B3C4D)
                bom_probe = f.read(4)
                if len(bom_probe) < 4:
                    raise ValueError("Truncated PCAPNG Section Header Block.")
                if struct.unpack("<I", bom_probe)[0] == PCAPNG_BOM:
                    endian = "<"
                elif struct.unpack(">I", bom_probe)[0] == PCAPNG_BOM:
                    endian = ">"
                else:
                    raise ValueError("Invalid PCAPNG byte-order magic in SHB.")

                block_total_len = struct.unpack(f"{endian}I", block_prefix[4:8])[0]
                if block_total_len < 28:
                    raise ValueError(f"Invalid SHB block length: {block_total_len}")
                # We already read 12 bytes (4 type + 4 len + 4 BOM)
                remaining = f.read(block_total_len - 12)
                if len(remaining) < block_total_len - 12:
                    raise ValueError("Truncated PCAPNG SHB body/trailer.")
                # New section resets interface numbering per PCAPNG spec
                interfaces = []
                continue

            block_type, block_total_len = struct.unpack(f"{endian}II", block_prefix)
            if block_total_len < 12:
                raise ValueError(f"Invalid PCAPNG block length: {block_total_len}")

            body_and_trailer = f.read(block_total_len - 8)
            if len(body_and_trailer) < block_total_len - 8:
                raise ValueError("Truncated PCAPNG block payload.")

            body = body_and_trailer[:-4]

            if block_type == BLOCK_SHB:
                if len(body) < 16:
                    raise ValueError("Truncated subsequent SHB.")
                bom = struct.unpack(f"{endian}I", body[:4])[0]
                if bom != PCAPNG_BOM:
                    raise ValueError("Invalid byte-order magic in subsequent SHB.")
                interfaces = []

            elif block_type == BLOCK_IDB:
                if len(body) < 8:
                    raise ValueError("Truncated PCAPNG Interface Description Block.")
                link_type, _, _ = struct.unpack(f"{endian}HHI", body[:8])
                ts_unit = _parse_idb_ts_resolution(body[8:], endian)
                interfaces.append(_PcapngInterface(link_type=link_type, ts_unit_seconds=ts_unit))

            elif block_type == BLOCK_EPB:
                # EPB body starts with: iface_id (4), ts_high (4), ts_low (4), cap_len (4), orig_len (4) = 20 bytes
                if len(body) < 20:
                    raise ValueError("Truncated PCAPNG Enhanced Packet Block.")
                iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack(
                    f"{endian}IIIII", body[:20]
                )
                if iface_id >= len(interfaces):
                    raise ValueError(f"EPB references unknown Interface ID {iface_id}.")

                iface_info = interfaces[iface_id]
                pkt_data = body[20 : 20 + cap_len]
                if len(pkt_data) < cap_len:
                    raise ValueError("EPB captured packet length exceeds block body.")

                # Timestamp is a 64-bit unsigned counter split into high (upper 32) and low (lower 32)
                ticks = (ts_high << 32) | ts_low
                timestamp = ticks * iface_info.ts_unit_seconds

                if iface_info.link_type == 1:
                    yield timestamp, orig_len, pkt_data


def read_pcap(file_path: Path) -> Iterator[Tuple[float, int, bytes]]:
    """
    Yields (timestamp_seconds, orig_len, raw_frame_bytes) from either a
    legacy .pcap file or a .pcapng capture file.
    """
    with file_path.open("rb") as f:
        first_four = f.read(4)

    if len(first_four) < 4:
        raise ValueError("File is too small to be a valid .pcap or .pcapng capture.")

    if first_four == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(file_path)
    else:
        yield from _iter_legacy_pcap(file_path, first_four)