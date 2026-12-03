"""Create a tiny, explicitly synthetic Ethernet/IPv4/TCP PCAP for parser tests.

This file contains invented packets and is not evidence of real network activity.
"""

from __future__ import annotations

import socket
import struct
from pathlib import Path


OUTPUT = Path(__file__).with_name("SYNTHETIC_analyzer_test.pcap")


def tcp_packet(sequence: int, source_port: int, destination_port: int, flags: int, payload: bytes = b"") -> bytes:
    source_ip = socket.inet_aton("192.0.2.10")
    destination_ip = socket.inet_aton("192.0.2.20")
    ethernet = bytes.fromhex("0200000000200200000000100800")
    tcp = struct.pack(
        "!HHIIBBHHH", source_port, destination_port, sequence, 0,
        (5 << 4), flags, 65535, 0, 0,
    )
    total_length = 20 + len(tcp) + len(payload)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_length, sequence & 0xFFFF,
        0x4000, 64, socket.IPPROTO_TCP, 0, source_ip, destination_ip,
    )
    return ethernet + ip + tcp + payload


def main() -> None:
    packets = [
        tcp_packet(1, 49152, 3001, 0x02),
        tcp_packet(2, 3001, 49152, 0x12),
        tcp_packet(3, 49152, 3001, 0x18,
                   b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    ]
    with OUTPUT.open("wb") as capture:
        capture.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for timestamp, packet in enumerate(packets, start=1):
            capture.write(struct.pack("<IIII", 1_700_000_000 + timestamp, 0, len(packet), len(packet)))
            capture.write(packet)
    print(f"Created synthetic test data: {OUTPUT}")
    print("This file is generated test data, not a real packet capture.")


if __name__ == "__main__":
    main()
