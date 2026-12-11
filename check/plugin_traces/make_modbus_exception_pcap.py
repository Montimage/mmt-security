#!/usr/bin/env python3
"""Build the ephemeral Modbus exception-response burst input for rule 239.

The supplied synthetic validation suite has no capture containing Modbus exception responses, so
make check generates this small synthetic Ethernet/IPv4/TCP capture when the
plugin-dependent test is enabled. The capture is deterministic and uses only
TEST-NET addresses. It contains one TCP connection and ten read requests that
each receive a well-formed function-3 exception response (exception code 2,
illegal data address).
"""

import ipaddress
import struct
import sys

CLIENT = "198.51.100.20"
SERVER = "198.51.100.11"
CLIENT_PORT = 40000
SERVER_PORT = 502
CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def tcp_packet(src_ip, dst_ip, sport, dport, seq, ack, flags, payload):
    src = ipaddress.IPv4Address(src_ip).packed
    dst = ipaddress.IPv4Address(dst_ip).packed
    offset_flags = (5 << 12) | flags
    header = struct.pack("!HHIIHHHH", sport, dport, seq, ack, offset_flags, 64240, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(header) + len(payload))
    tcp_sum = checksum(pseudo + header + payload)
    header = struct.pack("!HHIIHHHH", sport, dport, seq, ack, offset_flags, 64240, tcp_sum, 0)
    return header + payload


def ipv4_packet(frame_id, src_ip, dst_ip, tcp_data):
    src = ipaddress.IPv4Address(src_ip).packed
    dst = ipaddress.IPv4Address(dst_ip).packed
    total = 20 + len(tcp_data)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, frame_id, 0, 64, 6, 0, src, dst)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, frame_id, 0, 64, 6, checksum(header), src, dst)
    return header + tcp_data


def ethernet_packet(frame_id, src_ip, dst_ip, sport, dport, seq, ack, flags, payload=b""):
    tcp_data = tcp_packet(src_ip, dst_ip, sport, dport, seq, ack, flags, payload)
    ip_data = ipv4_packet(frame_id, src_ip, dst_ip, tcp_data)
    if ipaddress.IPv4Address(src_ip) == ipaddress.IPv4Address(CLIENT):
        ethernet = SERVER_MAC + CLIENT_MAC + b"\x08\x00"
    else:
        ethernet = CLIENT_MAC + SERVER_MAC + b"\x08\x00"
    return ethernet + ip_data


def request_adu(transaction_id):
    # Read Holding Registers, start address 40000, quantity 1. MBAP length is
    # unit identifier (1) + function/data PDU (5) = 6.
    return struct.pack("!HHHBHHH", transaction_id, 0, 6, 1, 3, 40000, 1)


def exception_adu(transaction_id):
    # Function 3 with the exception bit set, exception code 2 (illegal data
    # address). MBAP length is unit identifier (1) + exception PDU (2) = 3.
    return struct.pack("!HHHBBB", transaction_id, 0, 3, 1, 0x83, 2)


def pcap_record(ts_usec, packet):
    return struct.pack("<IIII", ts_usec // 1000000, ts_usec % 1000000, len(packet), len(packet)) + packet


def build(count=10):
    base = 1796900000000000
    client_seq = 1000
    server_seq = 2000
    frame_id = 1
    records = []

    def add(usec_offset, *args):
        nonlocal frame_id
        records.append(pcap_record(base + usec_offset, ethernet_packet(frame_id, *args)))
        frame_id += 1

    add(0, CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, client_seq, 0, 0x02)  # SYN
    client_seq += 1
    add(1000, SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, server_seq, client_seq, 0x12)  # SYN,ACK
    server_seq += 1
    add(2000, CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, client_seq, server_seq, 0x10)  # ACK

    for i in range(1, count + 1):
        request_at = 10000 + (i - 1) * 50000
        req = request_adu(i)
        add(request_at, CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, client_seq, server_seq, 0x18, req)
        client_seq += len(req)
        resp = exception_adu(i)
        add(request_at + 10000, SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, server_seq, client_seq, 0x18, resp)
        server_seq += len(resp)

    end = 10000 + count * 50000
    add(end, CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, client_seq, server_seq, 0x11)  # FIN,ACK
    client_seq += 1
    add(end + 1000, SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, server_seq, client_seq, 0x11)  # FIN,ACK
    server_seq += 1
    add(end + 2000, CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, client_seq, server_seq, 0x10)  # ACK
    return records


def write(path, count=10):
    out = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    out += b"".join(build(count))
    with open(path, "wb") as fd:
        fd.write(out)


if __name__ == "__main__":
    write(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 10)
