"""Run as root with Python 3.12+, iproute2 and the built Linux demo as argv[1]."""

from dataclasses import dataclass
from enum import Enum, auto
import multiprocessing
import os
from pathlib import Path
import selectors
import socket
import struct
import subprocess
import sys


DNS = "203.0.113.53"
QUESTION = b"\x07example\x03com\0\0\x01\0\x01"
LINKS = (("pathA", "peerA", "192.0.2"), ("pathB", "peerB", "198.51.100"))


class Ready(Enum):
    NAMESPACE = auto()
    LINKS = auto()
    DNS = auto()


@dataclass(frozen=True)
class CapturedQuery:
    txid: int
    protocol: str
    interface: str


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def dns_answer(query):
    if query[12:] != QUESTION:
        raise ValueError("unexpected DNS question")
    header = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
    record = struct.pack("!HHHIH4s", 0xC00C, 1, 1, 30, 4, socket.inet_aton("192.0.2.123"))
    return header + QUESTION + record


def observe(capture, reports):
    # AF_PACKET/SOCK_DGRAM starts at the IP header; addr[0] is the actual ingress device.
    packet, addr = capture.recvfrom(65535)
    if addr[2] == socket.PACKET_OUTGOING or packet[16:20] != socket.inet_aton(DNS):
        return
    offset = (packet[0] & 15) * 4
    if packet[offset + 2:offset + 4] != b"\x00\x35":
        return
    if packet[9] == socket.IPPROTO_TCP:
        start = offset + (packet[offset + 12] >> 4) * 4 + 2  # TCP header and DNS length
        protocol = "TCP"
    elif packet[9] == socket.IPPROTO_UDP:
        start = offset + 8
        protocol = "UDP"
    else:
        return
    if packet[start + 12:] == QUESTION:
        txid = int.from_bytes(packet[start:start + 2], "big")
        reports.send(CapturedQuery(txid, protocol, addr[0]))


def peer(reports):
    os.unshare(os.CLONE_NEWNET)
    reports.send(Ready.NAMESPACE)
    if reports.recv() is not Ready.LINKS:
        raise RuntimeError("expected client to place both veth peers")
    ip("link", "set", "lo", "up")
    ip("addr", "add", DNS + "/32", "dev", "lo")
    for _, name, subnet in LINKS:
        ip("addr", "add", subnet + ".2/30", "dev", name)
        ip("link", "set", name, "up")

    with socket.socket(type=socket.SOCK_STREAM) as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp, \
            socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800)) as capture, \
            selectors.DefaultSelector() as selector:
        tcp.bind((DNS, 53))
        tcp.listen()
        udp.bind((DNS, 53))
        for sock in (tcp, udp, capture):
            selector.register(sock, selectors.EVENT_READ)
        reports.send(Ready.DNS)
        while True:
            for key, _ in selector.select():
                if key.fileobj is capture:
                    observe(capture, reports)
                elif key.fileobj is udp:
                    query, src = udp.recvfrom(512)
                    udp.sendto(dns_answer(query), src)
                else:
                    conn, _ = tcp.accept()
                    with conn, conn.makefile("rb") as stream:
                        conn.settimeout(5)
                        length = int.from_bytes(stream.read(2), "big")
                        answer = dns_answer(stream.read(length))
                        conn.sendall(struct.pack("!H", len(answer)) + answer)


def receive(reports):
    if not reports.poll(5):
        raise TimeoutError("no report from the DNS peer")
    return reports.recv()


def run_case(binary, reports, label, expected, *args):
    print(f"\n{label}", flush=True)
    with subprocess.Popen([binary, "--dns", DNS, *args]) as client:
        try:
            status = client.wait(timeout=10)
        except subprocess.TimeoutExpired:
            client.kill()  # Popen.__exit__ reaps the child before leaving this case.
            raise
        if status != 0:
            raise RuntimeError("client failed")
        arrivals = {}
        while "TCP" not in arrivals or "UDP" not in arrivals:
            query = receive(reports)
            if not isinstance(query, CapturedQuery):
                raise RuntimeError(f"expected a captured query, got {query!r}")
            if query.txid == (client.pid & 0xFFFF):
                arrivals[query.protocol] = query.interface
        print(f"captured TCP={arrivals['TCP']} UDP={arrivals['UDP']}", flush=True)
        if arrivals != {"TCP": expected, "UDP": expected}:
            raise RuntimeError(f"expected both DNS queries on {expected}")


def main(binary):
    # All links, rules, routes and sysctls below belong to disposable namespaces.
    os.unshare(os.CLONE_NEWNET)
    ctx = multiprocessing.get_context("fork")
    reports, child = ctx.Pipe()
    server = ctx.Process(target=peer, args=(child,))
    server.start()
    child.close()
    try:
        if receive(reports) is not Ready.NAMESPACE:
            raise RuntimeError("peer did not initialize its namespace")
        ip("link", "set", "lo", "up")
        for name, other, subnet in LINKS:
            ip("link", "add", name, "type", "veth", "peer", "name", other, "netns", str(server.pid))
            ip("addr", "add", subnet + ".1/30", "dev", name)
            ip("link", "set", name, "up")
        reports.send(Ready.LINKS)
        if receive(reports) is not Ready.DNS:
            raise RuntimeError("peer did not initialize its sockets")
        # Allow replies from the same DNS address to arrive on either link.
        Path("/proc/sys/net/ipv4/conf/all/rp_filter").write_text("2\n")
        for metric, (name, _, subnet) in enumerate(LINKS, start=1):
            ip("route", "add", DNS + "/32", "via", subnet + ".2", "dev", name, "metric", str(metric))
        ip("route", "add", "table", "100", DNS + "/32", "via", "198.51.100.2", "dev", "pathB")

        run_case(binary, reports, "default", "peerA")
        run_case(binary, reports, "mark before installing the rule", "peerA", "--mark", "0x42")
        ip("rule", "add", "pref", "100", "fwmark", "0x42", "lookup", "100")
        run_case(binary, reports, "mark only", "peerB", "--mark", "0x42")
        run_case(binary, reports, "device only", "peerB", "--device", "pathB")
        run_case(binary, reports, "mark and device", "peerB", "--mark", "0x42", "--device", "pathB")
        run_case(binary, reports, "default again", "peerA")
    finally:
        server.terminate()
        server.join()
        reports.close()


if __name__ == "__main__":
    main(sys.argv[1])
