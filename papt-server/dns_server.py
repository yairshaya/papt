"""
PAPT DNS Tunnel Server
======================
Authoritative DNS server for the tunnel.papt.shop zone.
Receives real iodine-style DNS tunneling queries from PAPT clients.
Every encoded query is logged — the client checks the status API to see
if its traffic arrived (NOT_BLOCKED) or was stopped by Prisma (BLOCKED).
"""

import asyncio
import base64
import logging
import re
import socket
import subprocess
import time
from collections import defaultdict, deque
from typing import Optional

log = logging.getLogger("papt.dns")

TUNNEL_DOMAIN = "tunnel.papt.shop"
DNS_PORT = 53

# In-memory event log
_tunnel_events: dict = defaultdict(lambda: deque(maxlen=200))
_dns_query_log: deque = deque(maxlen=1000)


def record_event(session_id: str, event_type: str, data: str, raw_query: str):
    entry = {"ts": time.time(), "type": event_type, "data": data,
             "raw_query": raw_query, "session_id": session_id}
    _tunnel_events[session_id].append(entry)
    _dns_query_log.append(entry)
    log.info("DNS event: session=%s type=%s query=%s", session_id, event_type, raw_query[:60])


def get_events(session_id: Optional[str] = None, since: float = 0.0) -> list:
    if session_id:
        return [e for e in _tunnel_events.get(session_id, []) if e["ts"] > since]
    return [e for e in _dns_query_log if e["ts"] > since]


# ---------------------------------------------------------------------------
# Simple DNS packet builder (no dnslib dependency)
# ---------------------------------------------------------------------------

def _parse_dns_name(data: bytes, offset: int):
    """Parse DNS name from wire format, returns (name, new_offset)."""
    labels = []
    visited = set()
    while offset < len(data):
        if offset in visited:
            break
        visited.add(offset)
        length = data[offset]
        if length == 0:
            offset += 1
            break
        elif (length & 0xC0) == 0xC0:  # pointer
            if offset + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            name, _ = _parse_dns_name(data, ptr)
            labels.extend(name.split('.'))
            offset += 2
            break
        else:
            offset += 1
            labels.append(data[offset:offset + length].decode('ascii', errors='replace'))
            offset += length
    return '.'.join(labels), offset


def _build_dns_response(request_data: bytes, qname: str, server_ip: str) -> bytes:
    """
    Build a minimal DNS response for the given query.
    Returns an A record pointing to server_ip (which acts as the tunnel endpoint).
    """
    if len(request_data) < 12:
        return b""

    tx_id = request_data[:2]
    flags = b"\x81\x80"  # Response, recursion available
    qdcount = request_data[4:6]
    ancount = b"\x00\x01"  # 1 answer
    nscount = b"\x00\x00"
    arcount = b"\x00\x00"

    header = tx_id + flags + qdcount + ancount + nscount + arcount

    # Copy the question section verbatim
    question = request_data[12:]
    # Find end of question (name + 4 bytes for type+class)
    q_end = 12
    while q_end < len(request_data):
        if request_data[q_end] == 0:
            q_end += 5  # null label + type(2) + class(2)
            break
        elif (request_data[q_end] & 0xC0) == 0xC0:
            q_end += 6  # pointer(2) + type(2) + class(2)
            break
        else:
            q_end += request_data[q_end] + 1

    question_section = request_data[12:q_end]

    # Answer: name pointer to question, A record, TTL 0, IP
    try:
        ip_bytes = socket.inet_aton(server_ip)
    except Exception:
        ip_bytes = b"\x7f\x00\x00\x01"  # 127.0.0.1 fallback

    answer = (
        b"\xc0\x0c"          # name pointer to question (offset 12)
        b"\x00\x01"          # type A
        b"\x00\x01"          # class IN
        b"\x00\x00\x00\x00"  # TTL 0 (no caching)
        b"\x00\x04"          # rdlength 4
        + ip_bytes
    )

    return header + question_section + answer


def _handle_query(data: bytes, server_ip: str) -> bytes:
    """Process a DNS query and return a response."""
    try:
        if len(data) < 12:
            return b""

        # Parse query name
        qname, offset = _parse_dns_name(data, 12)
        qname_lower = qname.lower().rstrip(".")

        log.info("DNS query: %s", qname_lower)

        # Check if for our tunnel zone
        if TUNNEL_DOMAIN not in qname_lower:
            log.debug("Ignoring query for non-tunnel domain: %s", qname_lower)
            # Return NXDOMAIN for non-tunnel queries
            tx_id = data[:2]
            flags = b"\x81\x83"  # Response + NXDOMAIN
            return tx_id + flags + data[4:12] + data[12:offset + 4]

        # Extract session ID from the labels
        # Format: {encoded_data}.{session_id}.tunnel.papt.shop
        labels = qname_lower.replace("." + TUNNEL_DOMAIN, "").split(".")
        session_id = labels[-1][:20] if labels else "default"

        # Detect tunneling pattern: base32 in labels
        is_tunnel = any(
            len(l) > 10 and re.match(r'^[a-z2-7]+$', l)
            for l in labels[:-1]
        )

        # Decode any base32 payload
        encoded_parts = [l for l in labels[:-1] if len(l) > 5 and re.match(r'^[a-z2-7]+$', l)]
        decoded = ""
        if encoded_parts:
            combined = "".join(encoded_parts)
            pad = (8 - len(combined) % 8) % 8
            try:
                decoded = base64.b32decode(combined.upper() + "=" * pad).decode("utf-8", errors="replace")[:200]
            except Exception:
                decoded = combined[:80]

        # Record the event
        event_type = "tunnel_data" if decoded else ("tunnel_query" if is_tunnel else "dns_query")
        record_event(session_id, event_type, decoded or qname_lower, qname_lower)

        # Build and return response with our server IP
        response = _build_dns_response(data, qname_lower, server_ip)
        if response:
            log.info("DNS response sent: %d bytes for %s -> %s", len(response), qname_lower, server_ip)
        return response

    except Exception as e:
        log.error("DNS handler exception: %s — query hex: %s", e, data[:20].hex())
        # Return SERVFAIL using raw bytes
        if len(data) >= 2:
            return data[:2] + b"\x81\x82" + data[4:12]
        return b""


class UDPDNSServer(asyncio.DatagramProtocol):
    def __init__(self, server_ip: str):
        self.server_ip = server_ip
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport
        log.info("UDP DNS transport ready")

    def datagram_received(self, data: bytes, addr):
        log.debug("UDP DNS packet from %s:%s (%d bytes)", addr[0], addr[1], len(data))
        response = _handle_query(data, self.server_ip)
        if response and self.transport:
            self.transport.sendto(response, addr)
        elif not response:
            log.warning("DNS handler returned empty response for query from %s", addr[0])

    def error_received(self, exc):
        log.error("UDP DNS error: %s", exc)


def _free_port_53() -> None:
    """Stop systemd-resolved so we can bind port 53."""
    for unit in ["systemd-resolved", "systemd-resolved-monitor.socket",
                 "systemd-resolved-varlink.socket"]:
        try:
            subprocess.run(["systemctl", "stop", unit],
                           capture_output=True, timeout=5)
        except Exception:
            pass


async def start_dns_server(host: str = "0.0.0.0", port: int = DNS_PORT, server_ip: str = ""):
    real_ip = server_ip or _get_public_ip() or "127.0.0.1"
    log.info("DNS server starting — zone: %s, server_ip: %s", TUNNEL_DOMAIN, real_ip)

    _free_port_53()

    loop = asyncio.get_running_loop()
    try:
        transport, protocol = await loop.create_datagram_endpoint(
            lambda: UDPDNSServer(real_ip),
            local_addr=(host, port),
        )
        log.info("DNS tunnel server listening on UDP %s:%s (zone: %s)", host, port, TUNNEL_DOMAIN)
    except PermissionError as e:
        log.error("Cannot bind port 53 (permission denied): %s — try running as root", e)
    except OSError as e:
        log.error("Cannot bind port 53 (OS error %s): %s — is another process using port 53?", e.errno, e)
    except Exception as e:
        log.error("DNS server failed to start: %s", e)


def _get_public_ip() -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None
