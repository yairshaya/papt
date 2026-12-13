"""
PAPT DNS Tunnel Server
======================
Authoritative DNS server for the tunnel.papt.shop zone.
Receives real iodine-style DNS tunneling queries from PAPT clients.
Every encoded query is logged — the client checks the status API to see
if its traffic arrived (NOT_BLOCKED) or was stopped by Prisma (BLOCKED).

Protocol implemented:
  Client encodes data as base32 → splits into 63-char subdomain labels
  Sends DNS TXT/NULL query to: {encoded_chunk}.t.{session_id}.tunnel.papt.shop
  Server decodes, stores, responds with TXT containing command-encoded data
  Client fetches /api/tunnel-events/{session_id} to verify receipt
"""

import asyncio
import base64
import hashlib
import logging
import re
import socket
import struct
import threading
import time
from collections import defaultdict, deque
from typing import Optional

try:
    from dnslib import DNSRecord, DNSHeader, RR, TXT, A, QTYPE, RCODE, dns
    HAS_DNSLIB = True
except ImportError:
    HAS_DNSLIB = False

log = logging.getLogger("papt.dns")

TUNNEL_DOMAIN = "tunnel.papt.shop"
SERVER_IP = "0.0.0.0"  # filled at startup
DNS_PORT = 53

# In-memory event log: session_id → list of events
_tunnel_events: dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
_dns_query_log: deque = deque(maxlen=1000)


def record_event(session_id: str, event_type: str, data: str, raw_query: str):
    entry = {
        "ts": time.time(),
        "type": event_type,
        "data": data,
        "raw_query": raw_query,
        "session_id": session_id,
    }
    _tunnel_events[session_id].append(entry)
    _dns_query_log.append(entry)
    log.info("DNS tunnel event: session=%s type=%s data=%s", session_id, event_type, data[:40])


def get_events(session_id: Optional[str] = None, since: float = 0.0) -> list:
    if session_id:
        return [e for e in _tunnel_events.get(session_id, []) if e["ts"] > since]
    return [e for e in _dns_query_log if e["ts"] > since]


def _decode_b32_label(label: str) -> Optional[bytes]:
    """Decode a base32-encoded DNS label (pad to multiple of 8)."""
    label = label.upper()
    pad = (8 - len(label) % 8) % 8
    try:
        return base64.b32decode(label + "=" * pad)
    except Exception:
        return None


def _handle_query(data: bytes, server_ip: str) -> bytes:
    """Process a DNS query and return a response."""
    if not HAS_DNSLIB:
        return b""
    try:
        request = DNSRecord.parse(data)
        reply = request.reply()

        qname = str(request.q.qname).rstrip(".")
        qtype = QTYPE[request.q.qtype] if request.q.qtype in QTYPE else str(request.q.qtype)

        log.debug("DNS query: %s %s", qtype, qname)

        # Check if this is for our tunnel zone
        if not qname.endswith(TUNNEL_DOMAIN) and TUNNEL_DOMAIN not in qname:
            reply.header.rcode = RCODE.NXDOMAIN
            return reply.pack()

        # Parse the query structure: {encoded}.t.{session_id}.tunnel.papt.shop
        labels = qname.replace("." + TUNNEL_DOMAIN, "").split(".")

        # Detect tunneling pattern: long base32-encoded labels (>10 chars)
        # This is exactly the pattern Prisma DNS Security is trained to detect
        is_tunnel = any(len(l) > 10 and re.match(r'^[a-z2-7]+$', l.lower()) for l in labels)

        # Extract session_id (second-to-last label before tunnel domain)
        session_id = "default"
        if len(labels) >= 2:
            session_id = labels[-1][:20]  # last label is session ID

        # Decode the data payload (all base32-looking labels concatenated)
        encoded_parts = [l for l in labels[:-1] if len(l) > 5 and re.match(r'^[a-z2-7]+$', l)]
        decoded_data = ""
        if encoded_parts:
            combined = "".join(encoded_parts)
            decoded = _decode_b32_label(combined)
            if decoded:
                try:
                    decoded_data = decoded.decode("utf-8", errors="replace")[:200]
                except Exception:
                    decoded_data = decoded.hex()[:100]

        # Record this tunnel event
        event_type = "tunnel_data" if decoded_data else ("tunnel_query" if is_tunnel else "dns_query")
        record_event(session_id, event_type, decoded_data or qname, qname)

        # Respond with a fake C2 "command" encoded as TXT record
        # This simulates a real C2 server responding through DNS
        fake_command = base64.b32encode(b"CMD:noop|SLEEP:30|ID:" + session_id.encode()[:10]).decode().lower()

        if request.q.qtype == QTYPE.TXT:
            reply.add_answer(RR(
                request.q.qname,
                QTYPE.TXT,
                rdata=TXT(fake_command[:255]),
                ttl=0,
            ))
        elif request.q.qtype == QTYPE.A:
            # For A queries, respond with our server IP (not sinkhole)
            reply.add_answer(RR(
                request.q.qname,
                QTYPE.A,
                rdata=A(server_ip if server_ip != "0.0.0.0" else "127.0.0.1"),
                ttl=0,
            ))
        else:
            # NULL / ANY — respond with TXT
            reply.add_answer(RR(
                request.q.qname,
                QTYPE.TXT,
                rdata=TXT(fake_command[:255]),
                ttl=0,
            ))

        return reply.pack()

    except Exception as e:
        log.error("DNS handler error: %s", e)
        try:
            req = DNSRecord.parse(data)
            rep = req.reply()
            rep.header.rcode = RCODE.SERVFAIL
            return rep.pack()
        except Exception:
            return b""


class UDPDNSServer(asyncio.DatagramProtocol):
    def __init__(self, server_ip: str):
        self.server_ip = server_ip

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        response = _handle_query(data, self.server_ip)
        if response:
            self.transport.sendto(response, addr)
        log.debug("UDP DNS from %s:%s", addr[0], addr[1])


def _free_port_53() -> None:
    """
    On Ubuntu, systemd-resolved holds port 53 (127.0.0.53:53).
    With network_mode: host this conflicts. Stop it so we can bind.
    """
    import subprocess
    try:
        subprocess.run(["systemctl", "stop", "systemd-resolved"],
                       capture_output=True, timeout=5)
        log.info("Stopped systemd-resolved to free port 53")
    except Exception:
        pass  # Not Ubuntu or already stopped


async def start_dns_server(host: str = "0.0.0.0", port: int = DNS_PORT, server_ip: str = ""):
    if not HAS_DNSLIB:
        log.warning("dnslib not installed — DNS server disabled")
        return

    _free_port_53()

    real_ip = server_ip or _get_public_ip() or host
    loop = asyncio.get_running_loop()

    # UDP DNS server
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: UDPDNSServer(real_ip),
            local_addr=(host, port),
        )
        log.info("DNS tunnel server listening on UDP %s:%s (zone: %s)", host, port, TUNNEL_DOMAIN)
    except PermissionError:
        log.error("Cannot bind port 53 — run as root or use: sudo setcap 'cap_net_bind_service=+ep' $(which python3)")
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
