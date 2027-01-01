#!/usr/bin/env python3
"""
Meghdoot Packet Capture Analyzer  (avi_pcap_analyzer.py, v8)

Analyses packet captures (Avi SE captures, WAF, ESXi pktcap-uw, tcpdump,
Wireshark) and points to the IP address, the device or the network path that
is causing a connection problem.

END-TO-END TRACE (source-side capture + destination-side capture)
  Give a capture taken at the source and one taken at the destination (plus,
  optionally, captures in between such as an Avi SE or a WAF, in path order).
  For every connection it does what you would do by hand in Wireshark:
  matches the connection in both captures (by sequence number, which survives
  NAT, by dynamic port, and by time), measures the clock difference between
  the captures, and follows every packet from one side to the other. It then
  says WHERE and WHY each connection failed, with the packets that show it:
    - SYN left the source but never reached the destination (dropped on the way)
    - destination answered (SYN-ACK) but the reply never reached the source
      (return path / asymmetric routing / stateful firewall)
    - RST received by the source that the destination never sent
      (injected by a firewall / IPS / load balancer; TTL compared)
    - destination refused (RST) or never answered the SYN
    - data lost on the way, MTU problems (large packets lost, small ones fine)
    - slow server versus slow network
    - through a proxy / load balancer (Avi SNAT): the client connection and
      the backend connection are linked by time and judged together
  It also notices packets that a capture simply missed (the other side
  acknowledged them), so capture drops are not reported as network loss.

  python3 avi_pcap_analyzer.py            (asks for the source and destination captures, IPs and port)
  python3 avi_pcap_analyzer.py --source src.pcap --dest dst.pcap --src 10.1.1.5 --dst 10.20.3.21 --port 8443
  python3 avi_pcap_analyzer.py --source client.pcap --middle avi_se.pcap --dest backend.pcap \
          --src 10.1.1.5 --dst 10.189.44.251,10.20.3.21 --port 443,8443

ANALYSIS OF ONE OR MORE CAPTURES (no trace)

It asks for (or takes on the command line):
  - source IP(s)        e.g. the client, or the SE / WAF IP
  - destination IP(s)   e.g. the VIP or the backend server
  - destination port(s) optional
Subnets (10.20.3.0/24) and lists (a,b,c) are accepted. Leave everything blank
to analyse every connection in the captures.

For every TCP connection, in each direction, it looks for:
  - connection attempts not answered (SYN without SYN-ACK)
  - connections refused (SYN answered by RST)
  - connections reset in the middle, and by whom
  - retransmissions, duplicate ACKs, and data missing at the capture point
  - zero receive window (receiving host or application too slow)
  - TLS handshake failures (fatal alerts such as unknown_ca, handshake_failure)
  - HTTP error responses (5xx, 4xx) on unencrypted traffic
  - slow handshakes
It also reads each conversation from start to end, as you do in Wireshark with
Conversation Filter > TCP, and reports:
  - Client Hello sent but no Server Hello (and who then closed, after how long)
  - Client Hello never acknowledged (MTU / firewall on the path)
  - server closing, or client leaving, in the middle of the TLS handshake
  - TLS handshake not finished by the server or by the client after Server Hello
  - a request that was never answered
  - only one side closing (FIN without a FIN from the other side: FIN_WAIT)
  - how many connections reached each stage, from SYN to the last FIN
  - latency split into network to the server, network to the client, and the
    server's own reply time (HTTP, TLS and plain TCP protocols), graded ELEVATED /
    HIGH / SEVERE against typical targets for payment and core banking traffic
  - the network slowing down in the middle of a connection
Latency limits (ms)          elevated   high   severe
  network, private IPs             10     50      150
  network, internet users         100    200      500
  server reply                    150    300     1000
  server TLS setup                100    300     1000
The problem conversations are printed packet by packet, with the silent gaps
marked. --flow 10.1.1.5:51234 prints any connection you choose.
It also reports ICMP errors (unreachable, fragmentation needed / MTU,
TTL exceeded) about the traffic you asked for.

When the same connection appears in two captures (for example an SE capture
and an ESXi vmnic capture of the same leg), it reports data seen in one
capture but missing in the other, i.e. packets lost between the two points.

Every finding and every connection comes with a Wireshark display filter, to
paste into Wireshark and jump straight to the packets.

If tshark (Wireshark command line) is installed, it is used automatically to:
  - cross-check: Wireshark's own TCP analysis of the same traffic is shown
    next to this tool's counts (retransmissions, duplicate ACKs, zero window,
    previous segment not captured, resets, TLS alerts, HTTP errors)
  - open capture formats the built-in reader does not know (converted first)
Use --no-tshark to skip it, or --tshark /path/to/tshark to choose one.

DECRYPTION (optional, needs tshark 3.0 or later)
  --keys FILE takes the TLS SESSION key file of an Avi capture ("Capture Session
  Key") and shows the HTTP requests and status codes (200, 503 ...) inside TLS.
  A key file inside the Avi tar is used automatically. Never use the private key
  of a certificate: the script refuses it. URL parameters, headers, cookies and
  bodies are never written to the report.

Reads .pcap, .pcapng and .cap files, gzip files (.gz) and tar archives (.tar,
.tar.gz, .tgz, e.g. an Avi capture download). Handles Ethernet, VLAN tags,
Linux cooked capture, raw IP, and Geneve / VXLAN (NSX overlay) encapsulation.

- Python 3.6+ standard library only. tshark is optional; no pip install.
- Read-only: never changes the capture files.

Usage (analysis only):
  python3 avi_pcap_analyzer.py /path/to/pcap_folder
  python3 avi_pcap_analyzer.py vs.pcap waf.pcapng --src 10.1.1.5 --dst 10.189.44.251 --port 443
  python3 avi_pcap_analyzer.py captures/ --dst 10.20.3.21 --no-prompt

Output: the summary on screen, plus a folder pcap_report_<timestamp>/ with
  report.txt        the same summary
  connections.csv   one row per TCP connection (with a Wireshark filter)
  ip_summary.csv    one row per IP address with its problem counters
  stages.csv        which stages each connection reached, from SYN to FIN
  summary.json      the summary, as data for the web page
  latency.csv       network and server reply times per client and server
  http_requests.csv    decrypted HTTP requests (when session keys are used)
  wireshark_check.csv  tshark's counts per direction (when tshark is used)
  trace_connections.csv  (trace) every connection: how it was matched, outcome
  trace_packets.csv      (trace) every packet of the problem connections, with
                         its time at both capture points and what happened to it
"""

import argparse
import atexit
import bisect
import csv
import datetime
import gzip
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from collections import Counter, defaultdict

VERSION = "8"
TOOL_NAME = "Meghdoot Packet Capture Analyzer"
MASK32 = 0xFFFFFFFF
SEEN_CAP_PER_DIR = 50000          # segments remembered per direction for retransmission detection
XCAP_GLOBAL = 3000000             # segments remembered in total for cross-capture comparison
CAPTURE_END_GRACE = 3.0           # seconds: a SYN this close to the end of a capture may simply be unanswered yet
# Latency limits in ms: (elevated, high, severe). Typical targets for payment / core banking traffic; there is
# no official per-hop figure, so change them here if the bank has its own.
NET_INTERNAL = (10.0, 50.0, 150.0)    # private IPs: under 10 within a city, about 25 Mumbai - Hyderabad
NET_INTERNET = (100.0, 200.0, 500.0)  # public IPs: mobile and internet users
REPLY = (150.0, 300.0, 1000.0)        # server's own time to answer, network excluded
HELLO = (100.0, 300.0, 1000.0)        # server's own time to answer a Client Hello
LEVELS = ("normal", "ELEVATED", "HIGH", "SEVERE")
DISTANCE = " Usual between two cities (for example to the DR site), not within one site."
RT_SLOT_S = 2.0                       # the round trip is followed in periods of this many seconds
RT_MIN_SAMPLES = 3
DELAYED_ACK = ((35, 60), (95, 105), (180, 260))      # usual delayed-ACK timers in ms
HALF_CLOSE_S = 5.0                # the other side should answer a FIN with its own FIN within this
NO_REPLY_S = 1.0                  # a request waiting at least this long when the connection closes: not answered
SMALL_RECORD = 45                 # TLS records up to this size are control messages, not requests
TICKET_MAX = 700                  # first short TLS 1.3 answer up to this size may be session tickets
FLOW_HEAD, FLOW_TAIL = 16, 12     # packets shown at the start / end of a long conversation
PK_CAP_PER_CONN = 20000           # packets kept per connection for end-to-end tracing
PK_CAP_TOTAL = 6000000            # packets kept per capture point for end-to-end tracing

CAPTURE_EXT = (".pcap", ".pcapng", ".cap", ".dmp", ".trc", ".gz", ".tgz", ".tar")
HTTP_METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI", b"PATC", b"CONN")
METHOD_FIRST = set(m[0] for m in HTTP_METHODS)

TLS_ALERTS = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
    40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
    44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
    47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied", 50: "decode_error",
    51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
    86: "inappropriate_fallback", 90: "user_canceled", 109: "missing_extension",
    110: "unsupported_extension", 112: "unrecognized_name", 116: "certificate_required",
    120: "no_application_protocol",
}
TLS_HINTS = {
    "unknown_ca": "it does not trust the CA that signed the other side's certificate",
    "bad_certificate": "it rejected the other side's certificate",
    "certificate_unknown": "it could not validate the other side's certificate",
    "unsupported_certificate": "it does not support the other side's certificate type",
    "certificate_expired": "the other side's certificate has expired",
    "certificate_revoked": "the other side's certificate is revoked",
    "certificate_required": "it requires a client certificate that was not sent",
    "handshake_failure": "no TLS version / cipher / settings in common with the other side",
    "insufficient_security": "the other side's ciphers are too weak for its policy",
    "protocol_version": "the TLS version offered is not allowed",
    "unrecognized_name": "it does not recognise the SNI host name requested",
    "decrypt_error": "a handshake signature or key check failed",
    "internal_error": "it hit an internal error during the handshake",
    "access_denied": "access was denied after the handshake",
    "no_application_protocol": "no common ALPN protocol (for example h2 / http/1.1)",
}
ICMP4_TEXT = {
    (3, 0): "network unreachable", (3, 1): "host unreachable", (3, 2): "protocol unreachable",
    (3, 3): "port unreachable", (3, 4): "fragmentation needed (MTU too small)",
    (3, 5): "source route failed", (3, 6): "destination network unknown",
    (3, 7): "destination host unknown", (3, 9): "network administratively prohibited",
    (3, 10): "host administratively prohibited", (3, 13): "communication administratively prohibited",
    (11, 0): "TTL exceeded in transit", (11, 1): "fragment reassembly time exceeded",
}
ICMP6_TEXT = {
    (1, 0): "no route to destination", (1, 1): "communication administratively prohibited",
    (1, 3): "address unreachable", (1, 4): "port unreachable", (2, 0): "packet too big (MTU too small)",
    (3, 0): "hop limit exceeded in transit",
}


# ============================================================ capture readers
class CaptureError(Exception):
    pass


def read_exact(f, n):
    data = f.read(n)
    return data if data is not None else b""


def pcap_packets(f, magic):
    """Classic libpcap. Yields (timestamp, linktype, frame bytes)."""
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    else:
        e = ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    hdr = read_exact(f, 20)
    if len(hdr) < 20:
        raise CaptureError("pcap header is truncated")
    linktype = struct.unpack(e + "I", hdr[16:20])[0] & 0x0FFFFFFF
    rec = struct.Struct(e + "IIII")
    div = 1e9 if nano else 1e6
    while True:
        h = read_exact(f, 16)
        if len(h) < 16:
            return
        ts_s, ts_f, incl, _orig = rec.unpack(h)
        if incl > 262144 * 4:
            raise CaptureError("corrupt packet record (length %d)" % incl)
        data = read_exact(f, incl)
        if len(data) < incl:
            return
        yield ts_s + ts_f / div, linktype, data


def pcapng_packets(f, first4):
    """pcapng. Yields (timestamp, linktype, frame bytes)."""
    e = "<"
    interfaces = []
    pending = first4
    while True:
        if pending is not None:
            head = pending + read_exact(f, 4)
            pending = None
        else:
            head = read_exact(f, 8)
        if len(head) < 8:
            return
        if head[:4] == b"\x0a\x0d\x0d\x0a":               # Section Header Block
            bom = read_exact(f, 4)
            if bom == b"\x4d\x3c\x2b\x1a":
                e = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                e = ">"
            else:
                raise CaptureError("pcapng section header has an unknown byte order")
            blen = struct.unpack(e + "I", head[4:8])[0]
            if blen < 28:
                raise CaptureError("corrupt pcapng section header")
            read_exact(f, blen - 12)
            interfaces = []
            continue
        btype, blen = struct.unpack(e + "II", head)
        if blen < 12 or blen > 64 * 1024 * 1024:
            raise CaptureError("corrupt pcapng block (length %d)" % blen)
        body = read_exact(f, blen - 8)
        if len(body) < blen - 8:
            return
        if btype == 1:                                     # Interface Description Block
            linktype = struct.unpack(e + "H", body[0:2])[0]
            res = 1e-6
            opts, p = body[8:-4], 0
            while p + 4 <= len(opts):
                code, olen = struct.unpack(e + "HH", opts[p:p + 4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:                 # if_tsresol
                    v = opts[p + 4]
                    res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                p += 4 + olen + ((4 - olen % 4) % 4)
            interfaces.append((linktype, res))
        elif btype == 6:                                   # Enhanced Packet Block
            iface, tsh, tsl, cap, _orig = struct.unpack(e + "IIIII", body[:20])
            lt, res = interfaces[iface] if iface < len(interfaces) else (1, 1e-6)
            yield ((tsh << 32) | tsl) * res, lt, body[20:20 + cap]
        elif btype == 3:                                   # Simple Packet Block
            orig = struct.unpack(e + "I", body[:4])[0]
            lt = interfaces[0][0] if interfaces else 1
            yield 0.0, lt, body[4:4 + min(orig, len(body) - 8)]
        elif btype == 2:                                   # obsolete Packet Block
            iface, _drops, tsh, tsl, cap, _orig = struct.unpack(e + "HHIIII", body[:20])
            lt, res = interfaces[iface] if iface < len(interfaces) else (1, 1e-6)
            yield ((tsh << 32) | tsl) * res, lt, body[20:20 + cap]


def packets_from_stream(f):
    magic = read_exact(f, 4)
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return pcap_packets(f, magic)
    if magic == b"\x0a\x0d\x0d\x0a":
        return pcapng_packets(f, magic)
    raise CaptureError("not a pcap or pcapng file")


def looks_like_capture(name):
    low = name.lower()
    return low.endswith(CAPTURE_EXT) or ".pcap" in low or low.endswith(".cap.gz")


def capture_sources(paths):
    """Yields (display name, open stream, origin) for every capture under the given paths.
    origin is ("file", path) or ("tar", archive path, member name)."""
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs.sort()
                for n in sorted(names):
                    if looks_like_capture(n) and not n.startswith("."):
                        files.append(os.path.join(root, n))
        elif os.path.isfile(p):
            files.append(p)
        else:
            print("  WARNING: %s not found, skipped" % p)
    for path in files:
        try:
            if tarfile.is_tarfile(path):
                with tarfile.open(path) as tar:
                    for m in tar:
                        if m.isfile() and looks_like_capture(m.name) and not os.path.basename(m.name).startswith("."):
                            fobj = tar.extractfile(m)
                            name = "%s!%s" % (path, m.name)
                            if m.name.lower().endswith(".gz"):
                                fobj = gzip.GzipFile(fileobj=fobj)
                            yield name, fobj, ("tar", path, m.name)
                continue
            with open(path, "rb") as raw:
                gz = raw.read(2) == b"\x1f\x8b"
            if gz:
                with gzip.open(path, "rb") as f:
                    yield path, f, ("file", path)
            else:
                with open(path, "rb", buffering=1024 * 1024) as f:
                    yield path, f, ("file", path)
        except (OSError, tarfile.TarError, EOFError) as e:
            print("  WARNING: cannot read %s: %s" % (path, e))


# ============================================================ packet decoding
def link_offset(lt, data):
    """Returns (ethertype, offset of the network header) or None."""
    n = len(data)
    if lt == 1:                                            # Ethernet
        return ether_offset(data, 0)
    if lt == 113:                                          # Linux cooked (SLL)
        if n < 16:
            return None
        return vlan_walk(data, (data[14] << 8) | data[15], 16)
    if lt == 276:                                          # Linux cooked v2 (SLL2)
        if n < 20:
            return None
        return vlan_walk(data, (data[0] << 8) | data[1], 20)
    if lt in (101, 12, 14):                                # raw IP
        if n < 1:
            return None
        return (0x0800 if data[0] >> 4 == 4 else 0x86DD), 0
    if lt == 228:
        return 0x0800, 0
    if lt == 229:
        return 0x86DD, 0
    if lt in (0, 108):                                     # BSD loopback / OpenBSD loop
        if n < 4:
            return None
        fam = struct.unpack("<I" if lt == 0 else ">I", data[:4])[0]
        if lt == 0 and fam > 0xFFFF:
            fam = struct.unpack(">I", data[:4])[0]
        if fam == 2:
            return 0x0800, 4
        if fam in (10, 24, 28, 30):
            return 0x86DD, 4
        return None
    return None


def ether_offset(data, off):
    if len(data) < off + 14:
        return None
    return vlan_walk(data, (data[off + 12] << 8) | data[off + 13], off + 14)


def vlan_walk(data, etype, off):
    while etype in (0x8100, 0x88A8, 0x9100) and len(data) >= off + 4:
        etype = (data[off + 2] << 8) | data[off + 3]
        off += 4
    return etype, off


def ip_header(data, etype, off):
    """Returns (proto, src bytes, dst bytes, L4 offset, L4 true length, ip id, ttl) or None."""
    if etype == 0x0800:
        if len(data) < off + 20:
            return None
        vihl = data[off]
        ihl = (vihl & 0x0F) * 4
        if vihl >> 4 != 4 or ihl < 20:
            return None
        if ((data[off + 6] << 8) | data[off + 7]) & 0x1FFF:
            return None                                    # not the first fragment
        total = (data[off + 2] << 8) | data[off + 3]
        l4len = total - ihl if total >= ihl + 1 else len(data) - off - ihl   # 0 total length: TSO capture
        ipid = (data[off + 4] << 8) | data[off + 5]
        return data[off + 9], data[off + 12:off + 16], data[off + 16:off + 20], off + ihl, l4len, ipid, data[off + 8]
    if etype == 0x86DD:
        if len(data) < off + 40:
            return None
        plen = (data[off + 4] << 8) | data[off + 5]
        nxt = data[off + 6]
        hlim = data[off + 7]
        src, dst = data[off + 8:off + 24], data[off + 24:off + 40]
        p = off + 40
        l4len = plen if plen else len(data) - p
        while nxt in (0, 43, 44, 60):
            if len(data) < p + 8:
                return None
            if nxt == 44:
                if ((data[p + 2] << 8) | data[p + 3]) & 0xFFF8:
                    return None
                hlen = 8
            else:
                hlen = (data[p + 1] + 1) * 8
            nxt = data[p]
            p += hlen
            l4len -= hlen
        return nxt, src, dst, p, l4len, None, hlim
    return None


def parse_sni(h):
    """Server name from a TLS ClientHello (best effort)."""
    try:
        p = 5 + 4 + 2 + 32
        p += 1 + h[p]
        p += 2 + ((h[p] << 8) | h[p + 1])
        p += 1 + h[p]
        end = min(len(h), p + 2 + ((h[p] << 8) | h[p + 1]))
        p += 2
        while p + 4 <= end:
            et, el = (h[p] << 8) | h[p + 1], (h[p + 2] << 8) | h[p + 3]
            p += 4
            if et == 0:
                nl = (h[p + 3] << 8) | h[p + 4]
                return h[p + 5:p + 5 + nl].decode("ascii", "replace")
            p += el
    except IndexError:
        pass
    return None


# ================================================================== filter
def parse_nets(text):
    nets = []
    for part in text.replace(";", ",").replace(" ", ",").split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def parse_ports(text):
    ports = set()
    for part in text.replace(";", ",").replace(" ", ",").split(","):
        part = part.strip()
        if part:
            v = int(part)
            if not 0 < v < 65536:
                raise ValueError(part)
            ports.add(v)
    return ports


class Filter(object):
    def __init__(self, src, dst, ports):
        self.src, self.dst, self.ports = src, dst, ports
        self._cs, self._cd = {}, {}

    @staticmethod
    def _in(nets, ipb, cache):
        r = cache.get(ipb)
        if r is None:
            ip = ipaddress.ip_address(bytes(ipb))
            r = any(ip.version == n.version and ip in n for n in nets)
            cache[ipb] = r
        return r

    def match(self, a, ap, b, bp):
        if self.ports and ap not in self.ports and bp not in self.ports:
            return False
        if self.src and self.dst:
            return ((self._in(self.src, a, self._cs) and self._in(self.dst, b, self._cd)) or
                    (self._in(self.src, b, self._cs) and self._in(self.dst, a, self._cd)))
        if self.src:
            return self._in(self.src, a, self._cs) or self._in(self.src, b, self._cs)
        if self.dst:
            return self._in(self.dst, a, self._cd) or self._in(self.dst, b, self._cd)
        return True

    @staticmethod
    def _show(nets):
        return ", ".join(str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n) for n in nets)

    def describe(self):
        parts = []
        parts.append("source %s" % (self._show(self.src) if self.src else "any"))
        parts.append("destination %s" % (self._show(self.dst) if self.dst else "any"))
        parts.append("port %s" % (", ".join(map(str, sorted(self.ports))) if self.ports else "any"))
        return ", ".join(parts)


_IPSTR = {}


def ipstr(b):
    s = _IPSTR.get(b)
    if s is None:
        s = _IPSTR[b] = str(ipaddress.ip_address(bytes(b)))
    return s


def epstr(ep):
    ip = ipstr(ep[0])
    return ("[%s]:%d" % (ip, ep[1])) if ":" in ip else ("%s:%d" % (ip, ep[1]))


# ================================================== Wireshark filters / tshark
TLS_ALERT_NUM = dict((v, k) for k, v in TLS_ALERTS.items())


def ws(ip, role="addr"):
    """Wireshark filter term for one IP: ip.src==a / ipv6.addr==b."""
    return "%s.%s==%s" % ("ipv6" if ":" in ip else "ip", role, ip)


def ws_nets(nets, role):
    terms = []
    for n in nets:
        val = str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)
        terms.append("%s.%s==%s" % ("ip" if n.version == 4 else "ipv6", role, val))
    return "(" + " || ".join(terms) + ")"


def ws_user_filter(flt):
    """The analysis filter (source / destination / port) as a Wireshark display filter."""
    terms = []
    if flt.src and flt.dst:
        terms.append("((%s && %s) || (%s && %s))" % (ws_nets(flt.src, "src"), ws_nets(flt.dst, "dst"),
                                                     ws_nets(flt.dst, "src"), ws_nets(flt.src, "dst")))
    elif flt.src:
        terms.append(ws_nets(flt.src, "addr"))
    elif flt.dst:
        terms.append(ws_nets(flt.dst, "addr"))
    if flt.ports:
        terms.append("(" + " || ".join("tcp.port==%d" % p for p in sorted(flt.ports)) + ")")
    return " && ".join(terms)


WS_PROBLEMS = "tcp.analysis.flags || tcp.flags.reset==1 || tls.alert_message || http.response.code >= 400"
WS_FIELDS = ["ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.flags.reset", "tls.alert_message.level",
             "tls.alert_message.desc", "http.response.code", "_ws.col.Info"]
WS_TAGS = [("spurious", re.compile(r"TCP Spurious Retransmission", re.I)),
           ("retrans", re.compile(r"TCP (Fast |Spurious )?Retransmission", re.I)),
           ("ooo", re.compile(r"TCP Out-Of-Order", re.I)),
           ("dupack", re.compile(r"TCP Dup ACK", re.I)),
           ("zerowin", re.compile(r"TCP ZeroWindow\]", re.I)),
           ("lost", re.compile(r"TCP Previous segment not captured", re.I)),
           ("ack_unseen", re.compile(r"TCP ACKed unseen segment", re.I))]


def find_tshark(path_arg):
    if path_arg:
        return path_arg if os.path.isfile(path_arg) and os.access(path_arg, os.X_OK) else None
    return shutil.which("tshark")


def tshark_version(tshark):
    try:
        out = subprocess.run([tshark, "-v"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             universal_newlines=True, timeout=30).stdout
        m = re.search(r"TShark \(Wireshark\) ([0-9][0-9.]*)", out)
        return m.group(1) if m else "unknown version"
    except (OSError, subprocess.SubprocessError):
        return None


class TempFiles(object):
    def __init__(self):
        self.dir = None

    def path(self, name):
        if self.dir is None:
            self.dir = tempfile.mkdtemp(prefix="pcap_analyzer_")
        return os.path.join(self.dir, os.path.basename(name).replace("!", "_") or "capture")

    def cleanup(self):
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)


def origin_path(origin, temps):
    """A real file path tshark can open for this capture (archive members are extracted to a temp file)."""
    if origin[0] == "file":
        return origin[1]
    _, archive, member = origin
    with tarfile.open(archive) as tar:
        src = tar.extractfile(tar.getmember(member))
        dst = temps.path(member)
        with open(dst, "wb") as out:
            shutil.copyfileobj(src, out, 1024 * 1024)
    return dst


def tshark_convert(tshark, path, temps):
    """Convert a capture format the built-in reader does not know into pcapng. Returns the new path or None."""
    dst = temps.path(path + ".converted.pcapng")
    try:
        r = subprocess.run([tshark, "-r", path, "-F", "pcapng", "-w", dst], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True)
    except OSError:
        return None
    if r.returncode != 0 or not os.path.exists(dst) or os.path.getsize(dst) == 0:
        return None
    return dst


def tshark_check(tshark, path, flt):
    """Runs Wireshark's TCP analysis over the problem packets of one capture.
    Returns ({(src, dst): counters}, packets, error)."""
    user = ws_user_filter(flt)
    dfilter = "(%s) && (%s)" % (user, WS_PROBLEMS) if user else WS_PROBLEMS
    cmd = [tshark, "-r", path, "-n", "-Y", dfilter, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=l"]
    for f in WS_FIELDS:
        cmd += ["-e", f]
    counts = defaultdict(lambda: defaultdict(int))
    packets = 0
    with tempfile.TemporaryFile() as err:
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err, universal_newlines=True,
                                    errors="replace")
        except OSError as e:
            return counts, 0, str(e)
        try:
            for line in proc.stdout:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < len(WS_FIELDS):
                    continue
                src = parts[0] or parts[2]
                dst = parts[1] or parts[3]
                if not src or not dst:
                    continue
                packets += 1
                c = counts[(src, dst)]
                info = parts[8]
                for tag, rx in WS_TAGS:
                    if rx.search(info):
                        c[tag] += 1
                if parts[4].strip().lower() in ("1", "true"):
                    c["rst"] += 1
                if parts[5].strip() == "2":
                    c["tls_fatal"] += 1
                    d = parts[6].strip()
                    c["tls:" + (TLS_ALERTS.get(int(d), d) if d.isdigit() else d)] += 1
                code = parts[7].strip()
                if code.isdigit() and int(code) >= 400:
                    c["http_err"] += 1
                    c["http:" + code] += 1
        except KeyboardInterrupt:
            proc.kill()
            proc.wait()
            return counts, packets, "stopped (Ctrl+C)"
        proc.wait()
        if proc.returncode != 0:
            err.seek(0)
            msg = err.read().decode("utf-8", "replace").strip().splitlines()
            msg = [m for m in msg if m.strip()]
            return counts, packets, (msg[0] if msg else "tshark exited with code %d" % proc.returncode)
    return counts, packets, None


# =========================================================== TCP analysis
class Dir(object):
    """One direction of a TCP connection (packets sent BY this endpoint)."""
    __slots__ = ("pkts", "bytes", "data_segs", "retrans", "ooo", "gaps", "gap_bytes", "dupacks", "zero_win",
                 "keepalive", "syn", "syn_retrans", "syn_seq", "fin", "rst", "base", "max_end",
                 "seen", "timed", "last_ack", "last_win", "last_sig", "last_ts")

    def __init__(self):
        self.pkts = self.bytes = self.data_segs = self.retrans = self.ooo = self.gaps = self.gap_bytes = 0
        self.dupacks = self.zero_win = self.keepalive = self.syn = self.syn_retrans = 0
        self.fin = self.rst = 0
        self.syn_seq = self.base = self.max_end = self.last_ack = self.last_win = None
        self.last_sig = self.timed = None
        self.last_ts = 0.0
        self.seen = set()


class Conn(object):
    __slots__ = ("file", "key", "dirs", "first_ts", "last_ts", "client", "syn_ts", "synack_ts",
                 "est_ts", "rst_events", "fin_by", "tls_alerts", "http", "requests", "first_request",
                 "sni", "data_seen", "pk", "rt", "flow", "packets")

    def __init__(self, file, key, ts):
        self.file = file
        self.key = key
        self.dirs = {key[0]: Dir(), key[1]: Dir()}
        self.first_ts = self.last_ts = ts
        self.client = self.syn_ts = self.synack_ts = self.est_ts = None
        self.rst_events = []
        self.fin_by = []
        self.tls_alerts = []
        self.http = defaultdict(int)
        self.requests = 0
        self.first_request = None
        self.sni = None
        self.data_seen = False
        self.rt = {}                 # (endpoint, period) -> [fastest round trip ms, samples]
        self.pk = []
        self.flow = Flow()
        self.packets = []


class FileStats(object):
    def __init__(self, name):
        self.name = name
        self.packets = self.ip_packets = self.tcp_packets = self.matched_packets = 0
        self.decap = self.non_ip = self.duplicates = 0
        self.first_ts = self.last_ts = None
        self.linktypes = set()
        self.error = None
        self.conns = []
        self.icmp = []
        self.seconds = 0.0
        self.flt = None
        self.role = None


class Analyzer(object):
    def __init__(self, flt, decap=True, record=False):
        self.flt = flt
        self.cur = flt
        self.decap = decap
        self.record = record          # keep every packet of matching connections (needed for tracing)
        self.pk_total = 0
        self.pk_full = False
        self.keep_packets = False     # second read: keep the packets of the chosen connections
        self.stop_after = None
        self.files = []
        self.xseg = {}            # file name -> {flow key -> {sender endpoint -> [(seq, len)]}}
        self.xcount = 0
        self.xfull = False

    # ------------------------------------------------------------- one file
    def analyse(self, name, stream, flt=None, role=None):
        self.cur = flt or self.flt
        st = FileStats(name)
        st.flt = self.cur
        st.role = role
        self.files.append(st)
        conns, finished, match_cache = {}, st.conns, {}
        xs = self.xseg.setdefault(name, defaultdict(lambda: defaultdict(list)))
        started = time.time()
        try:
            for ts, lt, data in packets_from_stream(stream):
                if self.stop_after is not None and ts > self.stop_after:
                    break
                st.packets += 1
                if st.packets % 1000000 == 0:
                    print("    ... %s packets" % format(st.packets, ","))
                if ts:
                    if st.first_ts is None or ts < st.first_ts:
                        st.first_ts = ts
                    if st.last_ts is None or ts > st.last_ts:
                        st.last_ts = ts
                st.linktypes.add(lt)
                lo = link_offset(lt, data)
                if lo is None:
                    st.non_ip += 1
                    continue
                ip = ip_header(data, lo[0], lo[1])
                if ip is None:
                    st.non_ip += 1
                    continue
                proto, src, dst, p, l4len, ipid, ttl = ip
                if proto == 17 and self.decap and len(data) >= p + 8:
                    dport = (data[p + 2] << 8) | data[p + 3]
                    inner = None
                    if dport == 6081 and len(data) >= p + 16:          # Geneve
                        optlen = (data[p + 8] & 0x3F) * 4
                        if ((data[p + 10] << 8) | data[p + 11]) == 0x6558:
                            inner = ether_offset(data, p + 16 + optlen)
                    elif dport == 4789 and len(data) >= p + 16:        # VXLAN
                        inner = ether_offset(data, p + 16)
                    if inner is not None:
                        ip2 = ip_header(data, inner[0], inner[1])
                        if ip2 is not None:
                            st.decap += 1
                            proto, src, dst, p, l4len, ipid, ttl = ip2
                st.ip_packets += 1
                if proto == 6:
                    self.tcp(st, conns, finished, match_cache, xs, ts, data, src, dst, p, l4len, ipid, ttl)
                elif proto == 1 or proto == 58:
                    self.icmp(st, ts, data, src, p, proto)
        except CaptureError as e:
            st.error = str(e)
        except (OSError, EOFError, struct.error) as e:
            st.error = "read stopped early: %s" % e
        finished.extend(conns.values())
        st.seconds = time.time() - started
        return st

    # ------------------------------------------------------------------ TCP
    def tcp(self, st, conns, finished, match_cache, xs, ts, data, src, dst, p, l4len, ipid, ttl):
        if len(data) < p + 20:
            return
        st.tcp_packets += 1
        sport = (data[p] << 8) | data[p + 1]
        dport = (data[p + 2] << 8) | data[p + 3]
        seq, ack = struct.unpack_from(">II", data, p + 4)
        doff = (data[p + 12] >> 4) * 4
        flags = data[p + 13]
        win = (data[p + 14] << 8) | data[p + 15]
        plen = l4len - doff
        if plen < 0:
            plen = 0
        s_ep, d_ep = (src, sport), (dst, dport)
        key = (s_ep, d_ep) if s_ep <= d_ep else (d_ep, s_ep)
        syn, ackf, rst, fin = flags & 0x02, flags & 0x10, flags & 0x04, flags & 0x01

        conn = conns.get(key)
        if conn is not None and syn and not ackf:
            d0 = conn.dirs[s_ep]
            if (d0.syn_seq is not None and seq != d0.syn_seq) or \
                    (d0.syn_seq is None and (conn.fin_by or conn.rst_events or conn.data_seen)):
                conn.flow.end_ts = ts
                finished.append(conn)                      # same ports reused: a new connection
                conn = None
        if conn is None:
            m = match_cache.get(key)
            if m is None:
                m = match_cache[key] = self.cur.match(src, sport, dst, dport)
            if not m:
                return
            conn = conns[key] = Conn(st.name, key, ts)
        st.matched_packets += 1
        d, peer = conn.dirs[s_ep], conn.dirs[d_ep]

        # the same packet captured twice (e.g. two capture points on one host): not a retransmission
        sig = (seq, ack, plen, flags, ipid)
        if sig == d.last_sig and ts - d.last_ts < (0.005 if ipid else 0.001):
            st.duplicates += 1
            return
        d.last_sig, d.last_ts = sig, ts
        conn.last_ts = ts
        d.pkts += 1
        d.bytes += plen
        if self.record:
            if len(conn.pk) < PK_CAP_PER_CONN and self.pk_total < PK_CAP_TOTAL:
                conn.pk.append((ts, s_ep, flags, seq, ack, plen, ttl))
                self.pk_total += 1
            else:
                self.pk_full = True

        if syn:
            d.syn += 1
            if not ackf:
                if d.syn_seq is None:
                    d.syn_seq, conn.client, conn.syn_ts = seq, s_ep, ts
                elif seq == d.syn_seq:
                    d.syn_retrans += 1
            else:
                if d.syn_seq is None:
                    d.syn_seq = seq
                    if conn.synack_ts is None:
                        conn.synack_ts = ts
                elif seq == d.syn_seq:
                    d.syn_retrans += 1
        if rst:
            d.rst += 1
            if conn.est_ts is None and not conn.data_seen:
                if conn.client is not None and s_ep != conn.client and conn.synack_ts is None:
                    kind = "refused"
                elif s_ep == conn.client:
                    kind = "abort_handshake"
                else:
                    kind = "abort"
            elif conn.fin_by:
                kind = "after_fin"
            else:
                kind = "abort"
            conn.rst_events.append((s_ep, kind))
        if fin:
            d.fin += 1
            if s_ep not in conn.fin_by:
                conn.fin_by.append(s_ep)
        if ackf and not syn and not rst and conn.est_ts is None and conn.synack_ts is not None \
                and s_ep == conn.client:
            conn.est_ts = ts

        new = False
        consume = 0 if rst else plen + (1 if syn else 0) + (1 if fin else 0)
        if consume:
            if d.base is None:
                d.base = seq
            rel = (seq - d.base) & MASK32
            if rel >= 0x80000000:
                rel -= 0x100000000
            end = rel + consume
            if plen:
                d.data_segs += 1
                conn.data_seen = True
            if d.max_end is None:
                d.max_end = end
                new = True
            elif plen <= 1 and not syn and not fin and rel == d.max_end - 1:
                d.keepalive += 1
            elif end <= d.max_end:
                if not syn:
                    if (rel, consume) in d.seen:
                        d.retrans += 1
                    else:
                        d.ooo += 1
            else:
                if rel > d.max_end:
                    d.gaps += 1
                    d.gap_bytes += rel - d.max_end
                d.max_end = end
                new = True
            if len(d.seen) < SEEN_CAP_PER_DIR:
                d.seen.add((rel, consume))
            d.last_ack = None
            if plen and not self.xfull:
                xs[key][s_ep].append((seq, plen))
                self.xcount += 1
                if self.xcount >= XCAP_GLOBAL:
                    self.xfull = True
        elif ackf and not rst and not syn:
            if peer.base is not None and peer.max_end is not None:
                arel = (ack - peer.base) & MASK32
                if arel >= 0x80000000:
                    arel -= 0x100000000
                if arel == d.last_ack and win == d.last_win and win != 0 and arel < peer.max_end:
                    d.dupacks += 1
                d.last_ack, d.last_win = arel, win
        if plen and not rst:
            if not new:
                d.timed = None                  # resent data: its ACK time says nothing
            elif d.timed is None:
                d.timed = [(seq + plen) & MASK32, ts, False]
            else:
                d.timed[2] = True               # two segments waiting: the ACK is not held back
        t = peer.timed
        if t is not None and ackf and not rst and ((ack - t[0]) & MASK32) < 0x80000000:
            peer.timed = None
            ms, slot = max(0.0, ts - t[1]) * 1000.0, int(t[1] // RT_SLOT_S)
            x = conn.rt.get((s_ep, slot))
            if plen or not (t[2] or not any(a <= ms <= b for a, b in DELAYED_ACK)):
                pass                            # ACK sent with a reply, or held back on purpose: not the network
            elif x is None:
                conn.rt[(s_ep, slot)] = [ms, 1]
            else:
                x[1] += 1
                if ms < x[0]:
                    x[0] = ms
        if win == 0 and not rst and not syn:
            d.zero_win += 1

        if plen:
            po = p + doff
            if po < len(data):
                b0 = data[po]
                if b0 == 0x48 or b0 in METHOD_FIRST or b0 == 0x15 or b0 == 0x16:
                    h = data[po:po + 2048]
                    if h[:7] == b"HTTP/1." and len(h) >= 12 and h[9:12].isdigit():
                        conn.http[(s_ep, int(h[9:12]))] += 1
                    elif h[:4] in HTTP_METHODS:
                        conn.requests += 1
                        if conn.first_request is None:
                            line = h.split(b"\r\n", 1)[0][:150]
                            conn.first_request = clean_url(line.decode("latin-1", "replace").rsplit(" HTTP/", 1)[0])
                    elif b0 == 0x15 and len(h) >= 7 and h[1] == 3 and h[3] == 0 and h[4] == 2:
                        conn.tls_alerts.append((s_ep, h[5], h[6]))
                    elif b0 == 0x16 and len(h) > 43 and h[1] == 3 and h[5] == 1 and conn.sni is None:
                        conn.sni = parse_sni(h)
        if plen or flags & 0x05 or conn.flow.ch_end is not None or conn.flow.req_end is not None \
                or conn.fin_by:
            po = p + doff
            h = data[po:min(po + (2048 if all(conn.flow.ccs) else 65536), p + l4len)] if plen else b""
            conn.flow.packet(conn, s_ep, ts, h, 0 if rst else plen, seq, ack, flags, new)
            if self.keep_packets and len(conn.packets) < PK_CAP_PER_CONN:
                conn.packets.append((ts, s_ep, flags, seq, ack, plen, win, tls_label(h, plen) if plen else ""))
        elif self.keep_packets and len(conn.packets) < PK_CAP_PER_CONN:
            conn.packets.append((ts, s_ep, flags, seq, ack, plen, win, ""))

    # ----------------------------------------------------------------- ICMP
    def icmp(self, st, ts, data, src, p, proto):
        if len(data) < p + 8:
            return
        itype, code = data[p], data[p + 1]
        table = ICMP4_TEXT if proto == 1 else ICMP6_TEXT
        text = table.get((itype, code))
        if text is None:
            if (proto == 1 and itype in (3, 11)) or (proto == 58 and itype in (1, 2, 3)):
                text = "ICMP type %d code %d" % (itype, code)
            else:
                return
        mtu = None
        if (proto == 1 and itype == 3 and code == 4):
            mtu = (data[p + 6] << 8) | data[p + 7]
        elif proto == 58 and itype == 2:
            mtu = struct.unpack_from(">I", data, p + 4)[0]
        inner = ip_header(data, 0x0800 if proto == 1 else 0x86DD, p + 8)
        if inner is None:
            return
        iproto, isrc, idst, ip4, _l, _id, _ttl = inner
        sport = dport = 0
        if iproto in (6, 17) and len(data) >= ip4 + 4:
            sport = (data[ip4] << 8) | data[ip4 + 1]
            dport = (data[ip4 + 2] << 8) | data[ip4 + 3]
        if not self.cur.match(isrc, sport, idst, dport):
            return
        st.icmp.append({"ts": ts, "reporter": ipstr(src), "src": ipstr(isrc), "dst": ipstr(idst),
                        "port": dport, "proto": {6: "TCP", 17: "UDP"}.get(iproto, str(iproto)),
                        "text": text, "mtu": mtu, "file": st.name})


# ================================================= conversation (flow) reading
class ConvSelector(object):
    """Stands in for Filter on the second read: accepts only the chosen connections."""
    def __init__(self, keys):
        self.keys = keys

    def match(self, a, ap, b, bp):
        x, y = (a, ap), (b, bp)
        return ((x, y) if x <= y else (y, x)) in self.keys


HANDSHAKE = {1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 11: "Certificate",
             12: "Server Key Exchange", 13: "Certificate Request", 14: "Server Hello Done", 15: "Certificate Verify",
             16: "Client Key Exchange", 22: "Certificate Status"}


def tls_label(h, plen):
    """Short description of the first bytes of a TCP payload."""
    if len(h) >= 6 and h[1] == 3 and h[0] in (0x14, 0x15, 0x16, 0x17):
        if h[0] in (0x14, 0x16):
            names, p, plain = [], 0, True
            while p + 5 < len(h) and h[p + 1] == 3 and h[p] in (0x14, 0x16):
                end = p + 5 + ((h[p + 3] << 8) | h[p + 4])
                if h[p] == 0x14:
                    names.append("Change Cipher Spec")
                    plain = False
                elif not plain or h[p + 5] not in HANDSHAKE:
                    names.append("Finished (encrypted)")
                else:
                    q = p + 5
                    while q + 4 <= min(end, len(h)) and h[q] in HANDSHAKE:
                        names.append(HANDSHAKE[h[q]])
                        q += 4 + ((h[q + 1] << 16) | (h[q + 2] << 8) | h[q + 3])
                p = end
            return "TLS " + ", ".join(names or ["handshake"])
        if h[0] == 0x15:
            if len(h) >= 7 and h[3] == 0 and h[4] == 2:
                return "TLS Alert: %s" % TLS_ALERTS.get(h[6], h[6])
            return "TLS Alert (encrypted)"
        return "TLS Application Data"
    if h[:7] == b"HTTP/1.":
        return h.split(b"\r\n", 1)[0][:60].decode("latin-1")
    if h[:4] in HTTP_METHODS:
        return clean_url(h.split(b"\r\n", 1)[0][:200].decode("latin-1").rsplit(" HTTP/", 1)[0])
    return "data"


def clean_url(text):
    """URL without its parameters: they can hold account numbers and tokens."""
    return re.split(r"[?;#]", text, maxsplit=1)[0][:120]


def tls13_chosen(h):
    """True when a Server Hello selects TLS 1.3 (supported_versions extension)."""
    try:
        p = 5 + 4 + 2 + 32
        p += 1 + h[p] + 2 + 1
        end = min(len(h), p + 2 + ((h[p] << 8) | h[p + 1]))
        p += 2
        while p + 4 <= end:
            et, el = (h[p] << 8) | h[p + 1], (h[p + 2] << 8) | h[p + 3]
            if et == 43 and el == 2:
                return h[p + 4] == 3 and h[p + 5] == 4
            p += 4 + el
    except IndexError:
        pass
    return False


class Flow(object):
    """What was asked, what was answered and who gave up, for one connection."""
    __slots__ = ("client", "ch_ts", "ch_end", "ch_acked", "ch_rand", "sh_ts", "tls", "tls13", "cfin", "srv_after_ch",
                 "cli_after_sh", "req_ts", "req_end", "req_acked", "req_last", "maybe", "nreq", "resp",
                 "close_ep", "close_ts", "close_how", "missed", "missed_cli", "ccs", "sync", "lost", "fins", "end_ts", "plain_ts", "plain")

    def __init__(self):
        self.client = self.ch_ts = self.ch_end = self.ch_rand = self.sh_ts = self.req_ts = self.req_end = None
        self.close_ep = self.close_ts = self.close_how = None
        self.ch_acked = self.req_acked = self.tls = self.tls13 = self.cfin = False
        self.srv_after_ch = self.cli_after_sh = self.req_last = self.maybe = self.missed = self.missed_cli = False
        self.ccs = [False, False]        # Change Cipher Spec seen from client, server (TLS 1.2: Finished follows)
        self.sync = [None, None]         # where the next TLS record starts, per side
        self.lost = [False, False]       # record boundaries lost (packets missing or cut short)
        self.fins = {}                   # endpoint -> [time, sequence after the FIN, acknowledged]
        self.plain_ts, self.plain = None, []     # reply times of protocols other than TLS / HTTP
        self.end_ts = None               # when the same ports were used again
        self.nreq = 0
        self.resp = []

    def packet(self, conn, s_ep, ts, h, plen, seq, ack, flags, new):
        """h: first bytes of the payload. new: the segment carries data not seen before."""
        client = conn.client or self.client
        if plen and h:
            rec = len(h) >= 5 and h[1] == 3 and 0x14 <= h[0] <= 0x17
            hello = rec and h[0] == 0x16 and len(h) > 5 and h[5] == 1
            if client is None and (hello or h[:4] in HTTP_METHODS):
                client = self.client = s_ep
            if client is not None:
                if new and self.ch_ts is not None or hello:
                    self.records(0 if s_ep == client else 1, h, plen, seq, rec)
                if s_ep == client:
                    if new:
                        self.from_client(ts, h, plen, seq, rec, hello)
                else:
                    self.from_server(ts, h, plen, rec)
        if flags & 0x14 == 0x10 and s_ep == client and not self.missed:
            srv = conn.dirs[conn.key[0] if conn.key[1] == client else conn.key[1]]
            if srv.base is not None and srv.max_end is not None:        # acknowledges data this capture does not have
                self.missed = 0 < (((ack - srv.base) & MASK32) - srv.max_end) < 0x40000000
        if flags & 0x14 == 0x10 and client is not None and s_ep != client and not self.missed_cli:
            cli = conn.dirs[client]
            if cli.base is not None and cli.max_end is not None:
                self.missed_cli = 0 < (((ack - cli.base) & MASK32) - cli.max_end) < 0x40000000
        if flags & 0x10 and self.fins:
            for ep, f in self.fins.items():
                if ep != s_ep and not f[2]:
                    f[2] = ((ack - f[1]) & MASK32) < 0x80000000
        if flags & 0x01 and s_ep not in self.fins:
            self.fins[s_ep] = [ts, (seq + plen + 1) & MASK32, False]
        if flags & 0x10 and client is not None and s_ep != client:
            if self.ch_end is not None and not self.ch_acked:
                self.ch_acked = ((ack - self.ch_end) & MASK32) < 0x80000000
            if self.req_end is not None and not self.req_acked:
                self.req_acked = ((ack - self.req_end) & MASK32) < 0x80000000
        if flags & 0x05:
            if self.close_ts is None:
                self.close_ep, self.close_ts, self.close_how = s_ep, ts, "RST" if flags & 0x04 else "FIN"

    def records(self, side, h, plen, seq, rec):
        """Walk the TLS records of one side in order, to see its Change Cipher Spec wherever it sits."""
        if self.ccs[side]:
            return
        at = self.sync[side]
        p = 0 if at is None else (at - seq) & MASK32
        if p >= 0x80000000 or (at is None and not rec):
            p = 0
            if not rec:
                self.lost[side] = True
                return
        while p < plen:
            if p + 5 > len(h) or h[p + 1] != 3 or not 0x14 <= h[p] <= 0x17:
                self.sync[side], self.lost[side] = None, True
                return
            if h[p] == 0x14:
                self.ccs[side] = True
                return
            p += 5 + ((h[p + 3] << 8) | h[p + 4])
        self.sync[side] = (seq + p) & MASK32

    def tls_done(self):
        """True / False, or None when the capture does not allow a conclusion."""
        if self.nreq or self.resp:
            return True
        if self.sh_ts is None:
            return False
        if self.tls13:
            return self.cfin
        if all(self.ccs):
            return True
        return None if any(l and not c for l, c in zip(self.lost, self.ccs)) else False

    def from_client(self, ts, h, plen, seq, rec, hello):
        if self.sh_ts is not None:
            self.cli_after_sh = True
        if hello:
            self.tls = True
            if self.ch_ts is None:
                self.ch_ts = ts
                self.ch_rand = bytes(h[11:43]) if len(h) >= 43 else None
            self.ch_end, self.ch_acked = (seq + plen) & MASK32, False
            self.srv_after_ch = False
            return
        if self.ch_ts is not None and self.sh_ts is None and not rec:
            self.ch_end, self.ch_acked = (seq + plen) & MASK32, False       # second part of a large Client Hello
            return
        request = False
        if rec:
            self.tls = True
            p = 0
            while p + 5 <= len(h) and h[p + 1] == 3 and 0x14 <= h[p] <= 0x17:
                size = 5 + ((h[p + 3] << 8) | h[p + 4])
                if h[p] == 0x17:
                    if self.tls13 and not self.cfin:
                        self.cfin = True                        # TLS 1.3 Finished looks like application data
                    elif size > SMALL_RECORD:                   # not a close_notify / HTTP/2 ping or ack
                        request = True
                p += size
        elif h[:4] in HTTP_METHODS:
            request = True
        else:
            request = self.req_last                             # rest of a request that spans segments
            if not self.tls and not self.nreq:
                self.plain_ts = ts
        if request:
            if self.req_ts is None or not self.req_last:
                self.nreq += 1
            self.req_ts, self.req_end, self.req_acked, self.maybe = ts, (seq + plen) & MASK32, False, False
        self.req_last = request

    def from_server(self, ts, h, plen, rec):
        self.missed = False
        if self.ch_ts is not None:
            self.srv_after_ch = True
        if rec and h[0] == 0x16 and len(h) > 5 and h[5] == 2:
            self.tls = True
            if h[11:19] == b"\xcf\x21\xad\x74\xe5\x9a\x61\x11":        # Hello Retry Request: a new Client Hello follows
                self.tls13 = True
                return
            if self.sh_ts is None:
                self.sh_ts = ts
            self.tls13 = self.tls13 or tls13_chosen(h)
            return
        self.req_last = False
        if self.plain_ts is not None:
            if ts - self.plain_ts < 60 and len(self.plain) < 5000:      # longer: a message of its own, not a reply
                self.plain.append((ts - self.plain_ts) * 1000.0)
            self.plain_ts = None
        if self.req_ts is None or (rec and h[0] != 0x17):
            return
        if self.tls13 and not self.resp and not self.maybe and plen <= TICKET_MAX:
            self.maybe = True          # TLS 1.3 session tickets look like a short answer; wait for more
            return
        if len(self.resp) < 5000:
            self.resp.append((ts - self.req_ts) * 1000.0)
        self.req_ts, self.maybe = None, False

    def outcome(self, conn, client, server, file_end):
        """(category, seconds waited, closed by 'client'/'server'/None, FIN/RST, acknowledged) or None."""
        by = None if self.close_ep is None else ("client" if self.close_ep == client else "server")
        end = self.close_ts if self.close_ts is not None else (self.end_ts or file_end or conn.last_ts)
        srv = conn.dirs[server]
        if srv.gaps or self.missed or not srv.pkts:
            return None                      # the server's side was not (fully) captured: no conclusion
        if self.ch_ts is not None and self.sh_ts is None:
            waited = end - self.ch_ts
            if self.srv_after_ch or (by is None and waited < CAPTURE_END_GRACE):
                return None
            if by == "server":
                cat = "hello_closed"
            else:
                cat = "hello_silent" if self.ch_acked else "hello_lost"
            return cat, waited, by, self.close_how, self.ch_acked
        if self.sh_ts is not None and self.tls_done() is False:
            if any(l == 2 for (_e, l, _d) in conn.tls_alerts):
                return None                  # reported as a TLS alert
            waited = end - self.sh_ts
            if by == "client" and not self.cli_after_sh:
                return "hello_left", waited, by, self.close_how, True
            if by is None and waited < CAPTURE_END_GRACE:
                return None
            cat = "tls_server" if self.ccs[0] and not self.tls13 else "tls_client"
            return cat, waited, by, self.close_how, True
        if self.req_ts is not None:
            waited = end - self.req_ts
            if by == "server" or waited >= NO_REPLY_S:
                return ("request_maybe" if self.maybe else "request_silent"), waited, by, self.close_how, \
                    self.req_acked
            return None
        if conn.client is not None and conn.est_ts is not None and not conn.data_seen and by is not None:
            return "no_data", end - conn.est_ts, by, self.close_how, True
        return None


    def half_close(self, conn, client, server, file_end):
        """One side sent FIN and the other did not close: (side that did not close, seconds, acknowledged, late)."""
        if len(self.fins) == 0 or self.missed or self.missed_cli or not all(d.pkts for d in conn.dirs.values()):
            return None
        first = min(self.fins, key=lambda e: self.fins[e][0])
        other = server if first == client else client
        t0, _end, acked = self.fins[first]
        late = other in self.fins
        if late:
            t1 = self.fins[other][0]
        elif conn.rst_events:
            return None                      # closed by RST: reported separately
        else:
            t1 = self.end_ts or file_end or conn.last_ts
        return (other, t1 - t0, acked, late) if t1 - t0 >= HALF_CLOSE_S else None

    def stages(self, conn):
        """How far the connection got: stage name -> True / False / None (does not apply or unknown)."""
        est = conn.est_ts is not None or conn.data_seen
        web = self.tls or self.nreq > 0
        return {"syn": conn.client is not None, "synack": conn.synack_ts is not None or est, "ack": est,
                "ch": self.ch_ts is not None if self.tls else None, "sh": self.sh_ts is not None if self.tls else None,
                "tls": self.tls_done() if self.tls else None, "req": self.nreq > 0 if web else None,
                "reply": (self.req_ts is None or self.maybe) if self.nreq else None,
                "fin1": len(self.fins) == 1 and not conn.rst_events, "fin2": len(self.fins) == 2,
                "rst": bool(conn.rst_events) and len(self.fins) < 2, "open": not self.fins and not conn.rst_events}


STAGES = [("syn", "SYN"), ("synack", "SYN-ACK"), ("ack", "ACK"), ("ch", "CltHello"), ("sh", "SrvHello"),
          ("tls", "TLSdone"), ("req", "Request"), ("reply", "Replied"), ("fin2", "FINboth"), ("fin1", "FINone"),
          ("rst", "RST"), ("open", "Open")]


def level(ms, limits):
    """0 normal, 1 elevated, 2 high, 3 severe."""
    return 0 if ms is None else sum(1 for x in limits if ms >= x)


def net_limits(ip):
    return NET_INTERNAL if ipaddress.ip_address(ip).is_private else NET_INTERNET


def typical(values):
    """What most requests see: the 95th percentile, or the median when there are few."""
    return None if not values else pct(values, 0.95) if len(values) >= 20 else median(values)


def pct(values, q):
    v = sorted(values)
    return v[min(len(v) - 1, int(q * len(v)))] if v else None


def span(sec):
    return "%.0f ms" % (sec * 1000) if sec < 1 else "%.1f s" % sec


class FlowReport(object):
    """Findings, latency table and packet-by-packet conversations built from the Flow objects."""
    def __init__(self, analyzer):
        self.an = analyzer
        self.out = defaultdict(lambda: {"waits": [], "closed": Counter(), "peers": Counter(), "files": set(),
                                        "acked": 0, "ex": []})
        self.tls_conns = Counter()
        self.lat, self.lat1 = {}, {}          # lat1: each connection once, also when two captures have it
        self.counted = {}
        self.stage = {}
        self.midstream = 0
        self.half = defaultdict(lambda: {"n": 0, "wait": [], "noack": 0, "late": 0, "files": set(), "ex": []})
        self.halfconn = {}
        self.stage_rows = []
        self.chosen = []
        self.blocks = []
        self.problems = {}
        for st in analyzer.files:
            for conn in st.conns:
                self.one(st, conn)

    def one(self, st, conn):
        client, server = guess_client(conn)
        fl = conn.flow
        if conn.client is None and fl.client is not None and fl.client != client:
            client, server = server, client
        cip, sip, port = ipstr(client[0]), ipstr(server[0]), server[1]
        fname = os.path.basename(st.name)
        seq = conn.dirs[client].syn_seq
        again = seq is not None and self.counted.setdefault((conn.key, seq), id(st)) != id(st)
        if fl.ch_ts is not None and not again:
            self.tls_conns[(sip, port)] += 1
        self.add_latency(self.lat, (fname, cip, sip, port), conn, fl, client, server)
        if not again:
            self.add_latency(self.lat1, (fname, cip, sip, port), conn, fl, client, server)
        S = fl.stages(conn)
        self.stage_rows.append((fname, conn, client, server, S))
        if not again:
            if conn.client is None:
                self.midstream += 1
            else:
                c = self.stage.setdefault((sip, port), Counter())
                c["n"] += 1
                for k, _h in STAGES:
                    if S[k] is not None:
                        c[k + "?"] += 1
                        c[k] += 1 if S[k] else 0
            hc = fl.half_close(conn, client, server, st.last_ts)
            if hc:
                self.halfconn[id(conn)] = hc
                x = self.half[(ipstr(hc[0][0]), cip if hc[0] == server else sip, port)]
                x["n"] += 1
                x["wait"].append(hc[1])
                x["late"] += 1 if hc[3] else 0
                x["noack"] += 0 if hc[2] else 1
                x["files"].add(fname)
                if len(x["ex"]) < 3:
                    x["ex"].append((st, conn, client, server))
        res = None if again else fl.outcome(conn, client, server, st.last_ts)
        if res is None:
            return
        cat, waited, by, how, acked = res
        self.problems[id(conn)] = (cat, waited, by, how)
        a = self.out[(cat, sip, port)]
        a["waits"].append(waited)
        a["closed"][(by, how)] += 1
        a["peers"][cip] += 1
        a["files"].add(fname)
        a["acked"] += 1 if acked else 0
        if len(a["ex"]) < 3:
            a["ex"].append((st, conn, client, server))

    @staticmethod
    def add_latency(lat, key, conn, fl, client, server):
        L = lat.setdefault(key, {"n": 0, "srv": [], "cli": [], "hello": [], "resp": [], "plain": [], "rt": {}})
        L["n"] += 1
        if conn.syn_ts is not None and conn.synack_ts is not None and not conn.dirs[client].syn_retrans:
            L["srv"].append(max(0.0, conn.synack_ts - conn.syn_ts) * 1000.0)
            if conn.est_ts is not None and not conn.dirs[server].syn_retrans:
                L["cli"].append(max(0.0, conn.est_ts - conn.synack_ts) * 1000.0)
        if fl.ch_ts is not None and fl.sh_ts is not None:
            L["hello"].append((fl.sh_ts - fl.ch_ts) * 1000.0)
        L["resp"].extend(fl.resp)
        L["plain"].extend(fl.plain)
        for (ep, slot), (low, n) in conn.rt.items():
            x = L["rt"].setdefault(("srv" if ep == server else "cli", slot), [low, 0])
            x[0] = min(x[0], low)
            x[1] += n

    # -------------------------------------------------------------- findings
    @staticmethod
    def conv_filter(client, server):
        return "%s && %s && tcp.port==%d && tcp.port==%d" % (
            ws(ipstr(client[0])), ws(ipstr(server[0])), client[1], server[1])

    def findings(self):
        F = []
        for (cat, sip, port), a in self.out.items():
            n = len(a["waits"])
            srv = "%s port %s" % (sip, port)
            peers = [p for p, _ in a["peers"].most_common(3)]
            who = ", ".join(peers) + (" and %d more" % (len(a["peers"]) - 3) if len(a["peers"]) > 3 else "")
            med = median(a["waits"])
            wait = span(med) if n == 1 or max(a["waits"]) - min(a["waits"]) < 0.1 * max(med, 0.001) else \
                "%s to %s (median %s)" % (span(min(a["waits"])), span(max(a["waits"])), span(med))
            ends = []
            for (by, how), k in a["closed"].most_common():
                pre = "" if len(a["closed"]) == 1 else "%d: " % k
                ends.append(pre + ("it was still open when the capture ended" if by is None else "%s closed it with %s" % (
                    sip if by == "server" else (peers[0] if len(a["peers"]) == 1 else "the client side"), how)))
            ends = "; ".join(ends)
            tls = self.tls_conns[(sip, port)]
            wf = " || ".join("(%s)" % self.conv_filter(c, s) for (_st, _c, c, s) in a["ex"][:2])
            wf += "   (first %d)" % min(n, 2) if n > 1 else ""
            if cat == "hello_silent":
                sev, text = 5, ("%s sent no Server Hello on %d of %d TLS connection(s) from %s. TCP connected and the "
                                "Client Hello was acknowledged, but no TLS reply followed. Waited %s; then %s. Check "
                                "the TLS service on %s at those times." % (srv, n, tls, who, wait, ends, sip))
            elif cat == "hello_lost":
                sev, text = 5, ("%s sent no Server Hello on %d of %d TLS connection(s) from %s, and never acknowledged "
                                "the Client Hello either. TCP connected, so small packets pass but the Client Hello is "
                                "not getting through: check MTU / firewall on the path. Waited %s; then %s." % (
                                    srv, n, tls, who, wait, ends))
            elif cat == "hello_closed":
                sev, text = 5, ("%s closed %d of %d TLS connection(s) from %s without sending a Server Hello or a TLS "
                                "alert, %s after the Client Hello (%s)." % (srv, n, tls, who, wait, ends))
            elif cat == "hello_left":
                sev, text = 3, ("The client side (%s) closed %d TLS connection(s) to %s right after the Server Hello / "
                                "certificate, without continuing or sending an alert (%s after it)." % (
                                    who, n, srv, wait))
            elif cat == "tls_server":
                sev, text = 5, ("%s did not finish the TLS handshake on %d of %d TLS connection(s) from %s: the client "
                                "sent its keys and Finished, but the server's Change Cipher Spec / Finished never came. "
                                "Waited %s; then %s." % (srv, n, tls, who, wait, ends))
            elif cat == "tls_client":
                sev, text = 4, ("The client side (%s) did not finish the TLS handshake on %d of %d TLS connection(s) to "
                                "%s: the Server Hello arrived, but the client's keys / Finished never came. Waited %s; "
                                "then %s." % (who, n, tls, srv, wait, ends))
            elif cat in ("request_silent", "request_maybe"):
                sev, text = 5, ("%s did not answer the last request on %d connection(s) from %s (%s "
                                "acknowledged). Waited %s; then %s." % (
                                    srv, n, who, "request" if a["acked"] == n else "%d of %d" % (a["acked"], n), wait, ends))
                if cat == "request_maybe":
                    sev = 2
                    text = ("%s may not have answered the last request on %d TLS 1.3 connection(s) from %s: only one "
                            "short record came back, which can be a session ticket or a short answer. The session "
                            "keys (--keys) would settle it. Waited %s; then %s." % (srv, n, who, wait, ends))
            else:
                sev, text = 1, ("%d connection(s) from %s to %s were opened and closed without any data (typical of "
                                "TCP health monitors and pre-opened connections)." % (n, who, srv))
            F.append((sev, n, peers[0] if cat in ("hello_left", "tls_client") else sip, text, ", ".join(sorted(a["files"])), wf))
        for (who, peer, port), x in self.half.items():
            n, late = x["n"], x["late"]
            never, med = n - late, median(x["wait"])
            what = ("never sent its own FIN on %d" % never if never else "") + (" and " if never and late else "") + \
                ("sent its own FIN late on %d" % late if late else "")
            wf = " || ".join("(%s)" % self.conv_filter(c, s) for (_s, _c, c, s) in x["ex"][:2])
            F.append((3, n, who, "%s did not close its side promptly after %s sent FIN (port %s): it %s connection(s); %s "
                      "(median) until %s. %s Until then %s holds the connection half-closed (FIN_WAIT)." % (
                          who, peer, port, what, span(med), "its FIN" if not never else "the capture ended or the ports "
                          "were used again" if not late else "its FIN or the end of the capture",
                          "The FIN was acknowledged." if not x["noack"] else
                          "On %d the FIN was not even acknowledged: it was lost on the way or %s was gone." % (
                              x["noack"], who), peer),
                      ", ".join(sorted(x["files"])), wf + ("   (first %d)" % min(n, 2) if n > 1 else "")))
        F.extend(self.latency_findings())
        return F

    @staticmethod
    def slowdowns(rt, side, limits):
        """Periods where even the fastest round trip was high and at least 3 times the best one: the network
        itself slowed down. Returns (best ms, worst ms, first slot, last slot) or None."""
        slots = dict((slot, low) for (sd, slot), (low, n) in rt.items() if sd == side and n >= RT_MIN_SAMPLES)
        if len(slots) < 2:
            return None
        best = min(slots.values())
        bad = [k for k, v in slots.items() if v >= limits[1] and v >= 3 * best]
        return (best, max(slots[k] for k in bad), min(bad), max(bad)) if bad else None

    def latency_findings(self):
        F = []
        by_srv, by_cli = {}, {}
        for (fname, cip, sip, port), L in self.lat1.items():
            s = by_srv.setdefault((sip, port), {"resp": [], "plain": [], "srv": [], "hello": [], "files": set(),
                                                "slowed": False})
            for k in ("resp", "plain", "srv", "hello"):
                s[k].extend(L[k])
            s["files"].add(fname)
            c = by_cli.setdefault(cip, {"cli": [], "files": set()})
            c["cli"].extend(L["cli"])
            c["files"].add(fname)
            for side, ip in (("srv", sip), ("cli", cip)):
                x = self.slowdowns(L["rt"], side, net_limits(ip))
                if x:
                    s["slowed"] = True
                    t = lambda k: datetime.datetime.fromtimestamp(k * RT_SLOT_S).strftime("%H:%M:%S")
                    F.append((level(x[1], net_limits(ip)) + 1, 1, ip, "The network towards %s slowed down during the "
                              "capture: the round trip rose from %s to %s between %s and %s (%s -> %s port %s)." % (
                                  ip, span(x[0] / 1000), span(x[1] / 1000), t(x[2]), t(x[3] + 1), cip, sip, port),
                              fname, "%s && %s && tcp.port==%s && tcp.analysis.ack_rtt >= %.3f" % (
                                  ws(cip), ws(sip), port, net_limits(ip)[1] / 1000)))
        nets = {}
        for (sip, port), s in by_srv.items():
            nets.setdefault(sip, [[], set()])
            nets[sip][0].extend(s["srv"])
            nets[sip][1] |= s["files"]
        for sip, (values, files) in nets.items():
            net = median(values)
            lv = level(net, net_limits(sip))
            if lv:
                F.append((lv + 1, len(values), sip, "%s network latency to %s: %s round trip (median of %d, SYN to "
                          "SYN-ACK).%s" % (LEVELS[lv], sip, span(net / 1000), len(values), DISTANCE if lv == 1 and
                                           ipaddress.ip_address(sip).is_private else ""),
                          ", ".join(sorted(files)), "%s && tcp.flags.syn==1" % ws(sip)))
        for (sip, port), s in by_srv.items():
            files = ", ".join(sorted(s["files"]))
            net = median(s["srv"]) or 0
            where = " The network to it %s." % (
                "also slowed down during the capture (see that finding), so part of this can be the network"
                if s["slowed"] else "also adds %s" % span(net / 1000) if level(net, net_limits(sip)) else
                "is fast (%s), so the delay is in %s itself or behind it (for a VIP: the backend)" % (
                    span(net / 1000), sip) if s["srv"] else "could not be measured")
            for kind, values in (("requests", s["resp"]), ("plain TCP messages", s["plain"])):
                if not values:
                    continue
                own = [max(0.0, v - net) for v in values]
                lv = level(typical(own), REPLY)
                far = [v for v in own if v >= REPLY[2]]
                if lv == 0 and (not far or kind != "requests"):
                    continue
                slow = sum(1 for v in own if v >= REPLY[max(lv, 1) - 1])
                if lv:
                    text = "%s response time from %s port %s: median %s, 95%% within %s, slowest %s (%d %s)." % (
                        LEVELS[lv], sip, port, span(median(values) / 1000), span(pct(values, 0.95) / 1000),
                        span(max(values) / 1000), len(values), kind)
                else:
                    slow = len(far)
                    text = "%s port %s is normally fast (median %s), but very slow on %d of %d replies (up to %s)." % (
                        sip, port, span(median(values) / 1000), len(far), len(values), span(max(values) / 1000))
                F.append((lv + 1 if lv else 2, slow, sip, text + where, files,
                          "%s && tcp.srcport==%s && tcp.time_delta >= %.2f" % (ws(sip, "src"), port,
                                                                               REPLY[max(lv, 1) - 1] / 1000)))
            med = median(s["hello"])
            lv = level(None if med is None else med - net, HELLO)
            if lv:
                F.append((lv + 1, len(s["hello"]), sip, "%s TLS setup time from %s port %s: %s (median) from Client Hello "
                          "to Server Hello.%s" % (LEVELS[lv], sip, port, span(med / 1000), where), files, ""))
        slow_c = []
        for cip, c in by_cli.items():
            med = median(c["cli"])
            lv = level(med, net_limits(cip))
            if lv:
                slow_c.append((lv, med, cip, c))
        slow_c.sort(key=lambda t: (-t[0], -t[1]))
        if len(slow_c) > 5:
            n = Counter(x[0] for x in slow_c)
            F.append((2, len(slow_c), "client side", "Network latency to %d of %d client IP(s) is above normal (%s). "
                      "Highest: %s." % (
                          len(slow_c), len(by_cli), ", ".join("%d %s" % (n[k], LEVELS[k]) for k in (3, 2, 1) if n[k]),
                          ", ".join("%s (%s)" % (ip, span(m / 1000)) for _l, m, ip, _c in slow_c[:3])), "", ""))
        else:
            for lv, m, cip, c in slow_c:
                F.append((lv + 1, len(c["cli"]), cip, "%s network latency to %s (client side): %s round trip (median of "
                          "%d, SYN-ACK to ACK).%s" % (LEVELS[lv], cip, span(m / 1000), len(c["cli"]), DISTANCE if lv == 1
                                                      and ipaddress.ip_address(cip).is_private else ""),
                          ", ".join(sorted(c["files"])), "%s && tcp.flags.syn==1" % ws(cip)))
        return F

    # --------------------------------------------------------------- latency
    LAT_COLS = ["file", "client", "server", "port", "connections", "net_to_server_ms_median", "net_to_client_ms_median",
                "net_peak_ms", "server_hello_ms_median", "requests_answered", "reply_ms_median", "reply_ms_p95", "reply_ms_max",
                "slowest_part", "level"]

    def latency_rows(self):
        rows = []
        for (fname, cip, sip, port), L in self.lat.items():
            resp = L["resp"] or L["plain"]
            srv, cli, hello = median(L["srv"]), median(L["cli"]), median(L["hello"])
            r50, r95, rmax = median(resp), pct(resp, 0.95), max(resp) if resp else None
            peaks = []
            for side, ip in (("srv", sip), ("cli", cip)):
                x = self.slowdowns(L["rt"], side, net_limits(ip))
                if x:
                    peaks.append((x[1], net_limits(ip)))
            peak = max(p[0] for p in peaks) if peaks else None
            if all(x is None for x in (srv, cli, hello, r50, peak)):
                continue
            t = typical(resp)
            parts = [(None if t is None else t - (srv or 0), REPLY, "server reply"),
                     (None if hello is None else hello - (srv or 0), HELLO, "server TLS setup"),
                     (srv, net_limits(sip), "network to server"), (cli, net_limits(cip), "network to client")] + \
                    [(v, lim, "network, midway") for v, lim in peaks]
            lv, ratio, part = max((level(v, lim), v / lim[0], name) for v, lim, name in parts if v is not None)
            rows.append(((lv, ratio), [fname, cip, sip, port, L["n"], srv, cli, peak, hello, len(resp), r50, r95, rmax,
                                       part if lv else "-", LEVELS[lv]]))
        rows.sort(key=lambda r: (-r[0][0], -r[0][1], -r[1][4]))
        return [r[1] for r in rows]

    def latency_section(self, top):
        rows = self.latency_rows()
        if not rows:
            return []
        f = lambda x: "-" if x is None else ("%.1f" % x if x < 10 else "%.0f" % x)
        L = ["LATENCY, IN MILLISECONDS (worst first)",
             "  %-40s %6s %7s %7s %8s %8s %8s %8s %8s  %s" % ("Client -> server", "Conns", "NetSrv", "NetCli", "NetPeak",
                                                              "SrvHello", "Reply50", "Reply95", "ReplyMax",
                                                              "Latency")]
        for r in rows[:top]:
            L.append("  %-40s %6d %7s %7s %8s %8s %8s %8s %8s  %s" % (
                "%s -> %s port %s" % (r[1], r[2], r[3]) if ":" in r[1] else "%s -> %s:%s" % (r[1], r[2], r[3]), r[4],
                f(r[5]), f(r[6]), f(r[7]), f(r[8]), f(r[10]), f(r[11]), f(r[12]),
                r[14] + (": " + r[13] if r[13] != "-" else "")))
        if len(rows) > top:
            L.append("  ... %d more in latency.csv" % (len(rows) - top))
        L.append("  NetSrv / NetCli = network round trip from the capture point to the server / client when connecting.")
        L.append("  NetPeak = round trip while the network was slowed down later in the connection ('-' = it did not).")
        L.append("  SrvHello = Client Hello to Server Hello. Reply = request to the first byte of the answer: median,")
        L.append("  95th percentile, slowest. Levels follow typical targets for payment systems; the limits are listed at")
        L.append("  the top of the script. One-off slow replies are under Findings even when the level is normal.")
        L.append("")
        return L

    # --------------------------------------------------------- conversations
    def choose(self, limit, wanted):
        """Pick the connections to print packet by packet."""
        picked, seen = [], set()

        def take(st, conn, client, server):
            if id(conn) not in seen and len(picked) < limit:
                seen.add(id(conn))
                picked.append((st, conn, client, server))
        if wanted:
            for st in self.an.files:
                for conn in st.conns:
                    if any((ip is None or ip == ipstr(ep[0])) and port == ep[1] for ip, port in wanted
                           for ep in conn.key):
                        take(st, conn, *guess_client(conn))
        else:
            order = ["hello_silent", "hello_lost", "hello_closed", "tls_server", "tls_client", "request_silent", "hello_left"]
            groups = [a["ex"] for (cat, _s, _p), a in sorted(self.out.items(), key=lambda kv: -len(kv[1]["waits"]))
                      if cat in order]
            groups += [x["ex"] for x in self.half.values()]
            other = {}
            for st in self.an.files:
                for conn in st.conns:
                    client, server = guess_client(conn)
                    kind = None
                    if any(k == "abort" for _e, k in conn.rst_events):
                        kind = "abort"
                    elif any(lv == 2 for _e, lv, _d in conn.tls_alerts):
                        kind = "alert"
                    elif conn.flow.resp + conn.flow.plain and max(conn.flow.resp + conn.flow.plain) >= REPLY[1]:
                        kind = "slow"
                    if kind and (kind, server) not in other:
                        other[(kind, server)] = [(st, conn, client, server)]
            groups += list(other.values())
            for i in range(3):
                for g in groups:
                    if i < len(g):
                        take(*g[i])
        self.chosen = picked
        return picked

    def read_again(self, opener, decap):
        """Second read of the captures, keeping the packets of the chosen connections only."""
        for st in self.an.files:
            mine = [c for c in self.chosen if c[0] is st]
            if not mine:
                continue
            sel = ConvSelector(set(c[1].key for c in mine))
            an2 = Analyzer(sel, decap=decap)
            an2.keep_packets = True
            an2.stop_after = max(c[1].last_ts for c in mine) + 5
            stream = opener(st)
            if stream is None:
                continue
            with stream:
                st2 = an2.analyse(st.name, stream)
            found = dict(((c.key, c.first_ts), c) for c in st2.conns)
            for (_st, conn, client, server) in mine:
                c2 = found.get((conn.key, conn.first_ts))
                if c2 is not None:
                    self.blocks.append(self.draw(st, conn, client, server, c2.packets))

    def draw(self, st, conn, client, server, pk):
        L = ["  %s -> %s%s   started %s   (%s)" % (
            epstr(client), epstr(server), "   SNI %s" % conn.sni if conn.sni else "",
            datetime.datetime.fromtimestamp(conn.first_ts).strftime("%H:%M:%S.%f")[:-3], os.path.basename(st.name)),
            "    Wireshark filter: %s" % self.conv_filter(client, server),
            "    %9s %9s  %s" % ("time s", "gap s", "client  <->  server")]
        t0 = prev = pk[0][0] if pk else 0
        skip = range(FLOW_HEAD, len(pk) - FLOW_TAIL) if len(pk) > FLOW_HEAD + FLOW_TAIL + 3 else range(0)
        seen = {}
        for i, (ts, ep, flags, seq, ack, plen, win, label) in enumerate(pk):
            gap, prev = ts - prev, ts
            again = ""
            if plen or flags & 0x02:
                k = (ep, seq, plen, flags & 0x02)
                again = " (retransmission)" if k in seen else ""
                seen[k] = 1
            big = gap >= NO_REPLY_S
            if i in skip and not big:
                if i == skip[0]:
                    L.append("    %9s %9s     ... %d more packets, only long gaps shown ..." % ("", "", len(skip)))
                continue
            names = [n for bit, n in ((2, "SYN"), (1, "FIN"), (4, "RST")) if flags & bit]
            if flags & 0x10 and (names != [] or not plen):
                names.append("ACK")
            what = ", ".join(names)
            if plen:
                what = "%s, %d bytes%s" % (label, plen, " + " + what if names else "")
            if win == 0 and not flags & 0x06:
                what += " [window 0]"
            L.append("    %9.3f %9.3f  %s %s%s%s" % (ts - t0, gap, "-->" if ep == client else "<--", what, again,
                                                    "     <== %s of silence before this" % span(gap) if gap >= REPLY[1] / 1000 else ""))
        p = self.problems.get(id(conn))
        if p:
            cat, waited, by, how = p
            head = {"hello_silent": "no Server Hello", "hello_lost": "Client Hello never acknowledged",
                    "hello_closed": "server closed instead of sending a Server Hello",
                    "hello_left": "client closed after the Server Hello", "request_silent": "last request not answered",
                    "request_maybe": "last request possibly not answered",
                    "tls_server": "server did not finish the TLS handshake",
                    "tls_client": "client did not finish the TLS handshake", "no_data": "no data sent"}[cat]
            L.append("    => %s; %s after %s" % (head, "capture ended" if by is None else
                                                "%s side sent %s" % (by, how), span(waited)))
        elif conn.flow.resp + conn.flow.plain and max(conn.flow.resp + conn.flow.plain) >= REPLY[1]:
            L.append("    => slowest reply: %s" % span(max(conn.flow.resp + conn.flow.plain) / 1000))
        hc = self.halfconn.get(id(conn))
        if hc:
            L.append("    => %s side %s %s after the other side's FIN%s" % (
                "client" if hc[0] == client else "server", "sent its FIN only" if hc[3] else "had still not sent its FIN",
                span(hc[1]), "" if hc[2] else "; that FIN was never acknowledged"))
        S = conn.flow.stages(conn)
        end = [w for k, w in (("fin2", "closed by FIN from both sides"), ("fin1", "FIN from ONE side only"),
                              ("rst", "ended by RST"), ("open", "still open")) if S[k]]
        L.append("    Stages: " + "  |  ".join("%s %s" % (h, "ok" if S[k] else "MISSING") for k, h in STAGES[:8]
                                              if S[k] is not None) + "  |  " + (end[0] if end else "-"))
        L.append("")
        return L

    def stage_section(self, top):
        if not self.stage:
            return []
        cols = STAGES
        L = ["CONNECTION STAGES, START TO END (how many connections reached each stage)",
             "  %-26s" % "Server" + "".join("%9s" % h for _k, h in cols)]
        order = sorted(self.stage.items(), key=lambda kv: -kv[1]["n"])
        for (sip, port), c in order[:top]:
            L.append("  %-26s" % ("%s port %s" % (sip, port)) + "".join(
                "%9s" % (c[k] if c[k + "?"] else "-") for k, _h in cols))
        if len(order) > top:
            L.append("  ... %d more servers; every connection is in stages.csv" % (len(order) - top))
        L.append("  A drop from one column to the next shows where connections stop. TLSdone = both sides finished the")
        L.append("  handshake. FINboth = normal close, FINone = only one side closed, Open = no close in the capture.")
        L.append("  Not every connection sends a request (health monitors), and '-' means the stage does not apply.")
        if self.midstream:
            L.append("  Not counted: %d connection(s) that started before the capture." % self.midstream)
        L.append("")
        return L

    def conversation_section(self):
        if not self.blocks:
            return []
        L = ["CONVERSATIONS, PACKET BY PACKET (as with Conversation Filter > TCP in Wireshark)", ""]
        for b in self.blocks:
            L.extend(b)
        return L

    def write_csv(self, out_dir):
        with open(os.path.join(out_dir, "stages.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["file", "start", "client", "server"] + [h for _k, h in STAGES])
            for fname, conn, client, server, S in self.stage_rows:
                w.writerow([fname, datetime.datetime.fromtimestamp(conn.first_ts).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                            epstr(client), epstr(server)] +
                           ["" if S[k] is None else ("yes" if S[k] else "no") for k, _h in STAGES])
        with open(os.path.join(out_dir, "latency.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(self.LAT_COLS)
            for r in self.latency_rows():
                w.writerow([round(x, 2) if isinstance(x, float) else ("" if x is None else x) for x in r])


# ======================================================= decryption with keys
KEY_LINE = re.compile(rb"^(?:CLIENT_RANDOM|PMS_CLIENT_RANDOM|(?:CLIENT|SERVER)_HANDSHAKE_TRAFFIC_SECRET|"
                      rb"(?:CLIENT|SERVER)_TRAFFIC_SECRET_\d+|EXPORTER_SECRET|EARLY_EXPORTER_SECRET|"
                      rb"CLIENT_EARLY_TRAFFIC_SECRET)[ \t]+([0-9a-fA-F]{16,64})[ \t]+[0-9a-fA-F]+[ \t\r]*$|"
                      rb"^RSA[ \t]+(?:Session-ID:[0-9a-fA-F]*[ \t]+Master-Key:)?[0-9a-fA-F]+", re.M)
KEY_FILE_MAX = 200 * 1024 * 1024


class KeyFileError(Exception):
    pass


def check_key_data(data):
    """Returns the client randoms in a TLS session key log; refuses anything that is not one."""
    if b"PRIVATE KEY" in data:
        raise KeyFileError("this is the private key of a certificate. Never upload or share it. Use the session key "
                           "file from the Avi capture (Capture Session Key) instead")
    found = [m.group(1) for m in KEY_LINE.finditer(data)]
    if not found:
        raise KeyFileError("no TLS session keys in it (expected lines starting with CLIENT_RANDOM or similar)")
    return set(bytes(bytearray.fromhex(x.decode("ascii"))) for x in found if x and len(x) == 64)


def find_keys(key_paths, capture_paths, temps):
    """Session keys given with --keys plus any key log inside an uploaded Avi tar. Returns (merged file, randoms)."""
    parts, randoms = [], set()
    for p in key_paths:
        try:
            if os.path.getsize(p) > KEY_FILE_MAX:
                raise KeyFileError("too large for a key file")
            with open(p, "rb") as fh:
                data = fh.read()
            randoms |= check_key_data(data)
        except (OSError, KeyFileError) as e:
            sys.exit("Key file %s not used: %s." % (os.path.basename(p), e))
        parts.append(data)
    for path in capture_paths:
        if not os.path.isfile(path):
            continue
        try:
            if not tarfile.is_tarfile(path):
                continue
            with tarfile.open(path) as tar:
                for m in tar:
                    if not m.isfile() or looks_like_capture(m.name) or m.size > KEY_FILE_MAX:
                        continue
                    data = tar.extractfile(m).read()
                    try:
                        randoms |= check_key_data(data)
                    except KeyFileError:
                        continue
                    parts.append(data)
                    print("Session keys found in %s" % os.path.basename(path))
        except (OSError, tarfile.TarError, EOFError):
            continue
    if not parts:
        return None, randoms
    dst = temps.path("session_keys")
    with os.fdopen(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
        fh.write(b"\n".join(parts) + b"\n")
    return dst, randoms


class Decrypted(object):
    """HTTP requests and responses inside TLS, decoded by tshark with the session keys."""
    FIELDS = ["frame.time_epoch", "ip.src", "ipv6.src", "tcp.srcport", "ip.dst", "ipv6.dst", "tcp.dstport",
              "tcp.stream", "http.request.method", "http.request.uri", "http.host", "http.response.code",
              "http2.streamid", "http2.type", "http2.headers.method", "http2.headers.path", "http2.headers.authority",
              "http2.headers.status"]

    def __init__(self):
        self.rows = []
        self.errors = []
        self.tls = self.covered = 0

    def coverage(self, analyzer, randoms):
        for st in analyzer.files:
            for conn in st.conns:
                if conn.flow.sh_ts is not None:
                    self.tls += 1
                    if conn.flow.ch_rand in randoms:
                        self.covered += 1

    def run(self, tshark, path, name, flt, keyfile, ports):
        dfilter = "http.request || http.response || http2.type==1"
        user = ws_user_filter(flt)
        cmd = [tshark, "-r", path, "-n", "-o", "tls.keylog_file:" + keyfile]
        if ports:
            cmd += ["-o", "http.tls.port:" + ",".join(str(p) for p in sorted(ports | {443}))]
        for p in sorted(ports):
            cmd += ["-d", "tcp.port==%d,tls" % p]
        cmd += ["-Y", "(%s) && (%s)" % (user, dfilter) if user else dfilter, "-T", "fields", "-E", "separator=/t",
                "-E", "occurrence=a", "-E", "aggregator=|"]
        for f in self.FIELDS:
            cmd += ["-e", f]
        open_req = {}
        with tempfile.TemporaryFile() as err:
            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err, universal_newlines=True,
                                        errors="replace")
            except OSError as e:
                self.errors.append("%s: %s" % (name, e))
                return
            for line in proc.stdout:
                v = line.rstrip("\n").split("\t")
                if len(v) == len(self.FIELDS):
                    self.packet(name, v, open_req)
            proc.wait()
            if proc.returncode != 0:
                err.seek(0)
                msg = [m for m in err.read().decode("utf-8", "replace").splitlines()
                       if m.strip() and "Running as user" not in m]
                self.errors.append("%s: %s" % (name, msg[0] if msg else "tshark exit code %d" % proc.returncode))
        for q in open_req.values():
            for r in q:
                r["status"] = "no response"
                self.rows.append(r)

    def packet(self, name, v, open_req):
        first = lambda s: s.split("|")[-1]
        many = lambda s: s.split("|") if s else []
        ts = float(v[0])
        src, dst = (first(v[1] or v[2]), first(v[3])), (first(v[4] or v[5]), first(v[6]))
        stream = first(v[7])

        def request(key, method, uri, host):
            open_req.setdefault(key, []).append({
                "file": name, "ts": ts, "client": src, "server": dst, "method": method, "host": host,
                "path": clean_url(uri), "status": "", "reply_ms": ""})

        def response(key, code):
            if not code.isdigit() or 100 <= int(code) < 200:
                return
            q = open_req.get(key)
            r = q.pop(0) if q else {"file": name, "ts": ts, "client": dst, "server": src, "method": "", "host": "",
                                    "path": "(request not captured)", "reply_ms": ""}
            if q == []:
                open_req.pop(key, None)
            if r["method"]:
                r["reply_ms"] = round((ts - r["ts"]) * 1000.0, 1)
            r["status"] = code
            self.rows.append(r)
        uris, hosts = many(v[9]), many(v[10])
        for i, m in enumerate(many(v[8])):
            request((stream, None), m, uris[i] if i < len(uris) else "", hosts[i] if i < len(hosts) else "")
        for code in many(v[11]):
            response((stream, None), code)
        types, ids = many(v[13]), many(v[12])
        heads = [s for s, t in zip(ids, types) if t == "1"] if len(ids) == len(types) else ids
        paths, hosts = many(v[15]), many(v[16])
        for i, (s, m) in enumerate(zip(heads, many(v[14]))):
            request((stream, s), m, paths[i] if i < len(paths) else "", hosts[i] if i < len(hosts) else "")
        for s, code in zip(heads, many(v[17])):
            response((stream, s), code)

    def findings(self):
        groups = defaultdict(list)
        for r in self.rows:
            if r["status"] == "no response" or r["status"][:1] in "45":
                groups[(r["server"], r["status"])].append(r)
        F = []
        for ((ip, port), status), rs in groups.items():
            urls = Counter("%s %s" % (r["method"], r["path"]) for r in rs).most_common(2)
            ex = "; ".join("%s x%d" % u for u in urls)
            files = ", ".join(sorted(set(r["file"] for r in rs)))
            if status == "no response":
                F.append((5, len(rs), ip, "%s port %s sent no HTTP response to %d request(s) (decrypted): %s." % (
                    ip, port, len(rs), ex), files, ""))
            else:
                F.append((4 if status[0] == "5" else 2, len(rs), ip, "%s port %s returned HTTP %s for %d request(s) "
                          "(decrypted): %s." % (ip, port, status, len(rs), ex), files,
                          "%s && (http.response.code==%s || http2.headers.status==%s)   (needs the key file in "
                          "Wireshark)" % (ws(ip, "src"), status, status)))
        return F

    def section(self, top):
        L = ["DECRYPTED HTTP (with the session keys)",
             "  Keys match %d of %d completed TLS handshake(s) in the captures; %d HTTP request(s) decoded." % (
                 self.covered, self.tls, len(self.rows))]
        for e in self.errors:
            L.append("  tshark warning - %s" % e)
        if self.covered < self.tls:
            L.append("  The other connections stay encrypted: the capture did not record their keys.")
        if self.covered and not self.rows:
            L.append("  No HTTP found inside. Decoding needs full packets (Size of Packets = 0 in the Avi capture).")
        by = defaultdict(list)
        for r in self.rows:
            by[(r["server"], r["status"])].append(r)
        if by:
            L.append("  %-28s %-12s %8s %12s %12s" % ("Server", "Status", "Count", "Median ms", "Slowest ms"))
            for ((ip, port), status), rs in sorted(by.items(), key=lambda kv: (kv[0][0], kv[0][1]))[:top * 2]:
                t = [r["reply_ms"] for r in rs if r["reply_ms"] != ""]
                L.append("  %-28s %-12s %8d %12s %12s" % ("%s port %s" % (ip, port), status, len(rs),
                                                         "%.0f" % median(t) if t else "-", "%.0f" % max(t) if t else "-"))
            bad = [r for r in self.rows if r["status"] == "no response" or r["status"][:1] in "45"]
            slow = sorted((r for r in self.rows if r["reply_ms"] != "" and r["reply_ms"] >= REPLY[1]),
                          key=lambda r: -r["reply_ms"])
            for title, rs in (("Errors and missing responses", bad), ("Slowest requests", slow)):
                if rs:
                    L.append("  %s:" % title)
                    for r in rs[:top]:
                        L.append("    %s  %s:%s -> %s:%s  %s %s%s  %s%s" % (
                            datetime.datetime.fromtimestamp(r["ts"]).strftime("%H:%M:%S.%f")[:-3],
                            r["client"][0], r["client"][1], r["server"][0], r["server"][1], r["method"], r["host"],
                            r["path"], r["status"], "  %.0f ms" % r["reply_ms"] if r["reply_ms"] != "" else ""))
            L.append("  Only method, host, path, status and time are kept (http_requests.csv): no URL parameters,")
            L.append("  headers, cookies or bodies.")
        L.append("")
        return L

    def write_csv(self, out_dir):
        with open(os.path.join(out_dir, "http_requests.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["file", "time", "client", "client_port", "server", "server_port", "method", "host", "path",
                        "status", "reply_ms"])
            safe = lambda s: "'" + s if s[:1] in "=+-@" else s
            for r in sorted(self.rows, key=lambda r: r["ts"]):
                w.writerow([r["file"], datetime.datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                            r["client"][0], r["client"][1], r["server"][0], r["server"][1], safe(r["method"]),
                            safe(r["host"]), safe(r["path"]), r["status"], r["reply_ms"]])


def parse_flows(text):
    """--flow 10.1.1.5:51234 or 51234, comma-separated."""
    out = []
    for part in re.split(r"[,\s]+", text or ""):
        if part:
            ip, _, port = part.rpartition(":")
            out.append((str(ipaddress.ip_address(ip.strip("[]"))) if ip else None, int(port)))
    return out


# ================================================================ reporting
def median(values):
    v = sorted(values)
    if not v:
        return None
    m = len(v) // 2
    return v[m] if len(v) % 2 else (v[m - 1] + v[m]) / 2.0


def guess_client(conn):
    if conn.client is not None:
        return conn.client, [e for e in conn.key if e != conn.client][0]
    a, b = conn.key
    if conn.synack_ts is not None:
        srv = a if conn.dirs[a].syn and conn.dirs[a].syn_seq is not None else b
        return (b, a) if srv == a else (a, b)
    return (a, b) if a[1] > b[1] else (b, a)        # the lower port is usually the server


def conn_status(conn, client, server, file_end):
    c, s = conn.dirs[client], conn.dirs[server]
    near_end = file_end is not None and conn.last_ts is not None and conn.last_ts >= file_end - CAPTURE_END_GRACE
    if conn.client is None:
        return "mid-stream (start not captured)"
    if conn.synack_ts is not None:
        if conn.est_ts is not None or conn.data_seen:
            return "established"
        if any(k == "abort_handshake" for (_, k) in conn.rst_events):
            return "client reset during handshake"
        return "capture ended during handshake" if near_end else "handshake not completed"
    if any(k == "refused" for (_, k) in conn.rst_events):
        return "refused"
    if s.pkts and s.data_segs:
        return "established (SYN-ACK not captured)"
    if near_end and c.syn_retrans == 0:
        return "capture ended during handshake"
    return "no answer"


# ==================================================================== summary
IPX = r"[0-9A-Fa-f:.]*[0-9A-Fa-f]"
# (pattern in a finding, health check, side at fault, what is wrong, why the capture says so, what to check next)
RULES = [(re.compile(a), b, c, d, e, f) for a, b, c, d, e, f in [
    (r"did not answer (?P<n>\d+) of (?P<t>\d+) connection attempt\(s\) on port (?P<o>\w+)", "connect", "server",
     "is not answering connection requests", "SYN packets were sent to it and no SYN-ACK came back.",
     "Check that {ip} is up, and that traffic to port {o} is allowed all the way to it."),
    (r"refused (?P<n>\d+) of (?P<t>\d+) connection attempt\(s\) on port (?P<o>\w+)", "connect", "server",
     "is refusing connections", "It answered the SYN with RST, so TCP never connected.",
     "Check the service on port {o} on {ip} at those times."),
    (r"reset (?P<n>\d+) established connection\(s\) with (?P<p>%s) on port (?P<o>\w+)" % IPX, "reset", "role",
     "is resetting connections that were already working", "It sent RST in the middle of open connections with {p}.",
     "Check the application log and the timeout settings on {ip} at those times."),
    (r"reset (?P<n>\d+) connection\(s\) with (?P<p>%s) on port (?P<o>\w+) during the handshake" % IPX, "reset", "role",
     "is dropping connections just after they are accepted", "It sent RST straight after receiving the SYN-ACK from {p}.",
     "Check what opens these connections on {ip} (health probe, scanner or client timeout)."),
    (r"did not complete (?P<n>\d+) handshake\(s\) with (?P<p>%s) on port (?P<o>\w+)" % IPX, "connect", "network",
     "connection setup is not completing", "The SYN-ACK was sent, but the final ACK never came.",
     "Check the return path from {p} to the client."),
    (r"advertised a zero receive window (?P<z>\d+) time\(s\) on (?P<n>\d+) connection\(s\) with (?P<p>%s):" % IPX,
     "reply", "role", "cannot keep up with the data it receives",
     "Its receive window dropped to zero {z} time(s), so {p} had to stop sending.",
     "Check CPU, memory and the application on {ip}."),
    (r"ended (?P<n>\d+) TLS handshake\(s\) with (?P<p>%s) \(port (?P<o>\w+)\) with a fatal '(?P<a>[^']+)' alert" % IPX,
     "tls", "role", "is rejecting the TLS handshake", "It sent the fatal TLS alert '{a}' to {p}.",
     "Check the certificate, CA chain, TLS version and ciphers between {ip} and {p}."),
    (r"returned HTTP (?P<a>5\d\d) (?:(?P<n>\d+) time|for (?P<m>\d+) request)", "reply", "server",
     "is returning HTTP {a} errors", "The connection works; the error is in the HTTP response it sends.",
     "Check the application behind {ip}. If {ip} is a VIP, check its pool."),
    (r"reported '(?P<a>[^']+)' (?P<n>\d+) time\(s\) for traffic to", "connect", "network",
     "cannot be reached properly", "A device on the path reported '{a}' for traffic to it.",
     "Check routing and MTU on the path to {ip}."),
    (r"^Packet loss or delay from (?P<c>%s) to (?P<p>%s): (?P<w>.*?)\. Data or" % (IPX, IPX), "loss", "network",
     "packets are being lost or delayed", "{w}.", "Check the links, vNICs and firewalls between {c} and {p}."),
    (r"port (?P<o>\w+) sent no Server Hello on (?P<n>\d+) of (?P<t>\d+) TLS connection\(s\) from (?P<p>%s).*?and never "
     r"acknowledged.*Waited (?P<w>.*)\.$" % IPX, "tls", "network", "is not receiving the Client Hello",
     "TCP connected, but the Client Hello was never acknowledged. Waited {w}.",
     "Check MTU and firewalls on the path to {ip}: small packets pass, the larger Client Hello does not."),
    (r"port (?P<o>\w+) sent no Server Hello on (?P<n>\d+) of (?P<t>\d+) TLS connection\(s\) from (?P<p>%s).*Waited "
     r"(?P<w>.*)\. Check" % IPX, "tls", "server", "is not sending a Server Hello",
     "TCP connected and it acknowledged the Client Hello, but no TLS reply followed. Waited {w}.",
     "Check the TLS service and its log on {ip} at those times."),
    (r"port (?P<o>\w+) closed (?P<n>\d+) of (?P<t>\d+) TLS connection\(s\) from (?P<p>%s) without sending" % IPX, "tls",
     "server", "is closing the connection instead of starting TLS",
     "It closed the connection after the Client Hello, without a Server Hello or a TLS alert.",
     "Check the TLS service on {ip}, port {o}: certificate binding, SNI and allowed TLS versions."),
    (r"port (?P<o>\w+) did not finish the TLS handshake on (?P<n>\d+) of (?P<t>\d+) TLS connection\(s\) from (?P<p>%s).*"
     r"Waited (?P<w>.*)\.$" % IPX, "tls", "server", "is not finishing the TLS handshake",
     "The client sent its keys and Finished, but the server's Finished never came. Waited {w}.",
     "Check the TLS service on {ip}, including client certificate checks."),
    (r"^The client side \((?P<p>%s).*?\) did not finish the TLS handshake on (?P<n>\d+) of (?P<t>\d+) TLS connection\(s\) "
     r"to (?P<s>%s) port (?P<o>\w+)" % (IPX, IPX), "tls", "client", "is not finishing the TLS handshake",
     "The Server Hello arrived, but the client's keys and Finished never came.",
     "Check the client on {ip}: does it trust the certificate it was sent?"),
    (r"^The client side \((?P<p>%s).*?\) closed (?P<n>\d+) TLS connection\(s\) to (?P<s>%s) port (?P<o>\w+)" % (IPX, IPX),
     "tls", "client", "is leaving after it sees the server's certificate",
     "It closed the connection right after the Server Hello, without a TLS alert.",
     "Check the client on {ip}: does it trust the certificate it was sent?"),
    (r"port (?P<o>\w+) sent no HTTP response to (?P<n>\d+) request\(s\) \(decrypted\): (?P<w>.*)\.$", "reply", "server",
     "is not answering requests", "The request was delivered, but no HTTP response came back: {w}.",
     "Check the application log behind {ip} for these requests."),
    (r"port (?P<o>\w+) did not answer the last request on (?P<n>\d+) connection\(s\) from (?P<p>%s).*Waited (?P<w>.*)\.$"
     % IPX, "reply", "server", "is not answering requests",
     "The connection was fine, but the last request got no reply. Waited {w}.",
     "Check the application behind {ip} at those times."),
    (r"did not close its side promptly after (?P<p>%s) sent FIN \(port (?P<o>\w+)\).*? on (?P<n>\d+)" % IPX, "close",
     "role", "is leaving connections half-closed", "{p} sent FIN, but {ip} did not send its own FIN in time.",
     "Check the idle timeout and connection handling on {ip}."),
    (r"^(?P<a>\w+) network latency to \S+(?P<b> \(client side\))?: (?P<w>.*?) round trip", "latency", "network",
     "has a slow network path", "The network round trip to it is {w} ({a}).", "Check the network path to {ip}."),
    (r"^The network towards \S+ slowed down during the capture: (?P<w>the round trip rose .*?) \((?P<c>%s) -> (?P<s>%s) port "
     r"(?P<o>\w+)" % (IPX, IPX), "latency", "network", "had a network slowdown",
     "During the capture {w}.", "Check the network path to {ip} for that period."),
    (r"^(?P<a>\w+) response time from \S+ port (?P<o>\w+): (?P<w>median .*?) \((?P<k>\d+) .*?(?P<fast>is fast)?(?= \(|$)",
     "latency", "server", "is slow to reply", "{a} response time: {w}.",
     "Check the load and the application on {ip}. If {ip} is a VIP, check its backend."),
    (r"^(?P<a>\w+) TLS setup time from \S+ port (?P<o>\w+): (?P<w>\S+ \S+)", "latency", "server",
     "is slow to set up TLS", "{a} time from Client Hello to Server Hello: {w}.", "Check the CPU load on {ip}."),
]]
def many(n, word):
    return "%s %s%s" % (format(n, ","), word, "" if n == 1 else "s")


SILENT = ("is not sending a Server Hello", "is not receiving the Client Hello", "is not finishing the TLS handshake",
          "is not answering requests", "is slow to reply")
CHECKS = [("connect", "TCP connect"), ("tls", "TLS handshake"), ("reply", "Server reply"), ("latency", "Latency"),
          ("reset", "Resets"), ("loss", "Packet loss"), ("close", "Connection close")]


class Summary(object):
    """The answer first: which IP, what is wrong, why, and what to check. Built only from the findings."""
    def __init__(self, report, trace=None):
        self.rep = report
        self.conns = sum(len(st.conns) for st in report.an.files)
        self.clients = defaultdict(Counter)
        self.first_pair = None
        self.reqs = Counter()
        for _f, conn, client, server, _s in report.flows.stage_rows:
            self.clients[(ipstr(server[0]), str(server[1]))][ipstr(client[0])] += 1
            self.reqs[ipstr(server[0])] += conn.flow.nreq
        if self.clients:
            (srv, port), c = max(self.clients.items(), key=lambda kv: sum(kv[1].values()))
            self.first_pair = (c.most_common(1)[0][0], srv, port)
        self.problems, self.minor = [], []
        self.state = dict((k, 0) for k, _n in CHECKS)
        self.trace_note = ""
        for f in report.findings:
            self.add(f)
        self.link()
        if trace:
            self.add_trace(trace)
        self.problems.sort(key=lambda p: (0 if p.get("trace") else 1, -p["score"]))
        self.level = "nodata" if not self.conns else "ok"
        if self.problems:
            self.level = "problem" if any(p["level"] == "problem" for p in self.problems) else "warning"

    def add(self, f):
        sev, n, blamed, text, _files, wf = f
        for rx, check, side, title, why, nxt in RULES:
            m = rx.search(text)
            if m:
                break
        else:
            if sev >= 2:
                self.minor.append(text)
            return
        g = dict((k, v) for k, v in m.groupdict().items() if v is not None)
        self.state[check] = max(self.state[check], sev)
        if sev < 3:
            if sev == 2:
                self.minor.append(text)
            return
        ip = blamed
        if side == "network" and "c" in g:
            ip = g["p"] if check == "loss" else blamed
        if check == "connect" and title.startswith("connection setup"):
            ip = g["p"]
        g["ip"], port = ip, g.get("o", "")
        num = lambda k: int(g[k]) if g.get(k, "").isdigit() else None
        cnt, total = num("n") or num("m"), num("t")
        as_server = sum(sum(c.values()) for (s, _p), c in self.clients.items() if s == ip)
        as_client = sum(c[ip] for c in self.clients.values())
        if side == "role":
            side = "server" if as_server >= as_client else "client"
        peer = g.get("p", "")
        if side == "client":
            client, server = ip, g.get("s", peer)
        else:
            client, server = (peer if peer != ip else ""), ip
            if check == "loss":
                client = g["c"]
            if check == "latency" and as_client > as_server:
                client, server = ip, g.get("s", "")
        if not client:
            c = self.clients.get((server, port)) or next((c for (s, _p), c in self.clients.items() if s == server), None)
            client = c.most_common(1)[0][0] if c else ""
        if not server:
            server = next((s for (s, _p), c in self.clients.items() if client in c), "")
        g.setdefault("p", client if ip == server else server)
        if total is None and cnt is not None and port and check != "reply":
            total = sum(self.clients.get((server, port), {}).values()) or None
            if total is not None and total < cnt:
                total = None
        if title.startswith("is returning HTTP") and cnt and self.reqs[ip] >= cnt:
            total = self.reqs[ip]
            if cnt >= 0.1 * total:
                sev = 4
                self.state[check] = max(self.state[check], sev)
        same = [p for p in self.problems if p["ip"] == ip and p["title"] == title.format(**g) and p["port"] == port]
        if same:                                             # same problem towards another peer: count it together
            p = same[0]
            if cnt and p["count"] and check != "latency" and "decrypted" not in text:
                p["count"] += cnt
                p["peers"].add(g["p"])
                self.rate(p, sev)
            return
        p = {"ip": ip, "port": port, "side": side, "check": check, "title": title.format(**g), "why": why.format(**g).replace("; then it was still open when the capture ended", ", and it was still "
                                                                                           "waiting when the capture ended"),
             "next": nxt.format(**g), "count": cnt, "total": total, "client": client, "server": server,
             "filter": wf, "peers": set([g["p"]]), "also": [], "sev": sev, "when": self.when(check, ip, title)}
        if check == "latency" and side == "server" and "is fast" in text:
            p["why"] += " The network to it is fast, so the delay is not on the network."
        self.rate(p, sev)
        self.problems.append(p)

    @staticmethod
    def rate(p, sev):
        share = min(1.0, p["count"] / float(p["total"])) if p["count"] and p["total"] else 0.3
        volume = 0.3 + 0.7 * min(1.0, math.log10((p["count"] or 5) + 1) / 1.5)
        p["score"] = {5: 100, 4: 60, 3: 30}.get(sev, 10) * (0.4 + 0.6 * share) * volume
        rare = p["total"] and p["total"] >= 200 and share < 0.01
        p["level"] = "problem" if sev >= 4 and not rare else "warning"

    def when(self, check, ip, title):
        """Time range of the affected connections, to compare with the logs."""
        test = {"connect": lambda c, s: not s["ack"], "tls": lambda c, s: s["ch"] and s["tls"] is False,
                "reset": lambda c, s: s["rst"], "close": lambda c, s: s["fin1"]}.get(check)
        if check == "reply" and title == "is not answering requests":
            test = lambda c, s: c.flow.req_ts is not None
        if test is None:
            return ""
        ts = [conn.first_ts for _f, conn, client, server, s in self.rep.flows.stage_rows
              if ip in (ipstr(client[0]), ipstr(server[0])) and test(conn, s)]
        if not ts:
            return ""
        t = lambda x, f: datetime.datetime.fromtimestamp(x).strftime(f)
        a, b = min(ts), max(ts)
        return t(a, "%Y-%m-%d %H:%M:%S") + ("" if b - a < 1 else " to " + t(b, "%H:%M:%S"))

    def link(self):
        """Symptoms that follow from a bigger problem are shown under it, not as problems of their own: resent
        data when nothing gets through, and a reset or close by the peer of a silent server."""
        for p in [p for p in self.problems if p["check"] == "loss"]:
            q = next((q for q in self.problems if q["title"] in ("is not receiving the Client Hello",) and
                      set([q["client"], q["server"]]) == set([p["client"], p["ip"]])), None)
            if q:
                q["also"].append("The sender kept resending without success (%s)" % p["why"])
                self.problems.remove(p)
        for p in list(self.problems):
            for q in self.problems:
                if q is p or q["title"] not in SILENT or q["ip"] == p["ip"]:
                    continue
                if p["check"] in ("reset", "close") and q["ip"] in p["peers"] and p["ip"] in (q["peers"] | set([q["client"]])) \
                        and (p["count"] or 0) <= (q["count"] or p["count"] or 0):
                    q["also"].append("%s then %s (%s). This follows from the problem above." % (
                        p["ip"], "reset the connection" if p["check"] == "reset" else "closed it", many(p["count"] or 1, "connection")))
                    self.problems.remove(p)
                    break

    def add_trace(self, trace):
        for sev, n, seg, x in trace.problems()[:5]:
            if sev < 3:
                continue
            _s, where, what, why = seg.describe(x)
            ips = re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", what + " " + why) or [""]
            pair = self.first_pair or ("", "", "")
            where, why = where[:1].upper() + where[1:], why[:1].upper() + why[1:]
            p = {"ip": where, "port": "", "side": "network" if "between" in where.lower() else "server", "check": "connect",
                 "title": "", "why": why, "next": "", "count": n, "total": None, "client": pair[0], "server": pair[1],
                 "filter": "", "peers": set(ips), "also": [], "sev": sev, "when": "", "trace": True, "what": what}
            self.rate(p, sev)
            self.problems.append(p)
        if any(p.get("trace") for p in self.problems):
            # the trace already says where these fail; keep only findings about something else
            self.problems = [p for p in self.problems if p.get("trace") or p["check"] in ("latency", "loss", "reply")]
        else:
            self.trace_note = "Every traced connection was delivered both ways between the capture points."

    # ---------------------------------------------------------------- output
    HEAD = {"problem": "PROBLEM FOUND", "warning": "NEEDS ATTENTION", "ok": "NO SERIOUS PROBLEM FOUND",
            "nodata": "NO MATCHING TRAFFIC"}

    @staticmethod
    def headline(p):
        if p.get("trace"):
            return "%s: %s" % (p["ip"], p["what"])
        port = " port %s" % p["port"] if p["port"] and p["ip"] == p["server"] else ""
        role = {"server": " (server)", "client": " (client)"}.get(p["side"], "")
        if p["check"] == "loss":
            return "Between %s and %s: %s" % (p["client"], p["ip"], p["title"])
        return "%s%s%s %s" % (p["ip"], port, role, p["title"])

    @staticmethod
    def impact(p):
        if not p["count"] or p["check"] in ("latency", "loss"):
            return ""
        what = "request" if p["check"] == "reply" and "HTTP" in p["title"] + p["why"] else "connection"
        if p["total"]:
            pc = 100.0 * p["count"] / p["total"]
            return "%s of %s (%s%%)" % (format(p["count"], ","), many(p["total"], what), "%.0f" % pc if pc >= 1 else "under 1")
        return many(p["count"], what)

    def checks(self):
        tot = Counter()
        for c in self.rep.flows.stage.values():
            tot.update(c)
        out = []
        for k, name in CHECKS:
            sev = self.state[k]
            mine = [p for p in self.problems if p["check"] == k]
            if mine and sev >= 4 and all(p["level"] != "problem" for p in mine):
                sev = 3
            st = "fail" if sev >= 4 else "warn" if sev >= 2 else "ok"
            detail = ""
            if k == "connect":
                detail = "%d of %d connected" % (tot["ack"], tot["n"]) if tot["n"] else ""
            elif k == "tls":
                detail = "%d of %d completed" % (tot["tls"], tot["ch"]) if tot["ch"] else "no TLS seen"
            elif k == "reply":
                detail = "%d of %d answered" % (tot["reply"], tot["reply?"]) if tot["reply?"] else "no requests seen"
            elif k == "reset":
                detail = many(sum(1 for x in self.rep.flows.stage_rows if x[4]["rst"] and x[4]["ack"]),
                              "open connection") + " ended by RST"
            elif k == "latency":
                detail = "within normal limits" if sev < 2 else "above normal"
            elif k == "loss":
                detail = "nothing significant" if sev < 2 else "resent or missing data"
            elif k == "close":
                detail = many(tot["fin1"], "connection") + " closed by one side only"
            errors = sum(p["count"] or 0 for p in mine if "HTTP 5" in p["title"])
            if errors:
                detail += ", %d with an HTTP error" % errors
            if not self.conns:
                detail = ""
            if (k == "tls" and not tot["ch"] or k == "reply" and not tot["reply?"] or not self.conns) and st == "ok":
                st = "na"
            out.append({"key": k, "name": name, "state": st, "detail": detail})
        return out

    def explain(self):
        if self.level == "nodata":
            return "No TCP connection matched. Check the IPs and port, and that the capture covers the right side."
        if self.level == "ok":
            return "%s Checked %s for refused or unanswered connections, resets, TLS failures, missing replies, delay " \
                   "and packet loss.%s If users still see errors, look at the application or capture another point." % (
                       self.trace_note or "The network, TCP and TLS look healthy.", many(self.conns, "connection"),
                       " Small things worth knowing are listed below." if self.minor else "")
        return ""

    def as_dict(self):
        out = []
        for p in self.problems[:6]:
            out.append({"level": p["level"], "headline": self.headline(p), "ip": p["ip"], "port": p["port"],
                        "side": p["side"], "why": p["why"], "next": p["next"], "impact": self.impact(p),
                        "when": p["when"], "client": p["client"], "server": p["server"], "filter": p["filter"],
                        "also": p["also"][:3]})
        return {"version": VERSION, "level": self.level, "status": self.HEAD[self.level], "explain": self.explain(),
                "connections": self.conns, "packets": sum(st.packets for st in self.rep.an.files),
                "pair": list(self.first_pair or ("", "", "")), "problems": out,
                "more": max(0, len(self.problems) - 6), "checks": self.checks(), "minor": self.minor[:4]}

    def lines(self):
        d = self.as_dict()
        L = ["SUMMARY", "  %s" % d["status"], ""]
        if d["explain"]:
            L += ["  " + d["explain"], ""]
        for i, p in enumerate(d["problems"]):
            if i == 1:
                L += ["  Also found:", ""]
            L.append("  %d. %s" % (i + 1, p["headline"]))
            for k, v in (("Why", p["why"]), ("Affected", p["impact"]), ("When", p["when"]), ("Check next", p["next"])):
                if v:
                    L.append("     %-11s: %s" % (k, v))
            for a in p["also"]:
                L.append("     %-11s: %s" % ("Note", a))
            if p["filter"]:
                L.append("     %-11s: %s" % ("Wireshark", p["filter"]))
            L.append("")
        if d["more"]:
            L += ["  ... %d more under FINDINGS" % d["more"], ""]
        if d["minor"]:
            L.append("  Minor notes:")
            L += ["     - %s" % m for m in d["minor"]] + [""]
        L.append("  Health check:")
        words = {"ok": "OK", "warn": "ATTENTION", "fail": "PROBLEM", "na": "-"}
        for c in d["checks"]:
            L.append("     %-17s %-10s %s" % (c["name"], words[c["state"]], c["detail"]))
        L.append("")
        return L


class Report(object):
    def __init__(self, analyzer):
        self.an = analyzer
        self.rows = []
        self.findings = []
        self.ipstats = defaultdict(lambda: defaultdict(int))
        self.cross = []
        self.dircount = defaultdict(lambda: defaultdict(int))   # (file, sender, receiver) -> counters
        self.ws = {}                                            # file -> tshark result
        self.ws_version = None
        self.flows = None
        self.decrypted = None

    def build(self):
        attempts = defaultdict(int)
        agg = defaultdict(lambda: {"n": 0, "extra": 0, "files": set(), "ports": set(), "peers": set()})
        loss = defaultdict(lambda: defaultdict(int))
        loss_files = defaultdict(set)
        rtts = defaultdict(list)

        def add(cat, blamed, peer=None, port=None, n=1, extra=0, file=None, group_port=True):
            k = (cat, blamed, peer if peer else None, port if group_port else None)
            a = agg[k]
            a["n"] += n
            a["extra"] += extra
            if file:
                a["files"].add(file)
            if port:
                a["ports"].add(port)
            if peer:
                a["peers"].add(peer)

        for st in self.an.files:
            for conn in st.conns:
                client, server = guess_client(conn)
                c, s = conn.dirs[client], conn.dirs[server]
                cip, sip, port = ipstr(client[0]), ipstr(server[0]), server[1]
                status = conn_status(conn, client, server, st.last_ts)
                fname = os.path.basename(st.name)
                rtt = None
                if conn.syn_ts is not None and conn.synack_ts is not None and conn.synack_ts >= conn.syn_ts:
                    rtt = (conn.synack_ts - conn.syn_ts) * 1000.0
                    rtts[sip].append(rtt)
                ist_c, ist_s = self.ipstats[cip], self.ipstats[sip]
                ist_c["connections_as_client"] += 1
                ist_s["connections_as_server"] += 1
                if conn.client is not None:
                    attempts[(sip, port)] += 1
                if status == "no answer":
                    add("no_answer", sip, port=port, extra=c.syn_retrans, file=fname)
                    ist_s["syn_not_answered"] += 1
                elif status == "refused":
                    add("refused", sip, port=port, file=fname)
                    ist_s["connections_refused"] += 1
                elif status == "handshake not completed":
                    add("no_final_ack", cip, sip, port, file=fname)
                    ist_c["handshakes_not_completed"] += 1
                if status.startswith("established") and c.syn_retrans:
                    add("syn_retry", sip, port=port, extra=c.syn_retrans, file=fname)
                seen_rst = set()
                tls_fatal_by = set(ep for (ep, level, _d) in conn.tls_alerts if level == 2)
                for ep, kind in conn.rst_events:
                    if (ep, kind) in seen_rst or kind == "refused" or ep in tls_fatal_by:
                        continue
                    seen_rst.add((ep, kind))
                    other = server if ep == client else client
                    who, peer_ip = ipstr(ep[0]), ipstr(other[0])
                    if kind == "after_fin":
                        add("rst_after_fin", who, peer_ip, port, file=fname)
                    elif kind == "abort_handshake":
                        add("abort_handshake", who, peer_ip, port, file=fname)
                        self.ipstats[who]["resets_sent"] += 1
                    else:
                        add("abort", who, peer_ip, port, file=fname)
                        self.ipstats[who]["resets_sent"] += 1
                for sender, receiver in ((client, server), (server, client)):
                    dd, rr = conn.dirs[sender], conn.dirs[receiver]
                    sip_, rip_ = ipstr(sender[0]), ipstr(receiver[0])
                    lk = loss[(sip_, rip_)]
                    lk["data"] += dd.data_segs
                    lk["retrans"] += dd.retrans + dd.ooo
                    lk["gaps"] += dd.gaps
                    lk["gap_bytes"] += dd.gap_bytes
                    lk["dupacks"] += rr.dupacks
                    if dd.retrans + dd.ooo or dd.gaps:
                        loss_files[(sip_, rip_)].add(fname)
                    self.ipstats[sip_]["retransmissions_sent"] += dd.retrans + dd.ooo
                    self.ipstats[rip_]["duplicate_acks_sent"] += rr.dupacks
                    if dd.zero_win:
                        add("zero_window", sip_, rip_, None, n=1, extra=dd.zero_win, file=fname, group_port=False)
                        self.ipstats[sip_]["zero_window_events"] += dd.zero_win
                    dc = self.dircount[(st.name, sip_, rip_)]
                    dc["retrans"] += dd.retrans + dd.ooo
                    dc["dupack"] += dd.dupacks
                    dc["zerowin"] += dd.zero_win
                    dc["lost"] += dd.gaps
                    dc["rst"] += dd.rst
                for ep, level, desc in conn.tls_alerts:
                    if level != 2:
                        continue
                    other = server if ep == client else client
                    name = TLS_ALERTS.get(desc, "alert %d" % desc)
                    add("tls:" + name, ipstr(ep[0]), ipstr(other[0]), other[1] if ep == client else ep[1],
                        file=fname)
                    self.ipstats[ipstr(ep[0])]["tls_fatal_alerts_sent"] += 1
                    self.dircount[(st.name, ipstr(ep[0]), ipstr(other[0]))]["tls_fatal"] += 1
                for (ep, code), n in conn.http.items():
                    other = server if ep == client else client
                    if code >= 400:
                        self.dircount[(st.name, ipstr(ep[0]), ipstr(other[0]))]["http_err"] += n
                    if code >= 500:
                        add("http5:%d" % code, ipstr(ep[0]), ipstr(other[0]), ep[1], n=n, file=fname)
                        self.ipstats[ipstr(ep[0])]["http_5xx_sent"] += n
                    elif code >= 400:
                        add("http4:%d" % code, ipstr(ep[0]), ipstr(other[0]), ep[1], n=n, file=fname)
                        self.ipstats[ipstr(ep[0])]["http_4xx_sent"] += n
                self.rows.append(self.conn_row(st, conn, client, server, status, rtt))

        for st in self.an.files:
            for ev in st.icmp:
                add("icmp:" + ev["text"] + ("|%s" % ev["mtu"] if ev["mtu"] else ""), ev["dst"],
                    ev["reporter"], ev["port"], file=os.path.basename(st.name))
                self.ipstats[ev["dst"]]["icmp_errors_about"] += 1

        self.make_findings(agg, attempts, loss, rtts, loss_files)
        self.flows = FlowReport(self.an)
        self.add_findings(self.flows.findings())
        self.cross_capture()

    def conn_row(self, st, conn, client, server, status, rtt):
        c, s = conn.dirs[client], conn.dirs[server]
        rsts = []
        for ep, kind in conn.rst_events:
            label = "%s (%s)" % ("client" if ep == client else "server", kind.replace("_", " "))
            if label not in rsts:
                rsts.append(label)
        fins = ["client" if ep == client else "server" for ep in conn.fin_by]
        alerts = []
        for ep, level, desc in conn.tls_alerts:
            alerts.append("%s %s %s" % ("client" if ep == client else "server",
                                        "fatal" if level == 2 else "warning",
                                        TLS_ALERTS.get(desc, str(desc))))
        http = ["%s %d x%d" % ("server" if ep == server else "client", code, n)
                for (ep, code), n in sorted(conn.http.items(), key=lambda kv: kv[0][1])]
        start = datetime.datetime.fromtimestamp(conn.first_ts).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] \
            if conn.first_ts else ""
        return {
            "file": os.path.basename(st.name), "client": epstr(client), "server": epstr(server),
            "sni": conn.sni or "", "start": start,
            "duration_s": round((conn.last_ts or 0) - (conn.first_ts or 0), 3), "status": status,
            "handshake_ms": round(rtt, 2) if rtt is not None else "",
            "client_packets": c.pkts, "server_packets": s.pkts,
            "client_bytes": c.bytes, "server_bytes": s.bytes,
            "client_retransmissions": c.retrans + c.ooo, "server_retransmissions": s.retrans + s.ooo,
            "client_syn_retries": c.syn_retrans,
            "client_dup_acks": c.dupacks, "server_dup_acks": s.dupacks,
            "client_zero_window": c.zero_win, "server_zero_window": s.zero_win,
            "client_bytes_not_captured": c.gap_bytes, "server_bytes_not_captured": s.gap_bytes,
            "reset_by": "; ".join(rsts), "fin_by": "; ".join(fins),
            "tls_alerts": "; ".join(alerts), "http_status": "; ".join(http),
            "first_request": conn.first_request or "",
            "wireshark_filter": "%s && tcp.port==%d && %s && tcp.port==%d" % (
                ws(ipstr(client[0])), client[1], ws(ipstr(server[0])), server[1]),
        }

    @staticmethod
    def ws_filter(cat, b, peer, port):
        """Wireshark display filter that shows the packets behind a finding."""
        if cat == "no_answer":
            return "%s && tcp.dstport==%s && tcp.flags.syn==1 && tcp.flags.ack==0" % (ws(b, "dst"), port)
        if cat == "refused":
            return "%s && tcp.srcport==%s && tcp.flags.reset==1" % (ws(b, "src"), port)
        if cat in ("abort", "abort_handshake", "rst_after_fin") and peer:
            return "%s && %s && tcp.port==%s && tcp.flags.reset==1" % (ws(b, "src"), ws(peer, "dst"), port)
        if cat == "no_final_ack" and peer:
            return "%s && %s && tcp.port==%s && tcp.flags.syn==1" % (ws(b), ws(peer), port)
        if cat == "syn_retry":
            return "%s && tcp.dstport==%s && tcp.flags.syn==1 && tcp.analysis.retransmission" % (ws(b, "dst"), port)
        if cat == "zero_window" and peer:
            return "%s && %s && tcp.analysis.zero_window" % (ws(b, "src"), ws(peer, "dst"))
        if cat.startswith("tls:"):
            num = TLS_ALERT_NUM.get(cat[4:])
            return "%s && tls.alert_message%s" % (ws(b, "src"), (".desc==%d" % num) if num is not None else "")
        if cat.startswith("http5:") or cat.startswith("http4:"):
            return "%s && http.response.code==%s" % (ws(b, "src"), cat[6:])
        if cat.startswith("icmp:") and peer:
            return "%s && %s" % ("icmpv6" if ":" in peer else "icmp", ws(peer, "src"))
        return ""

    def make_findings(self, agg, attempts, loss, rtts, loss_files):
        F = []

        def files(a):
            return ", ".join(sorted(a["files"]))

        for (cat, blamed, peer, port), a in agg.items():
            n = a["n"]
            wf = self.ws_filter(cat, blamed, peer, port)
            if cat == "no_answer":
                tot = attempts.get((blamed, port), n)
                F.append((5, n, blamed, "%s did not answer %d of %d connection attempt(s) on port %s "
                          "(SYN sent, no SYN-ACK%s). The host or service is down, or packets are dropped before "
                          "reaching it (firewall / DFW / routing)." % (
                              blamed, n, tot, port, ", %d SYN retries" % a["extra"] if a["extra"] else ""),
                          files(a), wf))
            elif cat == "refused":
                tot = attempts.get((blamed, port), n)
                F.append((5, n, blamed, "%s refused %d of %d connection attempt(s) on port %s (answered SYN "
                          "with RST)." % (blamed, n, tot, port), files(a), wf))
            elif cat == "abort":
                F.append((4, n, blamed, "%s reset %d established connection(s) with %s on port %s (RST in "
                          "the middle of the connection)." % (blamed, n, peer, port), files(a), wf))
            elif cat == "abort_handshake":
                F.append((3, n, blamed, "%s reset %d connection(s) with %s on port %s during the handshake "
                          "(after receiving the SYN-ACK)." % (blamed, n, peer, port), files(a), wf))
            elif cat == "no_final_ack":
                F.append((3, n, "%s <-> %s" % (blamed, peer), "%s did not complete %d handshake(s) with %s "
                          "on port %s (SYN-ACK sent, no final ACK seen). The SYN-ACK may be lost on the way back "
                          "to %s, or %s gave up." % (blamed, n, peer, port, blamed, blamed), files(a), wf))
            elif cat == "syn_retry":
                F.append((2, n, blamed, "%s answered only after SYN retries on %d connection(s) on port %s "
                          "(%d retries in total). Early SYNs or SYN-ACKs were lost, or %s was slow to accept." % (
                              blamed, n, port, a["extra"], blamed), files(a), wf))
            elif cat == "rst_after_fin":
                F.append((1, n, blamed, "%s closed %d connection(s) with %s using RST after FIN (normally "
                          "harmless)." % (blamed, n, peer), files(a), wf))
            elif cat == "zero_window":
                F.append((3, n, blamed, "%s advertised a zero receive window %d time(s) on %d connection(s) "
                          "with %s: the application on %s is not reading data fast enough (busy or slow host)." % (
                              blamed, a["extra"], n, peer, blamed), files(a), wf))
            elif cat.startswith("tls:"):
                name = cat[4:]
                hint = TLS_HINTS.get(name, "")
                F.append((4, n, blamed, "%s ended %d TLS handshake(s) with %s (port %s) with a fatal '%s' "
                          "alert%s." % (blamed, n, peer, port, name, (": " + hint) if hint else ""), files(a), wf))
            elif cat.startswith("http5:"):
                F.append((3, n, blamed, "%s returned HTTP %s %d time(s) to %s." % (blamed, cat[6:], n, peer),
                          files(a), wf))
            elif cat.startswith("http4:"):
                F.append((1, n, blamed, "%s returned HTTP %s %d time(s) to %s." % (blamed, cat[6:], n, peer),
                          files(a), wf))
            elif cat.startswith("icmp:"):
                text, _, mtu = cat[5:].partition("|")
                sev = 4 if "TTL" not in text and "hop limit" not in text else 3
                extra = (" A link on the path only carries packets up to %s bytes: check MTU (overlay / "
                         "Geneve adds 50+ bytes)." % mtu) if mtu else ""
                F.append((sev, n, blamed, "%s reported '%s' %d time(s) for traffic to %s (port %s).%s" % (
                    peer, text, n, blamed, port, extra), files(a), wf))

        for (snd, rcv), lk in loss.items():
            r, data, gaps, dup = lk["retrans"], lk["data"], lk["gaps"], lk["dupacks"]
            if not r and not gaps:
                continue
            pct = 100.0 * r / data if data else 0.0
            if r and ((pct >= 1.0 and r >= 3) or r >= 50):
                sev = 3
            elif r >= 3 or gaps >= 3:
                sev = 2
            else:
                sev = 1
            parts = []
            if r:
                parts.append("%s retransmitted %d of %d data segments (%.1f%%)" % (snd, r, data, pct))
            if dup:
                parts.append("%s sent %d duplicate ACKs" % (rcv, dup))
            if gaps:
                parts.append("%s bytes of data from %s never reached the capture point (%d gap(s))" % (
                    format(lk["gap_bytes"], ","), snd, gaps))
            F.append((sev, max(r, gaps), "path %s -> %s" % (snd, rcv),
                      "Packet loss or delay from %s to %s: %s. Data or its ACKs are being lost between the two "
                      "hosts, or %s is slow to acknowledge." % (snd, rcv, "; ".join(parts), rcv),
                      ", ".join(sorted(loss_files.get((snd, rcv), ()))),
                      "%s && %s && (tcp.analysis.retransmission || tcp.analysis.out_of_order || "
                      "tcp.analysis.lost_segment || tcp.analysis.duplicate_ack)" % (ws(snd), ws(rcv))))

        F.sort(key=lambda f: (-f[0], -f[1]))
        self.findings = F

    def add_findings(self, more):
        self.findings = sorted(self.findings + more, key=lambda f: (-f[0], -f[1]))

    def cross_capture(self):
        xs = self.an.xseg
        names = [st.name for st in self.an.files if xs.get(st.name)]
        out = []
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                common = set(xs[a]) & set(xs[b])
                for key in common:
                    for x, y in ((a, b), (b, a)):
                        for sender, segs in xs[x][key].items():
                            other = xs[y][key].get(sender)
                            if not other:
                                continue
                            ivs = sorted(other)
                            merged = []
                            for s, l in ivs:
                                e = s + l
                                if merged and s <= merged[-1][1]:
                                    if e > merged[-1][1]:
                                        merged[-1][1] = e
                                else:
                                    merged.append([s, e])
                            starts = [m[0] for m in merged]
                            lo, hi = merged[0][0], merged[-1][1]
                            missing = 0
                            missing_bytes = 0
                            for s, l in set(segs):
                                if s < lo or s + l > hi:
                                    continue
                                j = bisect.bisect_right(starts, s) - 1
                                if j < 0 or s + l > merged[j][1]:
                                    missing += 1
                                    missing_bytes += l
                            if missing:
                                receiver = key[0] if key[1] == sender else key[1]
                                out.append({"seen_in": os.path.basename(x), "missing_in": os.path.basename(y),
                                            "from": epstr(sender), "to": epstr(receiver),
                                            "segments": missing, "bytes": missing_bytes})
        out.sort(key=lambda r: -r["segments"])
        self.cross = out

    # -------------------------------------------------------------- output
    def text(self, flt, top, trace=None, trace_top=6):
        L = []
        L.append("%s  v%s   %s" % (TOOL_NAME.upper(), VERSION, datetime.datetime.now().strftime("%Y-%m-%d %H:%M")))
        L.append("Filter: %s" % flt.describe())
        L.append("")
        self.summary = Summary(self, trace)
        L.extend(self.summary.lines())
        L.append("CAPTURES")
        for st in self.an.files:
            span = ""
            if st.first_ts and st.last_ts:
                span = "%s to %s (%.0f s)" % (
                    datetime.datetime.fromtimestamp(st.first_ts).strftime("%Y-%m-%d %H:%M:%S"),
                    datetime.datetime.fromtimestamp(st.last_ts).strftime("%H:%M:%S"), st.last_ts - st.first_ts)
            L.append("  %s%s" % (("[%s] " % st.role) if st.role else "", st.name))
            L.append("    %s packets, %s matched the filter, %d TCP connection(s), %d ICMP error(s). %s" % (
                format(st.packets, ","), format(st.matched_packets, ","), len(st.conns), len(st.icmp), span))
            notes = []
            if st.decap:
                notes.append("%s packets decapsulated from Geneve/VXLAN" % format(st.decap, ","))
            if st.duplicates:
                notes.append("%s duplicate packets ignored (same packet captured twice)" % format(st.duplicates, ","))
            unknown = [lt for lt in st.linktypes if lt not in (0, 1, 12, 14, 101, 108, 113, 228, 229, 276)]
            if unknown:
                notes.append("unsupported link type(s) %s skipped" % ", ".join(map(str, sorted(unknown))))
            if st.error:
                notes.append("WARNING: %s" % st.error)
            for n in notes:
                L.append("    %s" % n)
        L.append("")

        if trace:
            L.append("TRACE RESULT (end to end)")
            L.extend(trace.summary_lines()[0])
            L.append("")
        if trace:
            L.extend(trace.section_lines(trace_top))

        if self.findings:
            L.append("FINDINGS WITHIN EACH CAPTURE (most serious first)" if trace else "FINDINGS (most serious first)")
            levels = {5: "CRITICAL", 4: "HIGH", 3: "MEDIUM", 2: "LOW", 1: "INFO"}
            shown = self.findings[:max(top, 1) * 2]
            # name the capture once at the top; under a finding only when it comes from a different capture
            counts = Counter(f[4] for f in shown if f[4])
            common = counts.most_common(1)[0][0] if counts else ""
            if common and len(counts) == 1:
                L.append("  Seen in: %s" % common)
            elif common:
                L.append("  Seen in: %s (unless another capture is named under a finding)" % common)
            if common:
                L.append("")
            for sev, n, blamed, text, files, wfilt in shown:
                L.append("  [%s] %s" % (levels.get(sev, sev), text))
                if files and files != common:
                    L.append("         seen in: %s" % files)
                if wfilt:
                    L.append("         Wireshark filter: %s" % wfilt)
            if len(self.findings) > top * 2:
                L.append("  ... %d more in connections.csv / ip_summary.csv" % (len(self.findings) - top * 2))
            L.append("")

        if self.decrypted:
            L.extend(self.decrypted.section(top))
        L.extend(self.flows.stage_section(top))
        L.extend(self.flows.conversation_section())
        L.extend(self.flows.latency_section(top))

        scored = []
        for ip, s in self.ipstats.items():
            score = (5 * (s["syn_not_answered"] + s["connections_refused"]) + 4 * (s["resets_sent"] +
                     s["tls_fatal_alerts_sent"] + s["icmp_errors_about"]) + 3 * s["http_5xx_sent"] +
                     2 * min(s["zero_window_events"], 50) + min(s["retransmissions_sent"], 100) / 10.0 +
                     2 * s["handshakes_not_completed"])
            if score:
                scored.append((score, ip, s))
        if scored:
            scored.sort(key=lambda t: -t[0])
            L.append("IPs WITH PROBLEM SIGNS (highest first)")
            L.append("  %-40s %6s %6s %6s %7s %7s %5s %5s %5s" % (
                "IP", "NoAns", "Refusd", "RSTs", "Retrans", "ZeroWin", "TLS", "5xx", "ICMP"))
            for score, ip, s in scored[:top]:
                L.append("  %-40s %6d %6d %6d %7d %7d %5d %5d %5d" % (
                    ip, s["syn_not_answered"], s["connections_refused"], s["resets_sent"],
                    s["retransmissions_sent"], s["zero_window_events"], s["tls_fatal_alerts_sent"],
                    s["http_5xx_sent"], s["icmp_errors_about"]))
            L.append("  NoAns = SYNs it did not answer, Refusd = SYNs it refused, RSTs = connections it reset,")
            L.append("  Retrans = segments it had to resend, ZeroWin = times its receive window was full,")
            L.append("  TLS = fatal TLS alerts it sent, 5xx = HTTP 5xx it returned, ICMP = ICMP errors about traffic to it.")
            L.append("")

        if not trace and len([st for st in self.an.files if st.conns]) > 1:
            L.append("BETWEEN CAPTURES (same connection seen in more than one capture)")
            if self.cross:
                for c in self.cross[:top]:
                    L.append("  %d segment(s) (%s bytes) from %s to %s seen in %s but missing in %s: lost "
                             "between the two capture points." % (
                                 c["segments"], format(c["bytes"], ","), c["from"], c["to"],
                                 c["seen_in"], c["missing_in"]))
            else:
                common = False
                xs = self.an.xseg
                names = [st.name for st in self.an.files if xs.get(st.name)]
                for i, a in enumerate(names):
                    for b in names[i + 1:]:
                        if set(xs[a]) & set(xs[b]):
                            common = True
                if common:
                    L.append("  The same connections appear in more than one capture and no data is missing "
                             "between them.")
                else:
                    L.append("  No connection appears in more than one capture (different legs, NAT / SNAT or "
                             "proxy in between), so captures were analysed separately.")
            if self.an.xfull:
                L.append("  (Comparison limited to the first %s data segments.)" % format(XCAP_GLOBAL, ","))
            L.append("")

        if self.ws:
            L.extend(self.ws_section(top))
        L.append("HOW TO READ THIS")
        if trace:
            L.append("  - The trace follows each connection from one capture point to the next. A packet seen leaving")
            L.append("    one point but not arriving at the next was lost between them; a packet arriving that the")
            L.append("    other side never sent (e.g. a RST) was created by a device in between.")
            L.append("  - Connections are matched by sequence number (works through NAT), ports and time; the clock")
            L.append("    difference between the captures is measured automatically.")
        L.append("  - Each capture shows the traffic as seen at that point. A retransmission means the sender did")
        L.append("    not get an ACK in time: data or ACKs were lost after the capture point, or the receiver is slow.")
        L.append("  - 'never seen at this capture point' means data was lost before it reached the capture point.")
        L.append("  - Through Avi (SNAT) or a WAF (proxy), client side and server side are different connections:")
        L.append("    check each leg with its own IPs.")
        return L

    WS_COLS = [("retrans", "Retrans"), ("dupack", "DupACK"), ("zerowin", "ZeroWin"), ("lost", "NotCapt"),
               ("rst", "RST"), ("tls_fatal", "TLS"), ("http_err", "HTTP>=400")]

    def ws_rows(self):
        """[(file, sender, receiver, wireshark counters, this tool's counters)] with any problem counted."""
        rows = []
        for fname, res in self.ws.items():
            if res.get("error") and not res.get("packets"):
                continue                                   # tshark could not check this file
            counts = res.get("counts") or {}
            keys = set((s, r) for (f, s, r) in self.dircount if f == fname) | set(counts)
            for (snd, rcv) in keys:
                w = counts.get((snd, rcv), {})
                w = dict(w)
                w["retrans"] = w.get("retrans", 0) + w.get("ooo", 0)
                o = self.dircount.get((fname, snd, rcv), {})
                if any(w.get(k, 0) or o.get(k, 0) for k, _ in self.WS_COLS):
                    rows.append((fname, snd, rcv, w, o))
        rows.sort(key=lambda r: -sum(r[3].get(k, 0) for k, _ in self.WS_COLS))
        return rows

    def ws_section(self, top):
        L = ["WIRESHARK CROSS-CHECK (tshark %s analysing the same traffic)" % (self.ws_version or "")]
        rows = self.ws_rows()
        differ = 0
        checked = 0
        for fname, res in self.ws.items():
            base = os.path.basename(fname)
            if res.get("error") and not res.get("packets"):
                L.append("  %s: not checked - %s" % (base, res["error"]))
                continue
            checked += 1
            if res.get("error"):
                L.append("  %s: tshark warning - %s" % (base, res["error"]))
            frows = [r for r in rows if r[0] == fname]
            L.append("  %s: %d problem packet(s) found by Wireshark (%.1f s)" % (base, res.get("packets", 0),
                                                                              res.get("seconds", 0.0)))
            if not frows:
                continue
            L.append("    %-44s" % "From -> To" + "".join("%11s" % h for _, h in self.WS_COLS))
            for _f, snd, rcv, w, o in frows[:top]:
                cells = []
                for k, _h in self.WS_COLS:
                    a, b = w.get(k, 0), o.get(k, 0)
                    mark = ""
                    if abs(a - b) > max(2, 0.1 * max(a, b)):
                        mark = "*"
                        differ += 1
                    cells.append("%11s" % ("%d/%d%s" % (a, b, mark)))
                L.append("    %-44s" % ("%s -> %s" % (snd, rcv))[:44] + "".join(cells))
        if not checked:
            L.append("  tshark could not check any capture, so there is nothing to compare.")
            L.append("")
            return L
        if rows:
            L.append("  Each cell: Wireshark / this tool. NotCapt = 'previous segment not captured'.")
        if rows and sum(st.duplicates for st in self.an.files):
            L.append("  Wireshark counts a packet captured twice as a retransmission; this tool ignores such copies.")
        if differ:
            L.append("  * Counts differ noticeably. Wireshark's numbers are the reference; the summary above is")
            L.append("    still based on this tool's analysis, so double-check those items in Wireshark.")
        elif rows:
            L.append("  Wireshark's analysis agrees with this tool's counts.")
        else:
            L.append("  Wireshark found no TCP problems either.")
        L.append("")
        return L

    def write_csv(self, out_dir):
        if self.rows:
            with open(os.path.join(out_dir, "connections.csv"), "w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=list(self.rows[0].keys()))
                w.writeheader()
                w.writerows(self.rows)
        if self.ws:
            with open(os.path.join(out_dir, "wireshark_check.csv"), "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                head = ["file", "from", "to"]
                for k, h in self.WS_COLS:
                    head += ["wireshark_" + k, "this_tool_" + k]
                head += ["wireshark_spurious_retrans", "wireshark_acked_unseen", "wireshark_details"]
                w.writerow(head)
                for fname, snd, rcv, wc, oc in self.ws_rows():
                    row = [os.path.basename(fname), snd, rcv]
                    for k, _h in self.WS_COLS:
                        row += [wc.get(k, 0), oc.get(k, 0)]
                    details = "; ".join("%s x%d" % (k, v) for k, v in sorted(wc.items())
                                        if k.startswith(("tls:", "http:")))
                    row += [wc.get("spurious", 0), wc.get("ack_unseen", 0), details]
                    w.writerow(row)
        cols = ["ip", "connections_as_client", "connections_as_server", "syn_not_answered",
                "connections_refused", "handshakes_not_completed", "resets_sent", "retransmissions_sent",
                "duplicate_acks_sent", "zero_window_events", "tls_fatal_alerts_sent", "http_5xx_sent",
                "http_4xx_sent", "icmp_errors_about"]
        with open(os.path.join(out_dir, "ip_summary.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(cols)
            for ip in sorted(self.ipstats, key=lambda i: (ipaddress.ip_address(i).version, ipaddress.ip_address(i))):
                s = self.ipstats[ip]
                w.writerow([ip] + [s[c] for c in cols[1:]])


# ===================================================== end-to-end tracing
def fl_class(flags, plen):
    if flags & 0x02:
        return "SYN-ACK" if flags & 0x10 else "SYN"
    if flags & 0x04:
        return "RST"
    if flags & 0x01:
        return "FIN"
    return "DATA" if plen else "ACK"


def dur(seconds):
    return ("%.0f ms" % (seconds * 1000.0)) if seconds < 1 else ("%.1f s" % seconds)


def tstr(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f") if ts else "-"


def rel32(x, base):
    return (x - base) & MASK32


class CV(object):
    """One connection as seen at one capture point."""
    __slots__ = ("conn", "st", "point", "client", "server", "isn_c", "isn_s", "t0", "t1")

    def __init__(self, conn, st, point):
        self.conn, self.st, self.point = conn, st, point
        self.client, self.server = guess_client(conn)
        self.isn_c = conn.dirs[self.client].syn_seq if conn.client is not None else None
        sd = conn.dirs[self.server]
        self.isn_s = sd.syn_seq if sd.syn else None
        self.t0 = conn.syn_ts if conn.syn_ts is not None else conn.first_ts
        self.t1 = conn.last_ts

    def label(self):
        return "%s -> %s" % (epstr(self.client), epstr(self.server))


class Point(object):
    """A capture point (source, a hop in between, or destination): one or more capture files."""

    def __init__(self, label, role, files, keep):
        self.label, self.role, self.files = label, role, files
        self.cvs = [CV(c, st, self) for st in files for c in st.conns if c.pk]
        self.cvs = [cv for cv in self.cvs if keep(cv)]
        self.spans = [(st.first_ts, st.last_ts) for st in files if st.first_ts and st.last_ts]
        self.ips = set()
        for st in files:
            for c in st.conns:
                for ep in c.key:
                    self.ips.add(ep[0])
        self.server_ips = set(cv.server[0] for cv in self.cvs)

    def names(self):
        return ", ".join(os.path.basename(st.name) for st in self.files)

    def covers(self, ts, tol=0.0):
        return any(a - tol <= ts <= b + tol for a, b in self.spans)


TRACE_TEXT = {
    "syn_lost": (5, "network between {UP} and {DOWN}",
                 "{ATT} to {server}: the SYN left {UP} ({tries} SYN(s) sent) but never reached {DOWN}",
                 "the packets are dropped on the way: a firewall / NSX DFW rule, an ACL, or routing between the two points."),
    "refused_between": (5, "a device between {UP} and {DOWN}",
                        "{ATT} to {server} {were} refused with a RST at {UP}, but the SYN never reached {DOWN}",
                        "a firewall, proxy or load balancer between them rejected the connection; the RST did not "
                        "come from {DOWN}{ttl}."),
    "answered_between": (3, "a device between {UP} and {DOWN}",
                         "{CONN} to {server} {were} answered (SYN-ACK) at {UP} but never reached {DOWN}",
                         "something in between (proxy, load balancer, SYN-proxy firewall) answers on the destination's "
                         "behalf; capture behind it or check its logs."),
    "rst_injected": (5, "a device between {UP} and {DOWN}",
                     "{CONN} {were} reset: {UP} received a RST 'from' {server} that {DOWN} never sent",
                     "a firewall / IPS / load balancer in the path sent the RST{ttl}."),
    "rst_injected_fwd": (4, "a device between {UP} and {DOWN}",
                         "{CONN}: {DOWN} received a RST 'from' the source that {UP} never sent",
                         "a device in the path reset the connection towards {server}{ttl}."),
    "synack_injected": (3, "a device between {UP} and {DOWN}",
                        "{CONN}: {UP} received a SYN-ACK that {DOWN} never sent",
                        "a SYN proxy / load balancer / firewall in the path answers the handshake itself."),
    "refused_down": (5, "{DOWN_HOST}",
                     "{ATT} reached {DOWN} and {were} refused: {server} answered the SYN with a RST",
                     "{refused_why}"),
    "no_answer_down": (5, "{DOWN_HOST}",
                       "{ATT} reached {DOWN} ({tries} SYN(s) received) but {server} never answered",
                       "{noanswer_why}"),
    "synack_lost": (5, "network between {DOWN} and {UP} (return path)",
                    "{CONN}: {server} sent the SYN-ACK (seen at {DOWN}), but it never reached {UP}",
                    "the reply is dropped or routed another way: asymmetric routing, a stateful firewall that did not "
                    "see the SYN, or a DFW rule on the return path."),
    "reset_by_down": (4, "{DOWN_HOST}",
                      "{server} reset {CONN_EST} (RST seen leaving at {DOWN}{after})",
                      "{reset_why}"),
    "reset_by_up": (3, "{UP_HOST}",
                    "{client} reset {CONN} (RST seen leaving at {UP})",
                    "the source application aborted the connection; check it at those times (and TLS alerts, if any)."),
    "mtu": (4, "network between {UP} and {DOWN} ({dirtext})",
            "{CONN}: large packets ({big}+ bytes) were lost while small ones arrived",
            "MTU / MSS problem on the path: a link only carries smaller packets (overlay / Geneve adds 50+ bytes); "
            "check MTU and MSS clamping."),
    "loss_fwd": (3, "network between {UP} and {DOWN} (towards the destination)",
                 "{lost} packet(s) from the source side were lost between {UP} and {DOWN} ({CONN} affected)",
                 "packet loss on the path: congestion, a faulty link or interface, or a policer."),
    "loss_back": (3, "network between {DOWN} and {UP} (return path)",
                  "{lost} packet(s) from {server} were lost between {DOWN} and {UP} ({CONN} affected)",
                  "packet loss on the return path: congestion, a faulty link or interface, or a policer."),
    "syn_retry_lost": (2, "network between {UP} and {DOWN}",
                       "{CONN}: {lost} SYN(s) were lost before a retry got through",
                       "intermittent loss, or a firewall that dropped the first attempt."),
    "slow_server": (2, "{DOWN_HOST}",
                    "{CONN}: {server} took {avg} ms (median) to answer the request after receiving it; "
                    "the network added about {net} ms",
                    "the delay is in the application / backend on {server}, not in the network."),
    "proxy_backend_refused": (4, "{DOWN_HOST}",
                              "{CONN}: the proxy / load balancer's connection to {server} was refused (RST) at {DOWN}",
                              "{server} answered the proxy's SYN with a RST; check the service on {server}."),
    "proxy_backend_no_answer": (4, "{DOWN_HOST}",
                                "{CONN}: the proxy / load balancer's connection to {server} got no answer at {DOWN}",
                                "{server} is down, or a firewall drops traffic from the proxy's address."),
    "proxy_backend_reset": (4, "{DOWN_HOST}",
                            "{CONN}: {server} reset the proxy / load balancer's connection",
                            "the application on {server} closed the connection abruptly."),
    "proxy_reset_client": (3, "a proxy / load balancer between {UP} and {DOWN}",
                           "{CONN} to {server} {were} reset by the proxy / load balancer while its connection to the "
                           "backend looked normal",
                           "check the proxy's logs (for Avi: the VS logs and significant events) at those times."),
    "not_found": (1, "{DOWN}",
                  "{CONN} already open before the captures started {were} not found at {DOWN}",
                  "they probably started before the downstream capture; no conclusion."),
}
REPORTABLE_MIN_SEV = 2


class PairTrace(object):
    """Traces every connection seen at an upstream capture point to a downstream capture point."""

    def __init__(self, idx, up, down, offset_given=None):
        self.idx, self.up, self.down = idx, up, down
        self.offset_given = offset_given
        self.pairs = []
        self.results = []
        self.offset = 0.0
        self.offset_note = ""
        self.offset_known = False
        self.methods = defaultdict(int)
        self.nat = defaultdict(int)
        self.other_leg = 0
        self.outside = 0
        self.events = {}
        self.ttl_good = defaultdict(list)
        self.proxy_map = defaultdict(int)
        self.proxy_ips = set()          # addresses terminated by a proxy / load balancer at the downstream point

    # ------------------------------------------------------------- matching
    def run(self):
        used_u, used_d = set(), set()
        # 1. same initial sequence number (survives plain NAT)
        by_isn = defaultdict(list)
        for d in self.down.cvs:
            if d.isn_c is not None:
                by_isn[d.isn_c].append(d)
        for u in self.up.cvs:
            if u.isn_c is None:
                continue
            cands = [d for d in by_isn.get(u.isn_c, ()) if id(d) not in used_d]
            if not cands:
                continue
            cands.sort(key=lambda d: (d.client != u.client or d.server != u.server, d.server[1] != u.server[1]))
            d = cands[0]
            same = d.client == u.client and d.server == u.server
            self.add_pair(u, d, "same connection" if same else "same connection through NAT", used_u, used_d)
        # 2. clock difference
        self.estimate_offset(used_u, used_d)
        # 3. same addresses and ports close in time (sequence numbers rewritten, or start not captured)
        by_tuple = defaultdict(list)
        for d in self.down.cvs:
            if id(d) not in used_d:
                by_tuple[(d.client, d.server)].append(d)
        for u in self.up.cvs:
            if id(u) in used_u:
                continue
            for d in by_tuple.get((u.client, u.server), ()):
                if id(d) in used_d:
                    continue
                if abs((d.t0 - self.offset) - u.t0) <= 3.0 or \
                        (u.isn_c is None and d.isn_c is None and d.t0 - self.offset <= u.t1 + 3 and
                         u.t0 <= d.t1 - self.offset + 3):
                    method = "same ports (sequence numbers changed in between)" if (
                        u.isn_c is not None and d.isn_c is not None) else "same addresses and ports"
                    self.add_pair(u, d, method, used_u, used_d)
                    break
        # 4. different connections linked by time (proxy / load balancer in between)
        lu = sorted([u for u in self.up.cvs if id(u) not in used_u and u.isn_c is not None
                     and u.server[0] not in self.down.ips], key=lambda c: c.t0)
        ld = sorted([d for d in self.down.cvs if id(d) not in used_d and d.isn_c is not None
                     and d.client[0] not in self.up.ips], key=lambda c: c.t0)
        j = 0
        for u in lu:
            while j < len(ld) and ld[j].t0 - self.offset < u.t0 - 0.05:
                j += 1
            if j < len(ld) and ld[j].t0 - self.offset <= u.t0 + 2.0:
                self.add_pair(u, ld[j], "linked by time (proxy / load balancer in between)", used_u, used_d)
                j += 1
        # 5. compare packets, then judge every upstream connection
        for u, d, m in self.pairs:
            if not m.startswith("linked"):
                self.events[id(u)] = self.trace_events(u, d)
        for u, d, m in self.pairs:
            for e in self.events.get(id(u), ()):
                if e[8] == "delivered" and e[2] == "s2c" and e[6] is not None:
                    self.ttl_good[u.server[0]].append(e[6])
        for u, d, m in self.pairs:
            self.results.append(self.classify(u, d, m))
        for u in self.up.cvs:
            if id(u) not in used_u:
                self.results.append(self.classify(u, None, None))
        self.results.sort(key=lambda r: r["u"].t0 or 0)

    def add_pair(self, u, d, method, used_u, used_d):
        self.pairs.append((u, d, method))
        used_u.add(id(u))
        used_d.add(id(d))
        self.methods[method] += 1
        if method.startswith("linked"):
            self.proxy_map[(epstr(u.server), ipstr(d.client[0]), epstr(d.server))] += 1
            return
        if u.client[0] != d.client[0]:
            self.nat[("source address", ipstr(u.client[0]), ipstr(d.client[0]))] += 1
        if u.server != d.server:
            self.nat[("destination", epstr(u.server), epstr(d.server))] += 1

    def estimate_offset(self, used_u, used_d):
        if self.offset_given is not None:
            self.offset, self.offset_known = self.offset_given, True
            self.offset_note = "given on the command line"
            return
        deltas = [d.conn.syn_ts - u.conn.syn_ts for u, d, m in self.pairs
                  if u.conn.syn_ts is not None and d.conn.syn_ts is not None]
        if deltas:
            self.offset, self.offset_known = median(deltas), True
            self.offset_note = "measured on %d matched connection(s)" % len(deltas)
            return
        us = sorted(u.t0 for u in self.up.cvs if u.isn_c is not None)[:3000]
        ds = sorted(d.t0 for d in self.down.cvs if d.isn_c is not None)[:3000]
        bins, total = defaultdict(list), 0
        for t in us:
            lo, hi = bisect.bisect_left(ds, t - 600), bisect.bisect_right(ds, t + 600)
            for x in ds[lo:hi]:
                bins[int(round((x - t) / 0.05))].append(x - t)
                total += 1
            if total > 3000000:
                break
        if bins:
            b, vals = max(bins.items(), key=lambda kv: len(kv[1]))
            if len(vals) >= max(3, 0.3 * min(len(us), len(ds))):
                self.offset, self.offset_known = median(vals), True
                self.offset_note = "estimated from connection timing (approximate)"
                return
        self.offset, self.offset_known = 0.0, False
        self.offset_note = "could not be measured; clocks assumed to be in sync"

    # ---------------------------------------------------- packet by packet
    @staticmethod
    def view(cv, ref):
        dc = ds = 0
        if ref is not None:
            if cv.isn_c is not None and ref.isn_c is not None:
                dc = (cv.isn_c - ref.isn_c) & MASK32
            if cv.isn_s is not None and ref.isn_s is not None:
                ds = (cv.isn_s - ref.isn_s) & MASK32
        out = []
        for ts, s_ep, flags, seq, ack, plen, ttl in cv.conn.pk:
            c2s = s_ep == cv.client
            fl = fl_class(flags, plen)
            if c2s:
                nseq, nack = (seq - dc) & MASK32, (ack - ds) & MASK32
            else:
                nseq, nack = (seq - ds) & MASK32, (ack - dc) & MASK32
            out.append((ts, "c2s" if c2s else "s2c", fl, nseq, plen, nack if flags & 0x10 else None, ttl))
        return out

    def trace_events(self, u, d):
        """Every packet of a matched connection with what happened to it between the two points.
        Event: [t_up, t_down, dir, packet, nseq, len, ttl_up, ttl_down, status]"""
        U, D = self.view(u, None), self.view(d, u)
        off = self.offset
        groups = defaultdict(lambda: ([], []))
        for p in U:
            groups[(p[1], p[2], p[3], p[4], p[5] if p[2] in ("ACK", "RST") else None)][0].append(p)
        for p in D:
            groups[(p[1], p[2], p[3], p[4], p[5] if p[2] in ("ACK", "RST") else None)][1].append(p)
        base_c = u.isn_c if u.isn_c is not None else min([p[3] for p in U if p[1] == "c2s"] or [0])
        base_s = u.isn_s if u.isn_s is not None else min([p[3] for p in U + D if p[1] == "s2c"] or [0])
        ack_at_down = max([rel32(p[5], base_c) for p in D if p[1] == "s2c" and p[5] is not None] or [-1])
        ack_at_up = max([rel32(p[5], base_s) for p in U if p[1] == "c2s" and p[5] is not None] or [-1])
        events = []
        for key, (us, ds) in groups.items():
            c2s = key[0] == "c2s"
            sent, recv = (us, ds) if c2s else (ds, us)
            shift = off if c2s else -off                      # sender clock -> receiver clock
            used = [False] * len(sent)
            pairs = []
            for r in sorted(recv, key=lambda p: p[0]):
                best = None
                for i, s in enumerate(sent):
                    if not used[i] and s[0] + shift <= r[0] + 0.5 and (best is None or s[0] > sent[best][0]):
                        best = i
                if best is None:
                    best = next((i for i in range(len(sent)) if not used[i]), None)
                if best is None:
                    pairs.append((None, r))
                else:
                    used[best] = True
                    pairs.append((sent[best], r))
            pairs.extend((s, None) for i, s in enumerate(sent) if not used[i])
            some_arrived = bool(recv)
            for s, r in pairs:
                pu, pd = (s, r) if c2s else (r, s)
                p = pu or pd
                fl, plen = p[2], p[4]
                end = plen + (1 if fl in ("SYN", "SYN-ACK", "FIN") else 0)
                if pu and pd:
                    status = "delivered"
                elif pu and c2s:                              # left the source side, not at downstream
                    if not self.down.covers(pu[0] + off, 0.2):
                        status = "outside"
                    elif fl in ("DATA", "FIN") and not some_arrived and ack_at_down >= rel32(p[3] + end, base_c):
                        status = "missed_down"
                    else:
                        status = "lost"
                elif pd and not c2s:                          # left the downstream side, not at upstream
                    if not self.up.covers(pd[0] - off, 0.2):
                        status = "outside"
                    elif fl in ("DATA", "FIN") and not some_arrived and ack_at_up >= rel32(p[3] + end, base_s):
                        status = "missed_up"
                    else:
                        status = "lost"
                elif pd:                                      # arrived downstream, never left upstream
                    if not self.up.covers(pd[0] - off, 0.2):
                        status = "outside"
                    else:
                        status = "injected" if fl in ("RST", "SYN-ACK", "SYN") else "missed_up"
                else:                                         # arrived upstream, never left downstream
                    if not self.down.covers(pu[0] + off, 0.2):
                        status = "outside"
                    else:
                        status = "injected" if fl in ("RST", "SYN-ACK") else "missed_down"
                base = base_c if c2s else base_s
                events.append([pu[0] if pu else None, pd[0] if pd else None, key[0], fl, rel32(p[3], base), plen,
                               pu[6] if pu else None, pd[6] if pd else None, status])
        events.sort(key=lambda e: e[0] if e[0] is not None else e[1] - off)
        return events

    # -------------------------------------------------------------- judging
    def ttl_text(self, server_ip, ttl):
        good = self.ttl_good.get(server_ip)
        if ttl is None:
            return ""
        if good:
            g = int(median(good))
            if g != ttl:
                return " (it arrived with TTL %d, while packets really from %s arrive with TTL %d)" % (
                    ttl, ipstr(server_ip), g)
        return " (TTL %d)" % ttl

    def classify(self, u, d, method):
        r = {"u": u, "d": d, "method": method or "", "code": "ok", "sev": 0, "issues": [], "events": [],
             "server_ms": None, "total_ms": None, "lost_fwd": 0, "lost_back": 0, "created": 0, "missed": 0,
             "tries": 0, "ttl": "", "after": None, "big": None, "dir": ""}
        if d is None:
            return self.classify_unmatched(u, r)
        if method.startswith("linked"):
            return self.classify_proxy(u, d, r)
        ev = self.events.get(id(u), [])
        r["events"] = ev
        issues = []

        def has(direction, pkt, side, status=None):
            return [e for e in ev if e[2] == direction and e[3] == pkt and e[0 if side == "up" else 1] is not None
                    and (status is None or e[8] == status)]

        syn_d = has("c2s", "SYN", "down")
        synack_d = has("s2c", "SYN-ACK", "down")
        synack_u = has("s2c", "SYN-ACK", "up")
        rst_d = has("s2c", "RST", "down")
        rst_u_sent = has("c2s", "RST", "up")
        fin_times = [e[0] if e[0] is not None else e[1] - self.offset for e in ev if e[3] == "FIN"]
        first_fin = min(fin_times) if fin_times else None

        def after_fin(e):
            t = e[0] if e[0] is not None else e[1] - self.offset
            return first_fin is not None and t >= first_fin

        inj_back = [e for e in ev if e[8] == "injected" and e[2] == "s2c"]
        inj_fwd = [e for e in ev if e[8] == "injected" and e[2] == "c2s"]
        if [e for e in inj_back if e[3] == "RST"]:
            e = [e for e in inj_back if e[3] == "RST"][0]
            issues.append(("rst_injected", e))
            r["ttl"] = self.ttl_text(u.server[0], e[6])
        if [e for e in inj_fwd if e[3] == "RST"]:
            e = [e for e in inj_fwd if e[3] == "RST"][0]
            issues.append(("rst_injected_fwd", e))
            r["ttl"] = r["ttl"] or (" (TTL %d)" % e[7] if e[7] is not None else "")
        if [e for e in inj_back if e[3] == "SYN-ACK"] and not synack_d:
            issues.append(("synack_injected", [e for e in inj_back if e[3] == "SYN-ACK"][0]))
        if syn_d and not synack_d:
            r["tries"] = len(syn_d)
            if rst_d:
                issues.append(("refused_down", rst_d[0]))
            elif not [e for e in inj_back if e[3] in ("RST", "SYN-ACK")]:
                issues.append(("no_answer_down", syn_d[-1]))
        elif synack_d and not synack_u:
            lost = [e for e in synack_d if e[8] == "lost"]
            if lost:
                issues.append(("synack_lost", lost[0]))
        if synack_d and rst_d:
            real = [e for e in rst_d if not after_fin(e)]
            if real:
                issues.append(("reset_by_down", real[0]))
                start = synack_d[0][1]
                r["after"] = real[0][1] - start if start else None
        real_up = [e for e in rst_u_sent if not after_fin(e)]
        if real_up and not [i for i in issues if i[0] in ("rst_injected", "refused_down")]:
            issues.append(("reset_by_up", real_up[0]))
        lost_syn = [e for e in ev if e[2] == "c2s" and e[3] == "SYN" and e[8] == "lost"]
        if lost_syn and syn_d:
            issues.append(("syn_retry_lost", lost_syn[0]))
            r["lost_fwd"] += len(lost_syn)
        for direction in ("c2s", "s2c"):
            lost = [e for e in ev if e[2] == direction and e[8] == "lost" and e[3] in ("DATA", "FIN")]
            if not lost:
                continue
            ok_sizes = [e[5] for e in ev if e[2] == direction and e[8] == "delivered" and e[3] == "DATA"]
            lost_sizes = [e[5] for e in lost]
            big = min(lost_sizes)
            if big >= 1000 and (not ok_sizes or max(ok_sizes) < big) and len(lost) >= 2:
                issues.append(("mtu", lost[0]))
                r["big"] = big
                r["dir"] = "towards the destination" if direction == "c2s" else "return path"
            else:
                issues.append(("loss_fwd" if direction == "c2s" else "loss_back", lost[0]))
            if direction == "c2s":
                r["lost_fwd"] += len(lost)
            else:
                r["lost_back"] += len(lost)
        r["created"] = len(inj_back) + len(inj_fwd)
        r["missed"] = len([e for e in ev if e[8] in ("missed_up", "missed_down")])
        # server time versus total time
        req_d = [e for e in ev if e[2] == "c2s" and e[3] == "DATA" and e[1] is not None]
        if req_d:
            t_req = req_d[0][1]
            resp = [e for e in ev if e[2] == "s2c" and e[3] == "DATA" and e[1] is not None and e[1] >= t_req]
            if resp:
                r["server_ms"] = (resp[0][1] - t_req) * 1000.0
        req_u = [e for e in ev if e[2] == "c2s" and e[3] == "DATA" and e[0] is not None]
        if req_u:
            t_req = req_u[0][0]
            resp = [e for e in ev if e[2] == "s2c" and e[3] == "DATA" and e[0] is not None and e[0] >= t_req]
            if resp:
                r["total_ms"] = (resp[0][0] - t_req) * 1000.0
        if r["server_ms"] is not None and r["server_ms"] >= 1000:
            issues.append(("slow_server", None))
        r["issues"] = [code for code, _e in issues]
        if issues:
            code, e = max(issues, key=lambda i: TRACE_TEXT[i[0]][0])
            r["code"], r["sev"], r["proof"] = code, TRACE_TEXT[code][0], e
        return r

    def classify_unmatched(self, u, r):
        U = self.view(u, None)
        base_c = u.isn_c if u.isn_c is not None else 0
        base_s = u.isn_s if u.isn_s is not None else min([p[3] for p in U if p[1] == "s2c"] or [0])
        r["events"] = [[p[0], None, p[1], p[2], rel32(p[3], base_c if p[1] == "c2s" else base_s), p[4], p[6], None,
                        "not_at_down" if p[1] == "c2s" else "only_up"] for p in U]
        if not self.down.covers(u.t0 + self.offset, 1.0 if self.offset_known else 5.0):
            r["code"] = "outside"
            self.outside += 1
            return r
        if u.server[0] not in self.down.server_ips and u.server[0] not in self.down.ips and self.down.cvs:
            r["code"] = "other_leg"                          # e.g. a VIP that a proxy terminates
            self.other_leg += 1
            return r
        syn = [p for p in U if p[1] == "c2s" and p[2] == "SYN"]
        if not syn:
            r["code"], r["sev"] = "not_found", 1
            return r
        r["tries"] = len(syn)
        rst = [p for p in U if p[1] == "s2c" and p[2] == "RST"]
        synack = [p for p in U if p[1] == "s2c" and p[2] == "SYN-ACK"]
        if rst and not synack:
            r["code"] = "refused_between"
            r["ttl"] = self.ttl_text(u.server[0], rst[0][6])
            proof = [e for e in r["events"] if e[3] == "RST"][0]
        elif synack:
            r["code"] = "answered_between"
            proof = [e for e in r["events"] if e[3] == "SYN-ACK"][0]
        else:
            r["code"] = "syn_lost"
            proof = r["events"][0]
        r["sev"] = TRACE_TEXT[r["code"]][0]
        r["proof"] = proof
        r["issues"] = [r["code"]]
        return r

    def classify_proxy(self, u, d, r):
        ds = conn_status(d.conn, d.client, d.server, d.st.last_ts)
        d_reset = [ep for ep, kind in d.conn.rst_events if ep == d.server and kind in ("abort", "refused")]
        u_reset = [ep for ep, kind in u.conn.rst_events if ep == u.server and kind == "abort"]
        if ds == "refused":
            r["code"] = "proxy_backend_refused"
        elif ds == "no answer":
            r["code"] = "proxy_backend_no_answer"
        elif d_reset:
            r["code"] = "proxy_backend_reset"
        elif u_reset:
            r["code"] = "proxy_reset_client"
        else:
            r["code"] = "ok"
        r["sev"] = TRACE_TEXT[r["code"]][0] if r["code"] in TRACE_TEXT else 0
        r["issues"] = [r["code"]] if r["sev"] else []
        r["proof"] = None
        return r

    # ------------------------------------------------------------ summaries
    def names(self):
        return {"UP": self.up.label, "DOWN": self.down.label}

    def groups(self):
        """Problems of this segment grouped by kind and server: list of dicts, worst first."""
        g = {}
        for r in self.results:
            if r["sev"] < 1 or r["code"] not in TRACE_TEXT:
                continue
            target = r["d"].server if (r["d"] is not None and r["code"] in (
                "refused_down", "no_answer_down", "reset_by_down", "slow_server", "proxy_backend_refused",
                "proxy_backend_no_answer", "proxy_backend_reset", "synack_lost", "loss_back")) else r["u"].server
            key = (r["code"], target)
            x = g.setdefault(key, {"code": r["code"], "server": target, "n": 0, "tries": 0, "lost": 0,
                                   "results": [], "ttl": "", "after": [], "server_ms": [], "net_ms": [],
                                   "big": None, "dir": ""})
            x["n"] += 1
            x["tries"] += r["tries"]
            x["lost"] += r["lost_fwd"] if r["code"] in ("loss_fwd", "syn_retry_lost") else (
                r["lost_back"] if r["code"] == "loss_back" else 0)
            x["results"].append(r)
            x["ttl"] = x["ttl"] or r["ttl"]
            if r["after"] is not None:
                x["after"].append(r["after"])
            if r["server_ms"] is not None:
                x["server_ms"].append(r["server_ms"])
                if r["total_ms"] is not None:
                    x["net_ms"].append(max(0.0, r["total_ms"] - r["server_ms"]))
            if r["big"]:
                x["big"] = min(x["big"] or r["big"], r["big"])
                x["dir"] = r["dir"]
        out = list(g.values())
        out.sort(key=lambda x: (-TRACE_TEXT[x["code"]][0], -x["n"]))
        return out

    def describe(self, x):
        """(severity, where, what, why) for one group."""
        sev, where, what, why = TRACE_TEXT[x["code"]]
        server = epstr(x["server"])
        first = x["results"][0]
        client = epstr(first["u"].client) if first["u"] else ""
        dest_role = self.down.role == "destination"
        vals = {
            "UP": self.up.label, "DOWN": self.down.label, "n": x["n"], "server": server, "client": client,
            "CONN": "1 connection" if x["n"] == 1 else "%d connections" % x["n"],
            "CONN_EST": "1 established connection" if x["n"] == 1 else "%d established connections" % x["n"],
            "ATT": "1 connection attempt" if x["n"] == 1 else "%d connection attempts" % x["n"],
            "were": "was" if x["n"] == 1 else "were",
            "tries": x["tries"], "lost": x["lost"], "ttl": x["ttl"], "big": x["big"] or "", "dirtext": x["dir"],
            "port": x["server"][1],
            "DOWN_HOST": ("destination host %s" % ipstr(x["server"][0])) if dest_role else (
                ("the proxy / load balancer at %s (%s)" % (self.down.label, server))
                if x["server"][0] in self.proxy_ips else ("after %s (towards %s)" % (self.down.label, server))),
            "UP_HOST": ("source host %s" % ipstr(first["u"].client[0])) if self.up.role == "source" else
            ("%s (towards the source)" % self.up.label),
            "after": (", %s after the connection opened on average" % dur(sum(x["after"]) / len(x["after"])))
            if x["after"] else "",
            "avg": "%.0f" % median(x["server_ms"]) if x["server_ms"] else "?",
            "net": "%.0f" % median(x["net_ms"]) if x["net_ms"] else "?",
            "reset_why": ("the proxy / load balancer closed the client connections itself; the next segment of the "
                          "trace shows what happened behind it.") if (not dest_role and x["server"][0] in self.proxy_ips)
            else ("the application or host on %s closed the connection abruptly; check its logs at those times." % server),
            "refused_why": ("the RST was sent from the destination side (it is in the %s capture), not by a "
                            "device between %s and %s; check the service on port %s on %s." % (
                                self.down.label, self.up.label, self.down.label, x["server"][1],
                                ipstr(x["server"][0]))) if dest_role else
            ("a device or host after %s refused it; see the next segment of the trace." % self.down.label),
            "noanswer_why": ("the host firewall drops it, the service's listen queue is full, or the reply leaves "
                             "through another interface that was not captured.") if dest_role else
            ("no answer came back through %s; see the next segment of the trace." % self.down.label),
        }
        return sev, where.format(**vals), what.format(**vals), why.format(**vals)

    def proof_text(self, r):
        e = r.get("proof")
        u, d = r["u"], r["d"]
        conn = "%s -> %s" % (epstr(u.client), epstr(u.server))
        code = r["code"]
        dl, ul = self.down.label, self.up.label
        if code.startswith("proxy_") and d is not None:
            return "client connection %s opened %s (%s clock); the proxy's connection %s -> %s at %s %s (%s clock)" % (
                conn, tstr(u.t0), ul, epstr(d.client), epstr(d.server), tstr(d.t0),
                {"proxy_backend_refused": "was refused", "proxy_backend_no_answer": "got no answer",
                 "proxy_backend_reset": "was reset by the backend"}.get(code, "looked normal"), dl)
        if e and code in ("refused_down", "no_answer_down", "reset_by_down") and e[1] is not None:
            dconn = "%s -> %s" % (epstr(d.client), epstr(d.server)) if d is not None else conn
            if code == "refused_down":
                return "%s: SYN arrived at %s, RST sent back at %s (%s clock)" % (dconn, dl, tstr(e[1]), dl)
            if code == "no_answer_down":
                return "%s: SYN arrived at %s at %s (%s clock); nothing was sent back" % (dconn, dl, tstr(e[1]), dl)
            return "%s: RST sent at %s (%s clock)" % (dconn, tstr(e[1]), dl)
        if not e:
            return "%s, opened %s (%s clock)" % (conn, tstr(u.t0), self.up.label)
        arrow = "->" if e[2] == "c2s" else "<-"
        status = event_text(e, self.up.label, self.down.label)
        where = ("%s at %s (%s clock)" % (e[3], tstr(e[0]), self.up.label)) if e[0] is not None else \
            ("%s at %s (%s clock)" % (e[3], tstr(e[1]), self.down.label))
        return "%s  %s %s: %s" % (conn, arrow, where, status)

    def outcome_counts(self):
        c = defaultdict(int)
        for r in self.results:
            if r["code"] in ("outside", "other_leg"):
                continue
            c["ok" if r["sev"] < REPORTABLE_MIN_SEV else r["code"]] += 1
        return c


STATUS_TEXT = {
    "delivered": "delivered",
    "lost": "LOST between {UP} and {DOWN}",
    "lost_back": "LOST on the way back from {DOWN} to {UP}",
    "injected": "NOT sent by the other side: created by a device in between",
    "missed_down": "not in the {DOWN} capture, but acknowledged (it did arrive)",
    "missed_up": "not in the {UP} capture, but acknowledged (it was sent)",
    "outside": "outside the other capture's time window",
    "not_at_down": "never seen at {DOWN}",
    "only_up": "received at {UP}; {DOWN} never saw this connection",
}


def event_text(e, up, down):
    key = "lost_back" if (e[8] == "lost" and e[2] == "s2c") else e[8]
    return STATUS_TEXT.get(key, key).format(UP=up, DOWN=down)


class Trace(object):
    """The whole path: source -> [hops] -> destination."""

    def __init__(self, points, offset_given=None):
        self.points = points
        self.segments = [PairTrace(i + 1, points[i], points[i + 1], offset_given if i == 0 else None)
                         for i in range(len(points) - 1)]

    def run(self):
        for s in self.segments:
            s.run()
        for i, s in enumerate(self.segments[:-1]):
            nxt = self.segments[i + 1]
            s.proxy_ips = set(r["u"].server[0] for r in nxt.results if r["code"] == "other_leg")

    def problems(self):
        out = []
        for s in self.segments:
            for x in s.groups():
                sev = TRACE_TEXT[x["code"]][0]
                if sev >= REPORTABLE_MIN_SEV:
                    out.append((sev, x["n"], s, x))
        out.sort(key=lambda t: (-t[0], t[2].idx, -t[1]))
        return out

    def summary_lines(self):
        L = []
        probs = self.problems()
        serious = [p for p in probs if p[0] >= 3]
        traced = sum(sum(s.outcome_counts().values()) for s in self.segments[:1])
        if not any(s.up.cvs for s in self.segments[:1]):
            L.append("  No connection from the source to the destination IP(s) was found in the %s capture." %
                     self.points[0].label)
            L.append("  If the traffic goes through a VIP / proxy, add that IP (and port) to the destination list.")
            return L, False
        if serious:
            sev, n, seg, x = serious[0]
            _s, where, what, why = seg.describe(x)
            L.append("  Where  : %s" % where)
            L.append("  What   : %s" % what)
            L.append("  Why    : %s" % why)
            L.append("  Packets: %s" % seg.proof_text(x["results"][0]))
            others = []
            for sev2, n2, seg2, x2 in serious[1:]:
                _s2, w2, wh2, _y2 = seg2.describe(x2)
                others.append("%s: %s" % (w2, wh2))
            for o in others[:4]:
                L.append("  Also   : %s" % o)
        else:
            L.append("  Every traced connection was delivered both ways between the capture points: no drops, "
                     "no resets from devices in between, no refusals.")
        seg = self.segments[0]
        c = seg.outcome_counts()
        failed = sum(v for k, v in c.items() if k != "ok")
        L.append("  Traced: %d connection(s) from %s: %d fine, %d with a problem." % (
            traced, seg.up.label, c.get("ok", 0), failed))
        return L, bool(serious)

    def section_lines(self, top):
        L = ["END-TO-END TRACE"]
        for s in self.segments:
            L.append("  Segment %d: %s (%s)  ->  %s (%s)" % (s.idx, s.up.label, s.up.names(), s.down.label,
                                                           s.down.names()))
            if s.offset_known:
                L.append("    Clock: %s clock is %+.3f s compared with %s (%s)" % (
                    s.down.label, s.offset, s.up.label, s.offset_note))
            else:
                L.append("    Clock: %s" % s.offset_note)
            m = ", ".join("%d %s" % (v, k) for k, v in sorted(s.methods.items(), key=lambda kv: -kv[1]))
            L.append("    Connections at %s: %d. Matched at %s: %s" % (
                s.up.label, len(s.up.cvs), s.down.label, m or "none"))
            for (kind, a, b), n in sorted(s.nat.items(), key=lambda kv: -kv[1])[:3]:
                L.append("    NAT: %s %s at %s appears as %s at %s (%d connection(s))" % (
                    kind, a, s.up.label, b, s.down.label, n))
            for (vip, snat, backend), n in sorted(s.proxy_map.items(), key=lambda kv: -kv[1])[:3]:
                L.append("    Through a proxy / load balancer: %s at %s is served by %s at %s (from %s), %d connection(s)" % (
                    vip, s.up.label, backend, s.down.label, snat, n))
            if s.other_leg:
                L.append("    %d connection(s) go to an address never seen at %s (for example a VIP that a proxy / "
                         "load balancer terminates); not judged here." % (s.other_leg, s.down.label))
            if s.outside:
                L.append("    %d connection(s) happened outside the %s capture's time window; not judged." % (
                    s.outside, s.down.label))
            c = s.outcome_counts()
            parts = ["%d fine" % c.get("ok", 0)] + ["%d %s" % (v, k.replace("_", " ")) for k, v in
                                                     sorted(c.items(), key=lambda kv: -kv[1]) if k != "ok"]
            L.append("    Outcome: %s" % ", ".join(parts))
            for x in s.groups():
                sev, where, what, why = s.describe(x)
                if sev >= REPORTABLE_MIN_SEV:
                    L.append("    - %s: %s" % (where, what))
        L.append("")
        shown = self.timelines(top)
        if shown:
            L.append("PROBLEM CONNECTIONS, PACKET BY PACKET (times are each capture's own clock)")
            L.extend(shown)
            L.append("")
        return L

    def timelines(self, top):
        picks, seen_codes = [], set()
        allr = [(r["sev"], s, r) for s in self.segments for r in s.results if r["sev"] >= REPORTABLE_MIN_SEV]
        allr.sort(key=lambda t: (-t[0], t[1].idx, t[2]["u"].t0 or 0))
        for sev, s, r in allr:
            if (s.idx, r["code"]) not in seen_codes:
                seen_codes.add((s.idx, r["code"]))
                picks.append((s, r))
        for sev, s, r in allr:
            if len(picks) >= top:
                break
            if (s, r) not in picks:
                picks.append((s, r))
        picks = picks[:top]
        L = []
        for n, (s, r) in enumerate(picks, 1):
            u, d = r["u"], r["d"]
            head = "  #%d  %s" % (n, u.label())
            if d is not None and (d.client != u.client or d.server != u.server):
                head += "   (at %s: %s)" % (s.down.label, d.label())
            L.append(head)
            x = {"code": r["code"], "server": (d.server if d is not None and r["code"] in (
                "refused_down", "no_answer_down", "reset_by_down", "synack_lost", "slow_server") else u.server),
                "n": 1, "tries": r["tries"], "lost": r["lost_fwd"] or r["lost_back"], "results": [r],
                "ttl": r["ttl"], "after": [r["after"]] if r["after"] is not None else [],
                "server_ms": [r["server_ms"]] if r["server_ms"] is not None else [],
                "net_ms": [max(0.0, r["total_ms"] - r["server_ms"])] if r["server_ms"] is not None and
                r["total_ms"] is not None else [], "big": r["big"], "dir": r["dir"]}
            _sev, where, what, why = s.describe(x)
            L.append("      Result: %s - %s" % (where, what))
            ev = r["events"]
            if not ev:
                L.append("      (packet details not compared: %s)" % (r["method"] or "not matched"))
                continue
            bad = [i for i, e in enumerate(ev) if e[8] != "delivered"]
            keep = set(bad) | set(range(min(8, len(ev)))) | set(range(max(0, len(ev) - 4), len(ev)))
            L.append("      %-17s %-17s %-28s %s" % (s.up.label[:17], s.down.label[:17], "packet", "what happened"))
            last = -1
            for i in sorted(keep)[:45]:
                if i > last + 1:
                    L.append("      %s" % "... (%d delivered packet(s) not shown)" % (i - last - 1))
                e = ev[i]
                arrow = "->" if e[2] == "c2s" else "<-"
                pkt = "%s %-7s seq=%d len=%d" % (arrow, e[3], e[4], e[5])
                status = event_text(e, s.up.label, s.down.label)
                if e[8] == "injected":
                    t = e[6] if e[2] == "s2c" else e[7]
                    status += (" (TTL %d)" % t) if t is not None else ""
                L.append("      %-17s %-17s %-28s %s" % (tstr(e[0]) if e[0] else "-", tstr(e[1]) if e[1] else "-",
                                                         pkt, status))
                last = i
            if len(ev) - 1 > last:
                L.append("      ... (%d more packet(s), see trace_packets.csv)" % (len(ev) - 1 - last))
            L.append("")
        return L

    def write_csv(self, out_dir):
        with open(os.path.join(out_dir, "trace_connections.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["segment", "from_point", "to_point", "client", "server", "client_at_next_point",
                        "server_at_next_point", "how_matched", "opened", "outcome", "severity", "all_issues",
                        "syn_sent", "packets_lost_to_destination", "packets_lost_to_source",
                        "packets_created_in_between", "capture_misses", "server_ms", "total_ms",
                        "wireshark_filter_source_side"])
            for s in self.segments:
                for r in s.results:
                    u, d = r["u"], r["d"]
                    w.writerow([s.idx, s.up.label, s.down.label, epstr(u.client), epstr(u.server),
                                epstr(d.client) if d else "", epstr(d.server) if d else "", r["method"],
                                datetime.datetime.fromtimestamp(u.t0).strftime("%Y-%m-%d %H:%M:%S.%f") if u.t0
                                else "", r["code"], r["sev"], "; ".join(r["issues"]), r["tries"], r["lost_fwd"],
                                r["lost_back"], r["created"], r["missed"],
                                round(r["server_ms"], 1) if r["server_ms"] is not None else "",
                                round(r["total_ms"], 1) if r["total_ms"] is not None else "",
                                "%s && tcp.port==%d && %s && tcp.port==%d" % (
                                    ws(ipstr(u.client[0])), u.client[1], ws(ipstr(u.server[0])), u.server[1])])
        rows = 0
        with open(os.path.join(out_dir, "trace_packets.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["segment", "client", "server", "outcome", "time_at_first_point", "time_at_next_point",
                        "direction", "packet", "relative_seq", "length", "ttl_at_first_point",
                        "ttl_at_next_point", "what_happened"])
            for s in self.segments:
                for r in s.results:
                    if r["sev"] < REPORTABLE_MIN_SEV:
                        continue
                    for e in r["events"]:
                        if rows >= 500000:
                            break
                        w.writerow([s.idx, epstr(r["u"].client), epstr(r["u"].server), r["code"],
                                    datetime.datetime.fromtimestamp(e[0]).strftime("%H:%M:%S.%f") if e[0] else "",
                                    datetime.datetime.fromtimestamp(e[1]).strftime("%H:%M:%S.%f") if e[1] else "",
                                    "source->destination" if e[2] == "c2s" else "destination->source", e[3], e[4],
                                    e[5], e[6] if e[6] is not None else "", e[7] if e[7] is not None else "",
                                    event_text(e, s.up.label, s.down.label)])
                        rows += 1


# ==================================================================== main
def ask(prompt, parser, allow_empty=True):
    while True:
        try:
            text = input(prompt).strip()
        except EOFError:
            return parser("") if allow_empty else None
        if not text and allow_empty:
            return parser("")
        try:
            return parser(text)
        except ValueError as e:
            print("  Not valid (%s). Try again." % e)


def ask_paths(prompt, required):
    while True:
        try:
            text = input(prompt).strip()
        except EOFError:
            text = ""
        if not text:
            if required:
                print("  Please enter at least one file or folder.")
                continue
            return []
        try:
            paths = [os.path.expanduser(p) for p in shlex.split(text.replace(",", " "))]
        except ValueError as e:
            print("  Could not read that (%s). Try again." % e)
            continue
        missing = [p for p in paths if not os.path.exists(p)]
        if missing:
            print("  Not found: %s. Try again." % ", ".join(missing))
            continue
        return paths


def ask_required(prompt, parser):
    while True:
        v = ask(prompt, parser)
        if v:
            return v
        print("  This one is needed for the trace.")


def main():
    ap = argparse.ArgumentParser(
        description=TOOL_NAME + ": analyses packet captures and points to the problem IP. With --source and "
                    "--dest it traces "
                    "every connection from the source-side capture to the destination-side capture.")
    ap.add_argument("paths", nargs="*", help="capture files and/or folders (analysis without a trace)")
    ap.add_argument("--source", action="append", default=None,
                    help="source-side capture file or folder (repeat for more files)")
    ap.add_argument("--dest", action="append", default=None,
                    help="destination-side capture file or folder (repeat for more files)")
    ap.add_argument("--middle", action="append", default=None,
                    help="a capture point in between (e.g. Avi SE, WAF); repeat in path order")
    ap.add_argument("--src", default=None, help="source IP(s) or subnet(s), comma-separated")
    ap.add_argument("--dst", default=None, help="destination IP(s) or subnet(s), comma-separated "
                                                "(for a trace, add the VIP too if traffic passes a load balancer)")
    ap.add_argument("--port", default=None, help="port(s), comma-separated")
    ap.add_argument("--clock-offset", type=float, default=None,
                    help="seconds the destination capture's clock is ahead of the source's (default: measured)")
    ap.add_argument("--no-prompt", action="store_true", help="do not ask questions; analyse with what is given")
    ap.add_argument("--no-decap", action="store_true", help="do not look inside Geneve / VXLAN tunnels")
    ap.add_argument("--out", default=None, help="report folder (default ./pcap_report_<timestamp>)")
    ap.add_argument("--top", type=int, default=15, help="how many items to list per section (default 15)")
    ap.add_argument("--trace-top", type=int, default=6,
                    help="how many problem connections to show packet by packet (default 6)")
    ap.add_argument("--keys", action="append", default=None,
                    help="TLS session key file from the Avi capture, to decode HTTP inside TLS (needs tshark; "
                         "never a certificate's private key)")
    ap.add_argument("--flow", default=None, help="print these connections packet by packet: client IP:port, "
                                                 "comma-separated (default: the problem connections)")
    ap.add_argument("--flow-top", type=int, default=6, help="how many conversations to print (default 6, 0 = none)")
    ap.add_argument("--no-tshark", action="store_true", help="do not use tshark even if it is installed")
    ap.add_argument("--tshark", default=None, help="path to tshark (default: the one on PATH)")
    args = ap.parse_args()

    interactive = not args.no_prompt and sys.stdin.isatty()
    trace_mode = bool(args.source or args.dest)
    points_paths = []
    paths = args.paths
    if trace_mode:
        if not args.source or not args.dest:
            sys.exit("A trace needs both --source and --dest captures.")
        points_paths = [args.source] + [[m] for m in (args.middle or [])] + [args.dest]
    elif not paths:
        if interactive:
            print("Captures to analyse. For an end-to-end trace, give the source-side AND the destination-side")
            print("captures; leave the destination blank to only analyse the capture(s).")
            src_paths = ask_paths("  Source-side capture (file or folder)          : ", True)
            dst_paths = ask_paths("  Destination-side capture [blank = no trace]   : ", False)
            if dst_paths:
                mid = ask_paths("  Captures in between, in path order (e.g. Avi SE / WAF) [blank = none]: ", False)
                trace_mode = True
                points_paths = [src_paths] + [[m] for m in mid] + [dst_paths]
            else:
                paths = src_paths
        else:
            paths = ["."]

    try:
        src = parse_nets(args.src) if args.src is not None else None
        dst = parse_nets(args.dst) if args.dst is not None else None
        ports = parse_ports(args.port) if args.port is not None else None
        flows_wanted = parse_flows(args.flow)
    except ValueError as e:
        sys.exit("Invalid IP, subnet or port: %s" % e)
    if interactive and src is None and dst is None and ports is None:
        print("Enter IPs or subnets (comma-separated).")
        src = ask("  Source IP(s) [blank = any]       : ", parse_nets)
        if trace_mode:
            dst = ask_required("  Destination IP(s) (server; add the VIP too if a load balancer is in between): ",
                               parse_nets)
            ports = ask("  Destination port(s) [blank = any; add the VIP port too if different]: ", parse_ports)
        else:
            dst = ask("  Destination IP(s) [blank = any]  : ", parse_nets)
            ports = ask("  Destination port(s) [blank = any]: ", parse_ports)
    if trace_mode and not dst:
        sys.exit("A trace needs the destination IP(s): use --dst.")
    src, dst, ports = src or [], dst or [], ports or set()
    flt = Filter(src, dst, ports)

    tshark = None if args.no_tshark else find_tshark(args.tshark)
    ts_ver = tshark_version(tshark) if tshark else None
    if tshark and ts_ver is None:
        print("WARNING: %s did not run; continuing without tshark" % tshark)
        tshark = None
    elif args.tshark and not tshark:
        print("WARNING: %s is not an executable tshark; continuing without it" % args.tshark)

    an = Analyzer(flt, decap=not args.no_decap, record=trace_mode)
    temps = TempFiles()
    atexit.register(temps.cleanup)
    origins = {}
    counter = {"found": 0}
    print("Filter: %s" % flt.describe())
    print("tshark: %s" % (("%s %s (used for the Wireshark cross-check)" % (tshark, ts_ver)) if tshark
                          else "not used" + ("" if args.no_tshark else " (not installed)")))

    def read_point(point_paths, pflt, role):
        files = []
        an.pk_total = 0                       # each capture point gets its own packet budget for the trace
        for name, stream, origin in capture_sources(point_paths):
            counter["found"] += 1
            print("Reading %s%s ..." % (("[%s] " % role) if role else "", name))
            st = an.analyse(name, stream, pflt, role)
            if st.error and not st.packets:
                conv = None
                if tshark and origin[0] == "file" and st.error == "not a pcap or pcapng file":
                    conv = tshark_convert(tshark, origin[1], temps)
                if conv:
                    an.files.remove(st)
                    an.xseg.pop(st.name, None)
                    with open(conv, "rb") as f:
                        st = an.analyse(name + " (converted by tshark)", f, pflt, role)
                    print("    converted with tshark: %s packets, %d matching TCP connection(s)" % (
                        format(st.packets, ","), len(st.conns)))
                    origins[st.name] = ("file", conv)
                    files.append(st)
                else:
                    print("    skipped: %s" % st.error)
                continue
            origins[st.name] = origin
            files.append(st)
            print("    %s packets, %d matching TCP connection(s) (%.1f s)%s" % (
                format(st.packets, ","), len(st.conns), st.seconds,
                ("  WARNING: %s" % st.error) if st.error else ""))
        return files

    all_paths = [p for pp in points_paths for p in pp] if trace_mode else paths
    keyfile, randoms = find_keys(args.keys or [], all_paths, temps)
    if keyfile and not tshark:
        print("NOTE: session keys found, but decoding HTTP needs tshark; continuing without it.")

    trace = None
    try:
        if trace_mode:
            n_mid = len(points_paths) - 2
            labels = ["SOURCE"] + ["HOP %d" % i for i in range(1, n_mid + 1)] + ["DESTINATION"]
            roles = ["source"] + ["middle"] * n_mid + ["destination"]
            pfilters = {"source": Filter(src, dst, ports), "middle": Filter([], src + dst, ports),
                        "destination": Filter([], dst, ports)}
            point_files = []
            for label, role, pp in zip(labels, roles, points_paths):
                files = read_point(pp, pfilters[role], label)
                if not [st for st in files if st.packets]:
                    sys.exit("No readable capture for %s in: %s" % (label, ", ".join(pp)))
                point_files.append((label, role, [st for st in files if st.packets]))
        else:
            read_point(paths, None, None)
        readable = [st for st in an.files if st.packets]
        if not counter["found"]:
            sys.exit("No capture files found in: %s" % ", ".join(paths))
        if not readable:
            sys.exit("None of the files could be read as a packet capture.")
        an.files = readable

        ws_results = {}
        if tshark:
            print("Cross-checking with tshark (Wireshark's analysis). Large captures take longer; Ctrl+C skips it.")
            for st in readable:
                if st.matched_packets == 0:
                    continue
                try:
                    path = origin_path(origins[st.name], temps)
                except (OSError, KeyError, tarfile.TarError) as e:
                    ws_results[st.name] = {"error": "could not prepare the file for tshark: %s" % e}
                    continue
                t0 = time.time()
                counts, packets, err = tshark_check(tshark, path, st.flt or flt)
                ws_results[st.name] = {"counts": counts, "packets": packets, "error": err,
                                       "seconds": time.time() - t0}
                print("    %s: %s" % (os.path.basename(st.name), err or "%d problem packet(s), %.1f s" % (
                    packets, time.time() - t0)))
                if err == "stopped (Ctrl+C)":
                    break
        decrypted = None
        if keyfile and tshark:
            decrypted = Decrypted()
            decrypted.coverage(an, randoms)
            print("Decoding HTTP with the session keys (tshark) ...")
            for st in readable:
                tls_ports = set(guess_client(c)[1][1] for c in st.conns if c.flow.sh_ts is not None)
                if not tls_ports:
                    continue
                try:
                    path = origin_path(origins[st.name], temps)
                except (OSError, KeyError, tarfile.TarError) as e:
                    decrypted.errors.append("%s: %s" % (os.path.basename(st.name), e))
                    continue
                decrypted.run(tshark, path, os.path.basename(st.name), st.flt or flt, keyfile, tls_ports)
    finally:
        if keyfile:
            os.unlink(keyfile)

    if trace_mode:
        cache_s, cache_d = {}, {}

        def keep_for(role):
            if role == "source":
                return lambda cv: Filter._in(dst, cv.server[0], cache_d) and (
                    not src or Filter._in(src, cv.client[0], cache_s))
            if role == "destination":
                return lambda cv: Filter._in(dst, cv.server[0], cache_d)
            return lambda cv: True
        print("Tracing connections from %s to %s ..." % (point_files[0][0], point_files[-1][0]))
        points = [Point(label, role, files, keep_for(role)) for label, role, files in point_files]
        trace = Trace(points, args.clock_offset)
        trace.run()

    rep = Report(an)
    rep.build()
    rep.ws = ws_results
    rep.ws_version = ts_ver
    if decrypted:
        rep.decrypted = decrypted
        rep.add_findings(decrypted.findings())
    if not trace_mode or flows_wanted:
        def reopen(st):
            path = origin_path(origins[st.name], temps)
            with open(path, "rb") as fh:
                gz = fh.read(2) == b"\x1f\x8b"
            return gzip.open(path, "rb") if gz else open(path, "rb", buffering=1024 * 1024)
        if rep.flows.choose(args.flow_top, flows_wanted):
            print("Reading the problem conversations packet by packet ...")
            rep.flows.read_again(reopen, not args.no_decap)
        elif flows_wanted:
            print("  WARNING: no connection matches --flow %s" % args.flow)
    lines = rep.text(flt, args.top, trace=trace, trace_top=args.trace_top)
    if an.pk_full:
        lines.insert(3, "NOTE: very large captures - the trace used the first %s matching packets per capture "
                        "point. Give the source / destination IPs and port to focus it." % format(PK_CAP_TOTAL, ","))
    out_dir = args.out or "pcap_report_%s" % datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(rep.summary.as_dict(), fh, indent=1)
    rep.write_csv(out_dir)
    rep.flows.write_csv(out_dir)
    files = ["report.txt", "summary.json", "connections.csv", "ip_summary.csv", "latency.csv", "stages.csv"]
    if decrypted:
        decrypted.write_csv(out_dir)
        files.append("http_requests.csv")
    if trace:
        trace.write_csv(out_dir)
        files += ["trace_connections.csv", "trace_packets.csv"]
    if rep.ws:
        files.append("wireshark_check.csv")
    print("")
    print("\n".join(lines))
    print("")
    print("Report saved in %s/ (%s)" % (out_dir, ", ".join(files)))


if __name__ == "__main__":
    main()
