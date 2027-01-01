#!/usr/bin/env python3
"""
Meghdoot VS Log Analyzer  (avi_vslog_analyzer.py, v2)

Reads the logs exported from an Avi virtual service (Applications > Virtual
Services > the VS > Logs > Export) and explains them: which response codes, who
sent them (the backend server or Avi itself), whether the problem is limited to
one server, context path or client, and when it started.

It works offline on the exported file. It never contacts a controller.

  python3 avi_vslog_analyzer.py logs.csv                     (last 30 minutes in the file)
  python3 avi_vslog_analyzer.py logs.csv --window 15
  python3 avi_vslog_analyzer.py logs.csv --window all
  python3 avi_vslog_analyzer.py logs.csv --from "2026-12-24 14:00" --to "2026-12-24 14:30"
  python3 avi_vslog_analyzer.py a.csv b.csv --server 10.20.3.21 --path /loans --code 503

INPUT
  .csv from the Export button, .json from /api/analytics/logs, one-JSON-per-line
  logs (log streaming / syslog), each also as .gz or .zip. Several files are
  merged and duplicate entries are counted once. HTTP and L4 (TCP/UDP) logs.

"LAST 30 MINUTES" counts back from the newest entry in the file, not from the
clock, so a file exported yesterday gives the same answer today.

OUTPUT (folder, --out)
  report.html      the findings with timeline and tables; opens in any browser
  report.txt       the same as text, to paste into a ticket or mail
  errors.csv       every problem entry with the cause given to it
  servers.csv      per backend server: requests, errors, failed connections, times
  summary.json     the findings, for avi_techsupport_analyzer.py --vslogs
  patterns.csv     every finding with its share per server, path and client

PRIVACY
  Request/response headers, cookies, user ids and URL query strings are never
  written to the output, because they can hold tokens or customer data.

Python 3.6+ standard library only. No pip install.
"""

import argparse
import ast
import csv
import datetime
import gzip
import html
import io
import ipaddress
import json
import os
import re
import sys
import zipfile
from collections import Counter, OrderedDict

VERSION = "v2"
NAME = "Meghdoot VS Log Analyzer"
UTC = datetime.timezone.utc
MAX_BYTES = 2 * 1024 ** 3          # most bytes read from one file after unpacking
MAX_ROWS = 2000000
EXPORT_LIMIT = 10000               # the Avi UI exports at most this many entries
FEW = 5                            # below this many entries no pattern is claimed

# =================================================================== reading
ALIASES = {
    "timestamp": "report_timestamp", "time": "report_timestamp", "report_time": "report_timestamp",
    "date": "report_timestamp", "response": "response_code", "status_code": "response_code",
    "server_response": "server_response_code", "uri": "uri_path", "path": "uri_path", "url": "uri_path",
    "client": "client_ip", "server": "server_ip", "virtual_service": "virtualservice",
    "virtualservice_name": "vs_name", "vs": "vs_name", "se": "service_engine", "se_name": "service_engine",
    "request_method": "method", "duration": "total_time", "significant_logs": "significant_log",
    "server_port": "server_dest_port", "x_forwarded_for": "xff",
}


class LogError(Exception):
    pass


def norm_key(k):
    k = re.sub(r"[^a-z0-9]+", "_", str(k or "").strip().lower()).strip("_")
    return ALIASES.get(k, k)


def limited_read(fh, name):
    data = fh.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise LogError("%s is larger than 2 GB when unpacked. Export a shorter time range." % name)
    return data


def open_texts(path):
    """Yield (name, text) for a file, looking inside .gz and .zip."""
    base = os.path.basename(path)
    with open(path, "rb") as fh:
        magic = fh.read(4)
    try:
        if magic[:2] == b"\x1f\x8b":
            with gzip.open(path, "rb") as fh:
                yield base, decode(limited_read(fh, base), base)
        elif magic == b"PK\x03\x04":
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
                if "[Content_Types].xml" in names:
                    raise LogError("%s is an Excel workbook. Use the CSV file exactly as Avi exported it (Excel can "
                                   "also change the times when it saves)." % base)
                got = False
                for n in names:
                    if n.lower().endswith((".csv", ".json", ".log", ".txt", ".ndjson")):
                        got = True
                        with z.open(n) as fh:
                            yield os.path.basename(n), decode(limited_read(fh, n), n)
                if not got:
                    raise LogError("%s has no .csv, .json, .log or .txt file inside." % base)
        else:
            with open(path, "rb") as fh:
                yield base, decode(limited_read(fh, base), base)
    except (zipfile.BadZipFile, EOFError, RuntimeError, OSError) as e:
        raise LogError("%s cannot be read: %s" % (base, e))


def decode(data, name):
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"):
        raise LogError("%s is a packet capture. Use the packet capture analyzer for it." % name)
    return data.decode("utf-8-sig", "replace")


def rows_from_text(text, name):
    """Return a list of dicts whatever the format."""
    s = text.lstrip()
    if not s:
        raise LogError("%s is empty." % name)
    if s[0] in "[{":
        try:
            doc = json.loads(s)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            if "error" in doc and "results" not in doc:
                raise LogError("%s holds an error from the controller, not logs: %s" % (name, str(doc["error"])[:200]))
            for k in ("results", "logs", "data"):
                if isinstance(doc.get(k), list):
                    doc = doc[k]
                    break
            else:
                doc = [doc]
        if isinstance(doc, list):
            return [r for r in doc if isinstance(r, dict)]
    out = []
    first = s.split("\n", 1)[0]
    if re.search(r'\{\s*"', first) and not re.match(r'^"?[A-Za-z_ .]+"?[,;\t]', first):
        for line in s.splitlines():                 # one JSON per line, maybe behind a syslog header
            i = line.find("{")
            if i >= 0:
                try:
                    r = json.loads(line[i:].strip())
                except ValueError:
                    continue
                if isinstance(r, dict):
                    out.append(r)
        if out:
            return out
    csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))
    lines = s.split("\n", 30)
    # the header is the first line that names Avi log fields (some exports put a title above it)
    for skip, line in enumerate(lines[:30]):
        for delim in (",", ";", "\t", "|"):
            try:
                keys = set(norm_key(c) for c in next(csv.reader([line], delimiter=delim), []))
            except csv.Error:
                continue
            if len(keys & KNOWN) >= 3:
                body = s.split("\n", skip)[skip] if skip else s
                rd = csv.DictReader(io.StringIO(body, newline=""), delimiter=delim)
                for r in rd:
                    r.pop(None, None)
                    out.append(r)
                    if len(out) >= MAX_ROWS:
                        break
                return out
    raise LogError("%s does not look like an exported Avi VS log: no Avi field names such as report_timestamp, "
                   "client_ip or response_code were found. Use the Export button on the VS Logs page." % name)


KNOWN = set("""report_timestamp client_ip client_src_port client_dest_port client_rtt response_code
server_response_code uri_path method host virtualservice vs_name service_engine server_ip server_dest_port
server_rtt total_time app_response_time data_transfer_time significant significant_log adf udf vcpu_id log_id
pool pool_name vs_ip request_length response_length server_name significance request_id""".split())


def to_int(v):
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return int(v)
    m = re.match(r"^\s*(-?\d+)(?:\.\d+)?\s*(?:ms)?\s*$", str(v))
    return int(m.group(1)) if m else None


def to_bool(v):
    if isinstance(v, bool):
        return v
    s = str(v if v is not None else "").strip().lower()
    return True if s in ("true", "1", "yes") else False if s in ("false", "0", "no") else None


def to_ip(v):
    if v is None or v == "":
        return ""
    if isinstance(v, dict):
        v = v.get("addr", "")
    s = str(v).strip().strip("[]")
    if re.match(r"^\d{5,10}$", s):
        s = str(ipaddress.ip_address(int(s))) if int(s) < 2 ** 32 else s
    if s in ("0.0.0.0", "::", "0", "None", "null", "-"):
        return ""
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return s[:64]


def to_time(v):
    """-> (datetime, had_zone). None when it cannot be read without guessing."""
    if v is None or v == "":
        return None, False
    s = str(v).strip().strip("'\"")
    if re.match(r"^\d{10}(\.\d+)?$|^\d{13}$|^\d{16}$|^\d{19}$", s):
        n = float(s)
        digits = len(s.split(".")[0])
        n /= {10: 1, 13: 1e3, 16: 1e6, 19: 1e9}[digits]
        return datetime.datetime.fromtimestamp(n, UTC), True
    m = re.match(r"^(\d{4})-(\d\d)-(\d\d)[T ,]+(\d\d):(\d\d)(?::(\d\d)(?:[.,:](\d{1,9}))?)?\s*"
                 r"(Z|UTC|GMT|[+-]\d\d:?\d\d)?$", s)
    if not m:
        return None, False
    y, mo, d, hh, mi, ss = (int(x or 0) for x in m.groups()[:6])
    us = int((m.group(7) or "0").ljust(6, "0")[:6])
    try:
        t = datetime.datetime(y, mo, d, hh, mi, min(ss, 59), us)
    except ValueError:
        return None, False
    z = m.group(8)
    if not z:
        return t.replace(tzinfo=UTC), False
    return t.replace(tzinfo=parse_zone(z)), True


def parse_zone(text):
    s = (text or "").strip()
    if s.upper() in ("Z", "UTC", "GMT"):
        return UTC
    if s.upper() == "IST":
        s = "+05:30"
    m = re.match(r"^([+-])(\d\d):?(\d\d)$", s)
    if not m or int(m.group(2)) > 14 or int(m.group(3)) > 59:
        raise ValueError(text)
    d = datetime.timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return datetime.timezone(-d if m.group(1) == "-" else d)


def zone_name(tz):
    m = int(tz.utcoffset(None).total_seconds() // 60)
    if m == 330:
        return "IST"
    if m == 0:
        return "UTC"
    return "UTC%s%02d:%02d" % ("-" if m < 0 else "+", abs(m) // 60, abs(m) % 60)


def as_obj(v):
    if isinstance(v, (dict, list)):
        return v
    s = str(v or "").strip()
    if s[:1] in "[{" and len(s) < 200000:
        for f in (json.loads, ast.literal_eval):
            try:
                return f(s)
            except (ValueError, SyntaxError, MemoryError, RecursionError):
                pass
    return s


def flags_of(r):
    """Reasons Avi gave for logging the entry, as UPPER_CASE names without the ADF_ prefix."""
    out = []
    for key in ("significant_log", "significance"):
        v = as_obj(r.get(key))
        if isinstance(v, str):
            v = re.findall(r"ADF_\w+", v) or [x for x in re.split(r"[;,|\[\]'\"]+", v) if x.strip()]
        if isinstance(v, dict):
            v = list(v.values())
        for x in v or []:
            f = re.sub(r"[^A-Z0-9]+", "_", str(x).upper()).strip("_")
            f = re.sub(r"^ADF_", "", f)
            if len(f) > 2 and f not in out and not f.isdigit():
                out.append(f[:120])
        if out:
            break
    return out


class Rec(object):
    __slots__ = ("t", "vs", "vip", "vport", "se", "client", "cport", "xff", "method", "host", "path", "ctx", "gpath",
                 "query", "code", "scode", "server", "sport", "sname", "pool", "snat", "snatport", "flags", "sig",
                 "state", "crtt", "srtt", "app", "xfer", "total", "tried", "reused", "waf", "rule", "waf_rules",
                 "auth", "http", "cause", "ok", "key", "ds", "cache", "sni", "tls", "rid", "ended")

    @property
    def srv(self):
        if not self.server:
            return ""
        return "%s:%s" % ("[%s]" % self.server if ":" in self.server else self.server, self.sport) if self.sport \
            else self.server


def group_path(p):
    """/loans/api/v1/customer/88213 -> /loans/api/v1/customer/*  (ids vary per request)"""
    segs = []
    for s in p.split("/"):
        if re.match(r"^\d+$|^[0-9a-fA-F-]{16,}$", s) or (len(s) > 24 and re.search(r"\d", s)):
            s = "*"
        segs.append(s)
    return "/".join(segs)[:160]


def make_rec(raw, seen_fields):
    r = {}
    for k, v in raw.items():
        k = norm_key(k)
        if v not in (None, "") and k not in r:
            r[k] = v
            seen_fields[k] += 1
    if not r:
        return None
    o = Rec()
    o.t, zone = to_time(r.get("report_timestamp") or r.get("start_timestamp"))
    o.vs = str(r.get("vs_name") or r.get("virtualservice") or "")[:200]
    if "#" in o.vs:                      # API refs look like .../virtualservice-uuid#name
        o.vs = o.vs.rsplit("#", 1)[1]
    o.vip, o.vport = to_ip(r.get("vs_ip") or r.get("vs_ip6")), to_int(r.get("client_dest_port"))
    o.se = str(r.get("service_engine") or "")[:120]
    if "#" in o.se:
        o.se = o.se.rsplit("#", 1)[1]
    o.client = to_ip(r.get("client_ip")) or to_ip(r.get("client_ip6"))
    o.cport = to_int(r.get("client_src_port"))
    x = re.split(r"[,\s]+", str(r.get("xff") or "").strip())[0]
    o.xff = to_ip(x) if x else ""
    o.method, o.host = str(r.get("method") or "")[:20], str(r.get("host") or "")[:200]
    uri = str(r.get("uri_path") or "")
    o.path, _, q = uri.partition("?")
    o.path = re.sub(r"[\x00-\x1f\x7f]", "?", o.path)[:400]
    o.query = bool(q or r.get("uri_query"))
    seg = [s for s in o.path.split("/") if s]
    o.ctx = ("/" + seg[0][:80]) if seg and (len(seg) > 1 or "." not in seg[0]) else ("/" if o.path else "")
    o.gpath = group_path(o.path) if o.path else ""
    o.code, o.scode = to_int(r.get("response_code")), to_int(r.get("server_response_code"))
    o.server = to_ip(r.get("server_ip")) or to_ip(r.get("server_ip6"))
    o.sport, o.sname = to_int(r.get("server_dest_port")), str(r.get("server_name") or "")[:120]
    o.pool = str(r.get("pool_name") or r.get("pool") or "")[:160]
    if "#" in o.pool:
        o.pool = o.pool.rsplit("#", 1)[1]
    o.snat = to_ip(r.get("server_conn_src_ip")) or to_ip(r.get("server_conn_src_ip6"))
    o.snatport = to_int(r.get("server_src_port"))
    o.flags = flags_of(r)
    adf, sig = to_bool(r.get("adf")), to_int(r.get("significant"))
    o.sig = True if (adf or sig or o.flags) else (False if (adf is False or sig == 0) else None)
    o.state = re.sub(r"^AVI_HTTP_REQUEST_STATE_", "", str(r.get("request_state") or "").upper())
    o.crtt, o.srtt = to_int(r.get("client_rtt")), to_int(r.get("server_rtt"))
    o.app, o.xfer = to_int(r.get("app_response_time")), to_int(r.get("data_transfer_time"))
    o.total, o.tried = to_int(r.get("total_time")), to_int(r.get("servers_tried"))
    if o.total is None:
        o.total = to_int(r.get("response_time_last_byte"))
    o.reused = to_bool(r.get("server_connection_reused"))
    waf = as_obj(r.get("waf_log"))
    o.waf = str(r.get("waf_log_status") or (waf.get("status") if isinstance(waf, dict) else "") or "").upper()
    if not o.waf and isinstance(waf, str):
        m = re.search(r"status\W+([A-Za-z_]+)", waf)
        o.waf = m.group(1).upper() if m else ""
    ids = re.findall(r"rule_id\W+(\d+)", json.dumps(waf) if isinstance(waf, (dict, list)) else str(waf)) if waf else []
    ids += re.findall(r"\b(\d{4,8})\b", str(r.get("waf_log_rule_logs_rule_id") or ""))
    o.waf_rules = sorted(set(ids))[:10]
    o.rule = ""
    for k in ("http_security_policy_rule_name", "network_security_policy_rule_name", "http_request_policy_rule_name",
              "http_response_policy_rule_name"):
        if r.get(k):
            o.rule = "%s (%s)" % (str(r[k])[:120], k.replace("_policy_rule_name", "").replace("_", " ").replace(
                "http", "HTTP") + " policy")
            break
    o.auth = str(r.get("auth_status") or "").upper()
    o.ds = bool(r.get("datascript_error_trace")) and as_obj(r.get("datascript_error_trace")) not in ({}, "{}", [])
    o.cache = to_bool(r.get("cache_hit")) is True
    o.sni, o.tls = str(r.get("sni_hostname") or "")[:200], str(r.get("ssl_version") or "")[:20]
    o.rid = str(r.get("request_id") or "")[:60]
    o.ended = to_bool(r.get("connection_ended"))
    o.http = bool(o.method or o.path or o.code or o.state or "response_code" in r)
    lid = r.get("log_id")
    o.key = (o.se, str(r.get("vcpu_id")), str(lid), str(r.get("report_timestamp"))) if lid not in (None, "") else None
    if not (o.client or o.server or o.code is not None or o.flags):
        return None
    return o, zone


def load(paths):
    recs, fields, info, seen = [], Counter(), [], set()
    zones = Counter()
    dup = bad = 0
    for p in paths:
        for name, text in open_texts(p):
            rows = rows_from_text(text, name)
            n = 0
            for raw in rows:
                got = make_rec(raw, fields)
                if got is None:
                    bad += 1
                    continue
                o, zone = got
                if o.key is not None:
                    if o.key in seen:
                        dup += 1
                        continue
                    seen.add(o.key)
                if o.t is not None:
                    zones[zone] += 1
                recs.append(o)
                n += 1
            info.append((name, len(rows), n))
    if not recs:
        raise LogError("The file has no log entries. Check the time range and the search filter on the VS Logs page, "
                       "and export again.")
    return recs, fields, info, dup, bad, zones


# =============================================================== what happened
# cause -> (who / where, short title, meaning, what to check). {x} are filled per finding.
SERVER, AVI, CONN, CLIENT = "Backend server", "Avi", "Avi to server", "Client"
CAUSES = OrderedDict([
    ("backend5", (SERVER, "{code} sent by the backend server",
                  "The server received the request and answered with {code} itself. Avi only passed it on, so "
                  "this points to the server and not to the load balancer.",
                  ["Application and web server logs on {servers} at the times below",
                   "What that server depends on: database, downstream API, thread or connection pool",
                   "A direct request to the server, bypassing the VIP: it should give the same {code}"])),
    ("no_server", (AVI, "{code} from Avi: no server to send the request to",
                   "Avi answered {code} itself and no backend server was picked. This normally means every server in the "
                   "pool was marked down or disabled at that moment, or the pool or VS had no usable pool.",
                   ["Pool{pools} in the Avi UI: server status, and Events for \"server down\" at the times below",
                    "Why the health monitor failed: port, expected response code, response text, timeout",
                    "Whether servers were disabled, or reached their maximum connections"])),
    ("srv_refused", (CONN, "Server refused the connection from Avi",
                     "The server answered Avi's SYN with a reset. Nothing accepted the connection on that port, or "
                     "something on the path rejected it.",
                     ["On {servers}: is the application running and listening on that port",
                      "Host firewall or connection backlog limit on the server",
                      "A capture on the SE for {snat} to the server"])),
    ("srv_syn", (CONN, "Server did not answer the connection from Avi",
                 "Avi sent a SYN to the server and got no answer in time. The server is down or overloaded, or the "
                 "path drops the packets.",
                 ["Is {servers} up and reachable from the SE",
                  "Firewall / NSX DFW rule from the SE IP {snat} to the server port",
                  "Captures on the SE and on the server for the same connection"])),
    ("srv_connfail", (CONN, "Avi could not set up the connection to the server",
                      "The request stopped while Avi was connecting to the server, so the server never handled it.",
                      ["State of {servers} and its port at the times below",
                       "Avi pool Events, and SE health (memory, connections, SNAT ports)"])),
    ("srv_ssl", (CONN, "TLS handshake between Avi and the server failed",
                 "The TCP connection reached the server but the TLS session was not set up.",
                 ["SSL profile and server certificate settings on pool{pools}",
                  "Certificate, TLS versions and ciphers on {servers}"])),
    ("srv_reset", (CONN, "Server reset the connection before answering",
                   "The server accepted the connection and then closed it with a reset, without a response.",
                   ["Application log on {servers}: crash, restart, or worker limit",
                    "Server idle timeout shorter than Avi's connection reuse timeout, if the failures are on reused "
                    "connections ({reused})",
                    "A firewall or WAF between Avi and the server that resets the session"])),
    ("srv_noreply", (CONN, "Server took the request but did not reply in time",
                     "Avi was connected to the server and waited for the response until the timeout.",
                     ["Slow or hung processing on {servers}: threads, database, downstream calls",
                      "Compare the time this page needs with the server timeout set in Avi"])),
    ("changed", (AVI, "Server answered {scode} but the client got {code}",
                 "The backend response was replaced on its way through Avi.",
                 ["HTTP response policy, DataScript or custom error page on the VS",
                  "Server reselect settings on the pool"])),
    ("waf", (AVI, "{code} from Avi: blocked by WAF",
             "The WAF policy on the VS rejected the request. It did not reach the backend.",
             ["WAF rule{rules} in the VS log entry: real attack or false positive",
              "If the request is valid, an exception for this path or parameter"])),
    ("policy", (AVI, "{code} from Avi: blocked or answered by a policy",
                "A policy rule on the VS produced this response: {rule}.",
                ["Whether that rule is meant to match these requests"])),
    ("rate", (AVI, "{code} from Avi: rate limit reached",
              "The client or the VS went over a configured request or connection rate.",
              ["Rate limits on the VS and application profile", "Whether the traffic from {clients} is expected"])),
    ("auth", (AVI, "{code} from Avi: authentication",
              "Avi's own authentication on the VS did not let the request through.",
              ["Authentication (SAML / LDAP / JWT) settings on the VS and the identity provider"])),
    ("datascript", (AVI, "{code} from Avi: DataScript error",
                    "A DataScript on the VS failed while handling the request.",
                    ["The DataScript error in the VS log entry, and recent changes to the script"])),
    ("bad_request", (AVI, "{code} from Avi: request not acceptable",
                     "Avi could not accept the request as the client sent it, so it did not go to a server{badwhy}.",
                     ["The client or proxy in front: URL (http or https), port, headers and request size"])),
    ("avi_other5", (AVI, "{code} generated by Avi",
                    "No response from a backend server is recorded for these requests. Avi sent {code} itself.",
                    ["VS and pool Events, and SE health, at the times below"])),
    ("avi_other4", (AVI, "{code} generated by Avi",
                    "No response from a backend server is recorded for these requests. Avi sent {code} itself.",
                    ["HTTP policies, content switching rules and DataScripts on the VS for these paths"])),
    ("unknown5", ("Not recorded", "{code} returned to clients, sender not recorded",
                  "This export has no server_response_code, so it cannot be said whether the server or Avi sent it.",
                  ["Open one of the sample entries in the VS log page: it shows the server's own response code"])),
    ("client_ssl", (CLIENT, "TLS handshake between client and Avi failed",
                    "The client reached the VIP but the TLS session was not set up, so no request was sent.",
                    ["TLS versions and ciphers of the client against the SSL profile on the VS",
                     "Whether the client trusts the certificate chain on the VS (and mutual TLS, if used)"])),
    ("client_gone", (CLIENT, "Client closed before the response was complete",
                     "The client reset, aborted or timed out. This can be a user leaving the page, or a client or proxy "
                     "timeout shorter than the response time.",
                     ["Compare the total time of these entries with the client's or proxy's timeout"])),
    ("backend4", (SERVER, "{code} sent by the backend server",
                  "The server received the request and answered {code} itself. {hint4}",
                  ["{check4}"])),
    ("unknown4", ("Not recorded", "{code} returned to clients, sender not recorded",
                  "This export has no server_response_code, so it cannot be said whether the server or Avi sent it.",
                  ["Open one of the sample entries in the VS log page: it shows the server's own response code"])),
    ("net_block", (AVI, "Connection blocked by a network security policy",
                   "A network security policy rule on the VS stopped the connection: {rule}.",
                   ["Whether that rule is meant to match these clients"])),
])
HINT4 = {
    400: ("It could not accept the request as it was sent.", "The request format, headers and size against what the application expects"),
    401: ("One 401 before a login or an NTLM / Kerberos exchange is normal; many for the same client are not.",
          "Whether the same clients succeed right after, and the login or token service"),
    403: ("The application or its web server denied access.", "Permissions, IP allow-list or WAF on the server side"),
    404: ("The path does not exist on that server.",
          "Whether the application is deployed on every server, and whether the URL is right"),
    405: ("The method is not allowed on that path.", "The method the client uses against what the application supports"),
    408: ("It waited too long for the client's request.", "Slow clients or uploads, and the server's request timeout"),
    413: ("The request body is over its limit.", "Upload size limit on the server"),
    429: ("It limited the request rate.", "Rate limits in the application"),
}
CODE_TEXT = {200: "OK", 201: "Created", 204: "No content", 206: "Partial content", 301: "Moved permanently", 302: "Redirect", 303: "See other",
             304: "Not modified", 307: "Temporary redirect", 308: "Permanent redirect", 400: "Bad request",
             401: "Not authenticated", 403: "Forbidden", 404: "Not found", 405: "Method not allowed",
             408: "Request timeout", 409: "Conflict", 411: "Length required", 413: "Request too large", 414: "URL too long",
             415: "Unsupported media type", 422: "Not processable", 429: "Too many requests", 499: "Client closed the request",
             500: "Internal server error", 501: "Not implemented", 502: "Bad gateway", 503: "Service unavailable", 504: "Gateway timeout"}
CONN_CAUSES = ("srv_refused", "srv_syn", "srv_connfail", "srv_ssl", "srv_reset", "srv_noreply")
TIER = {}
for _c in CAUSES:
    TIER[_c] = 2 if _c in ("backend4", "unknown4", "client_gone", "avi_other4", "auth", "bad_request") else \
        (1 if _c in ("waf", "policy", "rate", "client_ssl", "net_block") else 0)


def has(rec, pattern):
    return any(re.search(pattern, f) for f in rec.flags)


def classify(o, scode_logged):
    """Set o.cause ('' = no problem) and o.ok (the client still got a good answer)."""
    code, sc = o.code or 0, o.scode or 0
    o.cause, o.ok = "", 100 <= code < 400
    refused = has(o, r"SERVER_CONN_SETUP_REFUSED|SERVER.*REFUSED")
    syn = has(o, r"SERVER_CONN_SETUP_TIMED?_?OUT|SERVER_CONN.*SETUP.*TIME")
    setup = has(o, r"SERVER_CONN_SETUP_FAILED|UDP_CONN_SETUP_FAILED")
    sreset = has(o, r"SERVER_SENT_RESET|SERVER.*_RESET")
    sslsrv = has(o, r"SERVER.*(SSL|TLS|CERT)|(SSL|TLS|CERT).*SERVER_CERT") or o.state == "SSL_HANDSHAKE_TO_UPSTREAM"
    snorep = has(o, r"SERVER_CONN_TIMED?_?OUT|(UPSTREAM|SERVER).*(RESPONSE|REQUEST)_TIME_?D?_?OUT")
    conn = ("srv_refused" if refused else "srv_syn" if syn else "srv_ssl" if sslsrv and not sc else
            "srv_connfail" if setup else "")
    cgone = has(o, r"CLIENT_(SENT_RESET|CONN_ABORTED|CONN_TIMED|REQUEST_TIME)")
    if o.http and o.ok:
        if conn:
            o.cause = conn                       # a server failed but a retry on another one worked
        return
    if not o.http:                               # L4 connection log
        o.ok = False
        if conn:
            o.cause = conn
        elif has(o, r"NO_.*SERVER|POOL.*DOWN|NO_.*POOL"):
            o.cause = "no_server"
        elif has(o, r"RATE_?LIMIT|CONN.*NOT_ALLOWED"):
            o.cause = "rate"
        elif o.rule and has(o, r"POLICY|DENY|DROP"):
            o.cause = "net_block"
        elif has(o, r"CLIENT_CONN_SETUP|CLIENT_CONN_ABORTED"):
            o.cause = "client_gone"
        elif has(o, r"SSL|TLS|CERT"):
            o.cause = "client_ssl"
        elif sreset:
            o.cause = "srv_reset"
        elif snorep:
            o.cause = "srv_noreply"
        else:
            o.ok = True
        return
    if sc >= 400 and sc == code:
        o.cause = "backend5" if code >= 500 else "backend4"
        return
    if sc and code >= 400:
        o.cause = "changed"
        return
    if code >= 400 or code == 0:
        # who refused it inside Avi
        if has(o, r"RATE_?LIMIT") or code == 429:
            o.cause = "rate"
        elif o.waf == "REJECTED" or has(o, r"WAF.*(REJECT|BLOCK)"):
            o.cause = "waf"
        elif o.ds or has(o, r"DATA_?SCRIPT"):
            o.cause = "datascript"
        elif conn:
            o.cause = conn
        elif sreset:
            o.cause = "srv_reset"
        elif snorep:
            o.cause = "srv_noreply"
        elif has(o, r"NO_.*SERVER|POOL.*DOWN|NO_.*POOL"):
            o.cause = "no_server"
        elif code >= 400 and has(o, r"AUTH|SAML|OAUTH|JWT") or "FAILURE" in o.auth or "UNAUTHORIZED" in o.auth:
            o.cause = "auth"
        elif code >= 400 and o.rule and ("security" in o.rule or "request policy" in o.rule):
            o.cause = "policy"
        elif cgone and code in (0, 408, 499):
            o.cause = "client_gone"
        elif has(o, r"SSL|TLS|CERT") and not o.path and code == 0:
            o.cause = "client_ssl"
        elif has(o, r"BAD_REQUEST|PLAIN_HTTP|INVALID|MALFORMED|UNSUPPORTED|NO_HOST|TOO_(LARGE|LONG|BIG)|HEADER") \
                and 400 <= code < 500:
            o.cause = "bad_request"
        elif o.state == "CONNECT_TO_UPSTREAM" and o.server:
            o.cause = "srv_connfail"
        elif code == 504 or (o.state in ("READ_RESP_HDR_FROM_UPSTREAM", "SEND_REQ_TO_UPSTREAM") and code >= 500):
            o.cause = "srv_noreply"
        elif code == 503 and not o.server:
            o.cause = "no_server"
        elif not scode_logged and o.server and code:
            o.cause = "unknown5" if code >= 500 else "unknown4"
        elif code == 0:
            o.cause = "client_gone"
        elif code == 499:
            o.cause = "client_gone"
        elif code in (400, 408, 411, 413, 414):
            o.cause = "bad_request"
        else:
            o.cause = "avi_other5" if code >= 500 else "avi_other4"


# =================================================================== patterns
DIMS = [("srv", "backend server", "backend servers"), ("ctx", "context path", "context paths"),
        ("gpath", "URL", "URLs"), ("client", "client IP", "client IPs"),
        ("xff", "original client (X-Forwarded-For)", "original clients (X-Forwarded-For)"),
        ("host", "host name", "host names"), ("method", "method", "methods"),
        ("pool", "pool", "pools"), ("se", "Service Engine", "Service Engines"),
        ("snat", "SNAT IP", "SNAT IPs"), ("vs", "virtual service", "virtual services")]
MAIN_DIMS = ("srv", "ctx", "client")


CACHE = {}


def locate(attr, one, many, group, window, sig_only):
    """Is this group of entries limited to certain values of a field, compared with the other traffic?"""
    vals = Counter(getattr(r, attr) for r in group if getattr(r, attr))
    n = sum(vals.values())
    res = {"dim": attr, "one": one, "many": many, "vals": vals, "kind": "", "text": ""}
    if n < 0.5 * len(group):
        res["kind"] = "absent"
        return res
    if CACHE.get("win") is not window:
        CACHE.clear()
        CACHE["win"] = window
    if attr not in CACHE:
        CACHE[attr] = Counter(getattr(r, attr) for r in window if getattr(r, attr))
    allv = CACHE[attr]
    rest = allv - vals
    restn = sum(rest.values())
    total = len(allv)
    top, tn = vals.most_common(1)[0]
    if total == 1:
        res.update(kind="single", text="Only one %s is in these logs (%s), so there is nothing to compare it with."
                                       % (one, top))
        return res
    if len(group) < FEW:
        res.update(kind="few", text="Seen on %s; %d is too few to call a pattern." % (
            ", ".join(v for v, _ in vals.most_common(3)), len(group)))
        return res
    share, rshare = tn / n, (rest[top] / restn if restn else 0.0)
    cover, picked = 0, []
    for v, c in vals.most_common():
        picked.append(v)
        cover += c
        if cover >= 0.9 * n:
            break
    pr = sum(rest[v] for v in picked) / restn if restn else 0.0
    if len(picked) <= 3 and len(picked) <= total / 2.0 and pr < 0.6:
        others = total - len(vals)
        many_txt = "%s: %d of %d entries" % (", ".join(picked), cover, n)
        tail = ("The other %d %s in these logs do not have it." % (others, many if others != 1 else one)
                if len(vals) == len(picked) and others > 1 else
                "The other %s in these logs does not have it." % one if len(vals) == len(picked) and others == 1 else
                "%d of the %d %s have it at all." % (len(vals), total, many))
        if restn < 10:
            tail += " Few other entries to compare with, so treat this as an indication."
        res.update(kind="limited", picked=picked, text="Limited to %s. %s" % (many_txt, tail))
    elif restn >= 10 and share >= 0.5 and share >= 2 * rshare:
        res.update(kind="mostly", picked=[top], text="Mostly %s: %d of %d entries (%.0f%%), against %.0f%% of the other "
                                                     "traffic." % (top, tn, n, 100 * share, 100 * rshare))
    else:
        cnt = ", ".join("%s (%d)" % (v, c) for v, c in vals.most_common(3))
        res.update(kind="spread", text="Not limited to one %s: seen on %d of %d. Highest: %s." % (one, len(vals), total, cnt))
    return res


def pctl(vals, p):
    v = sorted(x for x in vals if x is not None)
    return v[min(len(v) - 1, int(round(p * (len(v) - 1))))] if v else None


def join_some(items, n=3, empty=""):
    items = [i for i in items if i]
    if not items:
        return empty
    return ", ".join(items[:n]) + (" and %d more" % (len(items) - n) if len(items) > n else "")


def plural(n, one, many=None):
    return "%s %s" % ("{:,}".format(n), one if n == 1 else (many or one + "s"))


class Result(object):
    pass


def build(recs, fields, args):
    """Everything the reports show."""
    R = Result()
    scode_logged = fields.get("server_response_code", 0) > 0
    for o in recs:
        classify(o, scode_logged)
    timed = [o for o in recs if o.t is not None]
    R.untimed = len(recs) - len(timed)
    flt = [o for o in (timed if timed else recs) if keep(o, args)]
    if not flt:
        raise LogError("No entry matches the filter (%s). %s entries were read." % (filter_text(args),
                                                                                 "{:,}".format(len(recs))))
    flt.sort(key=lambda o: o.t or datetime.datetime.min.replace(tzinfo=UTC))
    R.first, R.last = (flt[0].t, flt[-1].t) if timed else (None, None)
    lo, hi = args.t_from, args.t_to
    if timed and not lo and not hi and args.window:
        lo = R.last - datetime.timedelta(minutes=args.window)
    win = [o for o in flt if (not lo or o.t >= lo) and (not hi or o.t <= hi)] if timed else flt
    if not win:
        raise LogError("No entry between the chosen times. The logs run from %s to %s." % (
            args.fmt(R.first), args.fmt(R.last)))
    R.win, R.all = win, flt
    R.lo, R.hi = (win[0].t, win[-1].t) if timed else (None, None)
    R.start = lo if lo and timed else R.lo
    R.http = sum(1 for o in win if o.http)
    good = [o for o in win if not o.cause]
    R.good = len(good)
    R.healthy = sum(1 for o in good if o.sig is not True)
    R.sig_only = R.healthy == 0
    R.problems = [o for o in win if o.cause]
    R.visible = [o for o in R.problems if not o.ok]
    R.scode_logged = scode_logged
    R.has_server = any(o.server for o in recs)
    R.no_time_series = not timed
    # findings
    groups = OrderedDict()
    for o in R.problems:
        k = (o.cause, o.code if o.http else None, o.scode if o.cause == "changed" else None, o.ok)
        groups.setdefault(k, []).append(o)
    R.findings = [finding(k, g, win, flt, R, args) for k, g in groups.items()]
    big = max([len(f["recs"]) for f in R.findings if not f["hidden"]] or [1])
    for f in R.findings:
        t = TIER[f["cause"]] + (3 if f["hidden"] else 0)
        if len(f["recs"]) < max(3, 0.01 * big):          # a handful must not hide the main problem
            t += 3
        f["rank"] = (t, -len(f["recs"]))
    R.findings.sort(key=lambda f: f["rank"])
    R.servers = server_table(win, R, args)
    R.codes = code_table(win)
    R.slow = slow_finding(win, args)
    R.ctx = value_table(win, "ctx")
    R.clients = value_table(win, "client")
    R.xff = value_table(win, "xff")
    R.flags = Counter(f for o in win for f in o.flags)
    R.hops = hops(win)
    R.timeline = timeline(R, args) if timed else None
    R.headline, R.sub = headline(R, args)
    R.notes = notes(R, recs, fields, args)
    return R


def keep(o, a):
    if a.client and not in_nets(o.client, a.client) and not in_nets(o.xff, a.client):
        return False
    if a.server and not in_nets(o.server, a.server):
        return False
    if a.path and not o.path.startswith(a.path):
        return False
    if a.code and not any((o.code or 0) == c or (c < 10 and (o.code or 0) // 100 == c) for c in a.code):
        return False
    return True


def in_nets(ip, nets):
    try:
        x = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(x in n for n in nets if x.version == n.version)


def filter_text(a):
    p = []
    if a.client:
        p.append("client " + ", ".join(short_net(n) for n in a.client))
    if a.server:
        p.append("server " + ", ".join(short_net(n) for n in a.server))
    if a.path:
        p.append("path " + a.path)
    if a.code:
        p.append("code " + ", ".join("%dxx" % c if c < 10 else str(c) for c in a.code))
    return "; ".join(p) or "none"


def short_net(n):
    return str(n.network_address) if n.num_addresses == 1 else str(n)


def finding(k, g, win, flt, R, args):
    cause, code, scode, hidden = k
    who, title, why, checks = CAUSES[cause]
    f = {"cause": cause, "code": code, "recs": g, "hidden": hidden, "who": who, "n": len(g)}
    srv = [v for v, _ in Counter(o.srv for o in g if o.srv).most_common()]
    pools = [v for v, _ in Counter(o.pool for o in g if o.pool).most_common()]
    snat = [v for v, _ in Counter(o.snat for o in g if o.snat).most_common()]
    rules = sorted(set(x for o in g for x in o.waf_rules))
    rule = join_some([v for v, _ in Counter(o.rule for o in g if o.rule).most_common()], 2, "name not in the export")
    reused = sum(1 for o in g if o.reused)
    known = sum(1 for o in g if o.reused is not None)
    h4 = HINT4.get(code, ("", "Application and web server logs for these requests"))
    badwhy = ""
    if any("PLAIN_HTTP" in x for o in g for x in o.flags):
        badwhy = ": plain HTTP was sent to the HTTPS port"
    ctx = {"code": code if code else "no response code", "scode": scode, "servers": join_some(srv, 3, "the pool servers"),
           "pools": " " + join_some(pools, 2) if pools else "", "snat": join_some(snat, 2, "the SE"),
           "rules": " " + join_some(rules, 4) if rules else "", "rule": rule,
           "clients": join_some([v for v, _ in Counter(o.client for o in g).most_common()], 3, "these clients"),
           "reused": "%d of %d were" % (reused, known) if known else "not recorded in this export",
           "hint4": h4[0], "check4": h4[1], "badwhy": badwhy}
    f["title"] = title.format(**ctx)
    if cause in CONN_CAUSES and code and not hidden:
        f["title"] += ", client got %d" % code
    elif cause in CONN_CAUSES and R.http and not hidden:
        f["title"] += ", client got no response"
    f["why"] = why.format(**ctx).strip()
    f["checks"] = [c.format(**ctx) for c in checks]
    if cause == "no_server" and not R.has_server:
        f["why"] += (" No entry in this file names a backend server, which fits, but confirm it by opening one of the "
                     "sample entries in the VS log page.")
    if hidden:
        f["title"] += ", retry worked"
        f["why"] += (" Clients still got a good answer because Avi tried another server. The server shown in these "
                     "entries is the one that answered, not the one that failed.")
        f["checks"] = ["Pool%s Events and health monitor history, to see which server failed" % ctx["pools"]]
    f["locs"] = OrderedDict()
    for attr, one, many in DIMS:
        if hidden and attr in ("srv", "snat"):
            continue
        f["locs"][attr] = locate(attr, one, many, g, win, R.sig_only)
    if f["locs"]["gpath"]["kind"] != "limited" or len(f["locs"]["gpath"]["picked"]) > 1 or \
            f["locs"]["gpath"]["picked"] == f["locs"]["ctx"].get("picked"):
        f["locs"].pop("gpath")
    f["rate"] = "" if R.sig_only or hidden else rate_text(f, win)
    f["when"] = when(k, g, flt, R, args) if g[0].t else {"text": "", "kind": ""}
    idx = sorted(set([0, len(g) // 2, len(g) - 1]))
    f["samples"] = [g[i] for i in idx]
    f["time"] = dict((a, pctl([getattr(o, a) for o in g], .5)) for a in ("crtt", "srtt", "app", "xfer", "total"))
    return f


def rate_text(f, win):
    """How often the affected combination fails: 'all of it' and 'one in ten' lead to different checks."""
    pick = [(a, f["locs"][a]["picked"]) for a in ("srv", "gpath", "ctx", "client")
            if a in f["locs"] and f["locs"][a]["kind"] == "limited"]
    if any(a == "gpath" for a, _ in pick):
        pick = [x for x in pick if x[0] != "ctx"]
    if not pick:
        return ""
    first, last = f["recs"][0].t, f["recs"][-1].t
    same = [o for o in win if all(getattr(o, a) in v for a, v in pick) and (first is None or first <= o.t <= last)]
    bad = sum(1 for o in same if o.cause == f["cause"] and o.code == f["code"])
    if len(same) < FEW:
        return ""
    pc = 100.0 * bad / len(same)
    return "%d of the %d entries for %s%s failed this way (%.0f%%)%s" % (
        bad, len(same), " + ".join(", ".join(v) for _, v in pick), " between the first and last failure" if first else "", pc,
        "." if pc < 95 else ": it fails every time." if pc == 100 else ": nearly every time.")


def when(k, g, flt, R, args):
    first, last = g[0].t, g[-1].t
    same = [o for o in flt if (o.cause, o.code if o.http else None, o.scode if o.cause == "changed" else None, o.ok) == k]
    before = [o for o in same if o.t < g[0].t]
    gap = datetime.timedelta(minutes=2)
    parts, kind = [], ""
    if before:
        parts.append("Already there earlier in the file: first at %s (%s before this window)." % (
            args.fmt(before[0].t), plural(len(before), "entry", "entries")))
        kind = "before"
    elif first - R.first > gap:
        parts.append("Started at %s. The logs before that, from %s, do not have it." % (args.fmt(first), args.fmt(R.first)))
        kind = "started"
    else:
        parts.append("There from the start of the logs (first at %s), so it may have begun earlier." % args.fmt(first))
        kind = "open"
    after = [o for o in R.win if o.t > last]
    if R.hi - last > gap and after:
        parts.append("Last seen at %s, with %s after it." % (args.fmt(last), plural(len(after), "other entry", "other entries")))
    else:
        parts.append("Still occurring at the end of %s (last at %s)." % (
            "this window" if R.last > R.hi else "the logs", args.fmt(last)))
    return {"text": " ".join(parts), "kind": kind, "first": first, "last": last}


def server_table(win, R, args):
    T = OrderedDict()
    for o in win:
        if not o.srv or (o.cause in CONN_CAUSES and o.ok):
            if not o.srv:
                continue
        s = T.setdefault(o.srv, {"server": o.srv, "name": o.sname, "pool": o.pool, "n": 0, "ok": 0, "s5": 0, "s4": 0,
                                 "conn": 0, "unk": 0, "other": 0, "app": [], "srtt": [], "last_ok": None, "first_bad": None,
                                 "last": None, "causes": Counter()})
        s["n"] += 1
        s["name"], s["pool"] = s["name"] or o.sname, s["pool"] or o.pool
        s["last"] = o.t
        if o.cause in CONN_CAUSES and not o.ok:
            s["conn"] += 1
            s["causes"][o.cause] += 1
            s["first_bad"] = s["first_bad"] or o.t
        elif (o.scode or 0) >= 500:
            s["s5"] += 1
            s["first_bad"] = s["first_bad"] or o.t
        elif (o.scode or 0) >= 400:
            s["s4"] += 1
        elif o.cause.startswith("unknown"):
            s["unk"] += 1
        elif not o.cause or o.ok:
            s["ok"] += 1
            s["last_ok"] = o.t
        else:
            s["other"] += 1
        s["app"].append(o.app)
        s["srtt"].append(o.srtt)
    words = {"srv_refused": "refused", "srv_syn": "no answer to SYN", "srv_connfail": "not connected",
             "srv_ssl": "TLS failed", "srv_reset": "reset", "srv_noreply": "no reply in time"}
    out = []
    for s in T.values():
        answered = s["ok"] + s["s4"] + s["s5"] + s["unk"]
        s["app50"], s["app95"], s["rtt50"] = pctl(s["app"], .5), pctl(s["app"], .95), pctl(s["srtt"], .5)
        why = ", ".join("%s %d" % (words[c], n) for c, n in s["causes"].most_common())
        if s["conn"] and not answered:
            s["level"], s["state"] = "bad", "Not reachable from Avi in this window (%s)" % why
        elif s["conn"]:
            s["level"], s["state"] = "bad" if s["conn"] >= 0.2 * s["n"] else "warn", "Failing at times (%s)" % why
        elif s["s5"] and s["s5"] >= 0.5 * max(1, answered):
            s["level"], s["state"] = "bad", "Reachable, but answers mostly with 5xx"
        elif s["s5"]:
            s["level"], s["state"] = "warn", "Reachable, %d of %d answers were 5xx" % (s["s5"], answered)
        elif s["unk"]:
            s["level"], s["state"] = "warn", "Errors seen, sender not recorded"
        else:
            s["level"], s["state"] = "good", "No server failure in these logs"
        # traffic that stops while the others carry on looks like a health monitor taking the server out
        if (not R.sig_only and R.hi and s["last"] and s["n"] >= 20
                and R.hi - s["last"] > datetime.timedelta(minutes=3)
                and (R.hi - s["last"]).total_seconds() > 0.1 * (R.hi - R.lo).total_seconds()
                and sum(1 for o in win if o.srv and o.srv != s["server"] and o.t > s["last"]) >= 20):
            s["state"] += ". No requests sent to it after %s while other servers kept working: it was probably marked " \
                          "down or disabled then" % args.fmt(s["last"])
            s["level"] = "bad"
            s["stopped"] = True
        out.append(s)
    out.sort(key=lambda s: ({"bad": 0, "warn": 1, "good": 2}[s["level"]], -(s["conn"] + s["s5"]), -s["n"]))
    return out


def code_table(win):
    T = {}
    for o in win:
        if not o.http:
            continue
        c = T.setdefault(o.code or 0, {"code": o.code or 0, "n": 0, "server": 0, "avi": 0, "unk": 0, "srv": Counter()})
        c["n"] += 1
        if o.srv:
            c["srv"][o.srv] += 1
        if o.scode and o.scode == o.code:
            c["server"] += 1
        elif o.cause.startswith("unknown") or (not o.cause and not o.scode and o.server):
            c["unk"] += 1
        elif (o.code or 0) > 0:
            c["avi"] += 1
    return sorted(T.values(), key=lambda c: (-(c["code"] // 100 if c["code"] else 9), -c["n"]))


def value_table(win, attr):
    allc, bad = Counter(), {}
    for o in win:
        v = getattr(o, attr)
        if v:
            allc[v] += 1
            if o.cause and not o.ok:
                bad.setdefault(v, Counter())[str(o.code) if o.code else "no response"] += 1
    rows = [(v, allc[v], sum(b.values()), ", ".join("%s: %d" % x for x in b.most_common(3))) for v, b in bad.items()]
    rows.sort(key=lambda r: (-r[2], r[0]))
    return {"rows": rows[:10], "bad": len(rows), "all": len(allc)}


def slow_finding(win, args):
    t = [o for o in win if o.http and o.total is not None and not o.cause]
    slow = [o for o in t if o.total >= args.slow_ms]
    if len(slow) < 3:
        return None
    where = Counter()
    for o in slow:
        parts = {"server": o.app or 0, "transfer": o.xfer or 0, "cnet": o.crtt or 0, "snet": o.srtt or 0}
        k = max(parts, key=parts.get)
        where[k if parts[k] >= 0.4 * o.total else "other"] += 1
    words = {"server": "the backend server preparing its response (app response time)",
             "transfer": "sending the response to the client (data transfer)",
             "cnet": "network to the client", "snet": "network to the server", "other": "no single part (not broken down in the log)"}
    top, n = where.most_common(1)[0]
    loc = [locate(a, o1, m, slow, win, False) for a, o1, m in DIMS if a in MAIN_DIMS]
    worst = max(slow, key=lambda o: o.total)
    return {"n": len(slow), "of": len(t), "where": words[top], "wn": n, "p50": pctl([o.total for o in slow], .5),
            "max": worst.total, "worst": worst, "locs": loc}


def hops(win):
    g = {"client": Counter(), "avi": Counter(), "conn": Counter(), "server": Counter()}
    m = {CLIENT: "client", AVI: "avi", CONN: "conn", SERVER: "server"}
    for o in win:
        if o.cause and not (o.ok and o.http):
            w = m.get(CAUSES[o.cause][0])
            if w:
                g[w][o.cause] += 1
    med = lambda a: pctl([getattr(o, a) for o in win if getattr(o, a)], .5)
    vip = Counter("%s:%s" % (o.vip, o.vport) if o.vport else o.vip for o in win if o.vip).most_common(1)
    return [
        ("Client to VIP", vip[0][0] if vip else "", g["client"], ("Network round trip", med("crtt"))),
        ("Avi (SE)", join_some([v for v, _ in Counter(o.se for o in win if o.se).most_common()], 2), g["avi"], None),
        ("Avi to server", "from " + join_some([v for v, _ in Counter(o.snat for o in win if o.snat).most_common()], 2)
         if any(o.snat for o in win) else "", g["conn"], ("Network round trip", med("srtt"))),
        ("Backend server", plural(len(set(o.srv for o in win if o.srv)), "server"), g["server"],
         ("App response", med("app"))),
    ]


STEPS = [5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400, 604800, 2592000]


def series_of(o):
    w = CAUSES[o.cause][0]
    return 0 if w == SERVER else 1 if w in (AVI, "Not recorded") else 2


SERIES = ["Error sent by the server", "Avi: no server, WAF, policy or bad request", "Connection failed or cut"]


def timeline(R, args):
    lo, hi = R.start.timestamp(), R.hi.timestamp()
    if args.t_from:
        lo = R.lo.timestamp()
    span = max(1, hi - lo)
    step = next((s for s in STEPS if span / s <= 45), STEPS[-1])
    off = args.tz.utcoffset(None).total_seconds()
    a = int((lo + off) // step)
    n = int((hi + off) // step) - a + 1
    bins = [[0, 0, 0, 0] for _ in range(min(n, 400))]
    for o in R.win:
        i = int((o.t.timestamp() + off) // step) - a
        if 0 <= i < len(bins):
            if o.cause and not o.ok:
                bins[i][series_of(o)] += 1
            else:
                bins[i][3] += 1
    times = [datetime.datetime.fromtimestamp((a + i) * step - off, args.tz) for i in range(len(bins))]
    return {"step": step, "bins": bins, "times": times}


def headline(R, args):
    vis = [f for f in R.findings if not f["hidden"]]
    n = len(R.visible)
    if not vis:
        if R.findings:
            return ("Clients got good answers, but Avi had to retry failed servers",
                    ["%s needed a second server. See the finding below." % plural(sum(f["n"] for f in R.findings), "request")])
        slow = " %s took over %s." % (plural(R.slow["n"], "request"), ms(args.slow_ms)) if R.slow else ""
        return ("No errors in this window", ["%s, none with a 4xx/5xx or a failed connection.%s" % (
            plural(len(R.win), "log entry", "log entries").capitalize(), slow)])
    f = vis[0]
    sub = ["%s of the %s in this window." % ("{:,}".format(f["n"]), plural(n, "problem entry", "problem entries"))]
    down = [s for s in R.servers if s["conn"] and s["state"].startswith("Not reachable")]
    lim = []
    for a in ("srv", "gpath", "ctx", "client", "host", "se"):
        loc = f["locs"].get(a)
        if a == "ctx" and any(x.startswith("URL") for x in lim):
            continue
        if loc and loc["kind"] in ("limited", "mostly"):
            lim.append("%s %s%s" % ({"srv": "server", "ctx": "context path", "gpath": "URL", "client": "client",
                                    "host": "host", "se": "Service Engine"}[a],
                                   ", ".join(loc["picked"]), " (mostly)" if loc["kind"] == "mostly" else ""))
    if lim:
        sub.append("Limited to: %s." % "; ".join(lim[:3]))
    else:
        sp = [f["locs"][a]["many"] for a in MAIN_DIMS if a in f["locs"] and f["locs"][a]["kind"] == "spread"]
        if sp:
            sub.append("Spread over several %s, so it is not one of them alone." % " and ".join(sp))
    if f["when"].get("text"):
        sub.append(f["when"]["text"])
    if f["rate"]:
        sub.append(f["rate"])
    if R.sig_only:
        sub.append("With the response code filter on, healthy entries are left out, so error rates are not shown." if args.code else
                   "This export holds only errors, so the error rate and the healthy servers cannot be compared.")
    if down:
        sub.append("Not reachable from Avi: %s." % join_some([s["server"] for s in down], 4))
    title = f["title"]
    if f["code"] in CODE_TEXT and str(f["code"]) in title:
        title = title.replace(str(f["code"]), "%d (%s)" % (f["code"], CODE_TEXT[f["code"]].lower()), 1)
    return title, sub


def notes(R, recs, fields, args):
    out = []
    if R.sig_only and not args.code:
        out.append("The window holds no non-significant (successful) entries. Counts are right, but an error rate cannot be "
                   "worked out, and \"only this server\" means only among the logged errors. For a full comparison turn on "
                   "Non-significant Logs on the VS for 15 to 30 minutes and export again with them included.")
    for name, rows, _ in R.files:
        if rows and rows % EXPORT_LIMIT == 0:
            out.append("%s has exactly %s entries. The Avi UI exports at most 10,000, so older entries are probably "
                       "missing. Export a shorter time range, or filter by response code first." % (name, "{:,}".format(rows)))
    if not R.scode_logged and any(o.http and o.server for o in R.win):
        out.append("The server_response_code field is empty in the whole file, so \"sent by server\" or \"sent by Avi\" is "
                   "given only where other fields show it.")
    if R.no_time_series:
        out.append("The times in the file could not be read, so all entries were used and there is no timeline. This happens "
                   "when the CSV was opened and saved in Excel. Use the file as Avi exported it.")
    elif R.untimed:
        out.append("%s without a readable time left out." % plural(R.untimed, "entry", "entries"))
    if R.naive:
        out.append("The times in the file have no time zone. They are shown exactly as written, not converted to %s."
                   % args.zone_label)
    if R.start and not args.t_from and not args.t_to and args.window and R.first >= R.start and \
            (R.last - R.first).total_seconds() < 54 * args.window:
        out.append("The file covers only %s, less than the %d minutes asked for." % (
            span_text((R.last - R.first).total_seconds()), args.window))
    cl = Counter(o.client for o in R.win if o.client)
    if len(cl) and cl.most_common(1)[0][1] >= 0.9 * sum(cl.values()) and len(R.win) >= 20:
        t = "Almost all entries come from client %s, which is probably a proxy or WAF in front of the VS." % cl.most_common(1)[0][0]
        t += (" The original clients are taken from X-Forwarded-For." if R.xff["all"] else
              " The original clients are not in the export (no X-Forwarded-For).")
        out.append(t)
    if len(set(o.vs for o in R.win if o.vs)) > 1:
        out.append("The file covers %d virtual services. Findings are for all of them together; each finding says if it is "
                   "limited to one." % len(set(o.vs for o in R.win if o.vs)))
    if R.dup:
        out.append("%s found twice in the uploaded files and counted once." % plural(R.dup, "entry was", "entries were"))
    if filter_text(args) != "none":
        out.append("Filter in use: %s. Comparisons are only with entries that match it." % filter_text(args))
    out.append("Avi may limit how many logs it keeps per second on a busy VS, so real numbers can be higher. A server's up or "
               "down state is not in VS logs: it is worked out here from the requests sent to it. Pool Events confirm it.")
    return out


# =================================================================== output
def ms(v):
    if v is None:
        return "-"
    return "%d ms" % v if v < 1000 else "%.1f s" % (v / 1000.0)


def span_text(sec):
    sec = int(sec)
    if sec < 120:
        return "%d seconds" % sec
    if sec < 7200:
        return "%d minutes" % round(sec / 60.0)
    if sec < 172800:
        return "%.1f hours" % (sec / 3600.0)
    return "%.1f days" % (sec / 86400.0)


def journey(o, args):
    """One log entry from end to end, as (label, text) pairs."""
    out = []
    cl = "%s%s" % (o.client or "?", ":%s" % o.cport if o.cport else "")
    if o.xff and o.xff != o.client:
        cl += " (original client %s)" % o.xff
    vip = "%s%s" % (o.vip or "VIP", ":%s" % o.vport if o.vport else "")
    out.append(("Client", "%s to %s%s" % (cl, vip, ", round trip %s" % ms(o.crtt) if o.crtt is not None else "")))
    if o.http and (o.method or o.path):
        out.append(("Request", " ".join(x for x in (o.method, (o.host or "") + (o.path or "")) if x) +
                    (" (query string hidden)" if o.query else "")))
    out.append(("Avi", ", ".join(x for x in ("SE %s" % o.se if o.se else "", "pool %s" % o.pool if o.pool else "",
                                          "policy rule %s" % o.rule if o.rule else "",
                                          "WAF %s" % o.waf.lower() if o.waf and o.waf != "NO_WAF" else "",
                                          "%d servers tried" % o.tried if (o.tried or 0) > 1 else "") if x) or "-"))
    if o.srv:
        s = "%s%s to %s" % (o.snat or "SE", ":%s" % o.snatport if o.snatport else "", o.srv)
        if o.sname and o.sname != o.server:
            s += " (%s)" % o.sname
        if o.srtt is not None:
            s += ", round trip %s" % ms(o.srtt)
        if o.reused:
            s += ", reused connection"
        out.append(("Server", s))
        if o.scode:
            ans = "%d%s" % (o.scode, " after %s" % ms(o.app) if o.app is not None else "")
        elif o.cause in CONN_CAUSES:
            ans = {"srv_refused": "none: connection refused", "srv_syn": "none: SYN not answered",
                   "srv_connfail": "none: not connected", "srv_ssl": "none: TLS handshake failed",
                   "srv_reset": "none: connection reset", "srv_noreply": "none before the timeout"}[o.cause]
        else:
            ans = "not recorded"
        out.append(("Server answer", ans))
    else:
        out.append(("Server", "none picked"))
    if o.http:
        out.append(("Client got", "%s%s" % (o.code if o.code else "no response code",
                                            ", total %s" % ms(o.total) if o.total is not None else "")))
    if o.flags:
        out.append(("Avi's reason", ", ".join(nice_flag(f) for f in o.flags[:5])))
    if o.rid:
        out.append(("Request ID", o.rid))
    return out


def nice_flag(f):
    return f.replace("_", " ").lower().replace("conn ", "connection ").replace("http", "HTTP").replace("ssl", "SSL") \
        .replace("rtt", "RTT").replace("4xx", "4xx").replace("timedout", "timed out")


def loc_lines(f):
    """Pattern lines worth showing: the three he checks first, then anything else that is specific."""
    out = []
    for a, loc in f["locs"].items():
        if loc["kind"] in ("", "absent"):
            if a == "srv" and f["cause"] == "no_server":
                out.append(("Backend server", "None: Avi had no server to send these requests to."))
            continue
        if a in MAIN_DIMS or loc["kind"] in ("limited", "mostly"):
            out.append((loc["one"][0].upper() + loc["one"][1:], loc["text"]))
    return out


def tiles(R):
    n = len(R.visible)
    by = Counter(series_of(o) for o in R.visible)
    bad = [s for s in R.servers if s["level"] != "good"]
    t = [("Log entries", "{:,}".format(len(R.win)), "in this window"),
         ("Problem entries", "{:,}".format(n), "%.1f%% of entries" % (100.0 * n / len(R.win)) if not R.sig_only
          else "rate not known"),
         ("Error from server", "{:,}".format(by[0]), "sent by the backend itself"),
         ("Error from Avi", "{:,}".format(by[1]), "no server, WAF, policy"),
         ("Connection failed", "{:,}".format(by[2]), "to the server, or client left"),
         ("Servers with failures", "%d of %d" % (len(bad), len(R.servers)), "seen in these logs")]
    return t


def window_text(R, args):
    if R.no_time_series:
        return "All entries (times not readable)"
    return "%s to %s %s" % (args.fmt(R.start, True), args.fmt(R.hi, True), "" if R.naive else args.zone_label)


def render_text(R, args):
    L = []
    w = L.append
    line = "=" * 100
    w(line)
    w("%s" % NAME)
    w(line)
    vs = [v for v, _ in Counter(o.vs for o in R.win if o.vs).most_common()]
    w("Virtual service : %s" % join_some(vs, 5, "not in the export"))
    w("Window          : %s" % window_text(R, args).strip())
    w("Files           : %s" % ", ".join("%s (%s)" % (n, plural(r, "entry", "entries")) for n, r, _ in R.files))
    w("")
    w("SUMMARY")
    w("  " + R.headline)
    for s in R.sub:
        w("  - " + s)
    w("")
    w("  " + "   ".join("%s: %s" % (a, b) for a, b, _ in tiles(R)))
    w("")
    w("END TO END")
    for name, sub, cnt, lat in R.hops:
        w("  %-16s %-34s %s%s" % (name, sub, hop_text(cnt), "   (%s %s)" % (lat[0].lower(), ms(lat[1])) if lat and
                                  lat[1] is not None else ""))
    w("")
    w("FINDINGS")
    if not R.findings:
        w("  None.")
    for i, f in enumerate(R.findings, 1):
        w("")
        w("%d. %s  -  %s" % (i, f["title"], plural(f["n"], "entry", "entries")))
        w("   Where    : %s" % f["who"])
        w("   Meaning  : %s" % f["why"])
        for a, t in loc_lines(f):
            w("   %s: %s" % (a, t))
        if f["rate"]:
            w("   How often: %s" % f["rate"])
        if f["when"].get("text"):
            w("   When     : %s" % f["when"]["text"])
        w("   Check next:")
        for c in f["checks"]:
            w("     - %s" % c)
        w("   Sample entries:")
        for o in f["samples"]:
            w("     [%s]" % (args.fmt(o.t, True) if o.t else "no time"))
            for a, t in journey(o, args):
                w("       %-14s %s" % (a, t))
    if R.slow:
        s = R.slow
        w("")
        w("SLOW BUT SUCCESSFUL REQUESTS")
        w("  %s" % slow_text(s, args))
        for loc in s["locs"]:
            if loc["text"]:
                w("  %s: %s" % (loc["one"][0].upper() + loc["one"][1:], loc["text"]))
    if R.codes:
        w("")
        w("RESPONSE CODES")
        w("  %-6s %-28s %9s %15s %17s %13s" % ("Code", "Meaning", "Entries", "Sent by server", "Generated by Avi", "Not recorded"))
        for c in R.codes:
            w("  %-6s %-28s %9d %15d %17d %13d" % (c["code"] or "none", CODE_TEXT.get(c["code"], "No response sent" if not
                                                 c["code"] else ""), c["n"], c["server"], c["avi"], c["unk"]))
    if R.servers:
        w("")
        w("BACKEND SERVERS")
        w("  %-24s %8s %7s %6s %6s %11s %10s %10s  %s" % ("Server", "Entries", "Good", "5xx", "4xx", "Conn failed",
                                                        "App median", "App p95", "Reading"))
        for s in R.servers[:50]:
            w("  %-24s %8d %7d %6d %6d %11d %10s %10s  %s" % (s["server"], s["n"], s["ok"], s["s5"], s["s4"], s["conn"],
                                                            ms(s["app50"]), ms(s["app95"]), s["state"]))
    for title, t in (("CONTEXT PATHS WITH ERRORS", R.ctx), ("CLIENT IPS WITH ERRORS", R.clients),
                     ("ORIGINAL CLIENTS (X-FORWARDED-FOR) WITH ERRORS", R.xff)):
        if t["rows"]:
            w("")
            w("%s (%d of %d)" % (title, t["bad"], t["all"]))
            for v, n, b, codes in t["rows"]:
                w("  %-45s %7d of %7d entries   %s" % (v, b, n, codes))
    if R.flags:
        w("")
        w("REASONS AVI GAVE FOR LOGGING THESE ENTRIES")
        for f, n in R.flags.most_common(12):
            w("  %7d  %s" % (n, nice_flag(f)))
    w("")
    w("ABOUT THESE LOGS")
    for n in R.notes:
        w("  - " + n)
    return "\n".join(L) + "\n"


def slow_text(s, args):
    return ("%s of %s took %s or more (median %s, longest %s). For %d of them most of the time went to %s."
            % ("{:,}".format(s["n"]), plural(s["of"], "successful request"), ms(args.slow_ms), ms(s["p50"]), ms(s["max"]),
               s["wn"], s["where"]))


def hop_text(cnt):
    n = sum(cnt.values())
    if not n:
        return "no problem in these logs"
    return plural(n, "problem entry", "problem entries")


STYLE = """
.vl{--c1:#257de0;--c2:#f47230;--c3:#00b894;--tx:#191919;--mu:#666;--ln:#e7e7e7;--cd:#fff;--bg2:#f5f5f5;--bd:#b42324;--wn:#8a5a00;
--gd:#006c10;color:var(--tx);font-size:14px;line-height:1.5}
@media (prefers-color-scheme:dark){.vl{--c1:#338ced;--c2:#e76624;--c3:#00a888;--tx:#efefef;--mu:#9c9c9c;--ln:#303030;--cd:#191919;
--bg2:#222;--bd:#ff7b7b;--wn:#e3b341;--gd:#53c556}}
.vl .c{background:var(--cd);border:1px solid var(--ln);border-radius:10px;padding:18px 20px;margin-top:16px}
.vl h2{font-size:17px;margin:0 0 8px;font-weight:600}.vl h3{font-size:15px;margin:0;font-weight:600}
.vl .head{font-size:21px;font-weight:600;line-height:1.3;margin:0 0 8px}.vl .mu{color:var(--mu)}.vl p{margin:4px 0}
.vl ul{margin:4px 0;padding-left:20px}
.vl .tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:14px;margin-top:16px;padding-top:14px;
border-top:1px solid var(--ln)}.vl .tiles b{display:block;font-size:22px;font-weight:600;line-height:1.25}
.vl .tiles span{display:block;color:var(--mu);font-size:12.5px}
.vl .hops{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
.vl .hop{border:1px solid var(--ln);border-radius:8px;padding:10px 12px;min-width:0;overflow-wrap:anywhere}
.vl .hop b{display:block}.vl .hop.x{border-color:var(--bd)}
@media (max-width:760px){.vl .hops{grid-template-columns:1fr}}
.vl .b{color:var(--bd)}.vl .w{color:var(--wn)}.vl .g{color:var(--gd)}
.vl table{border-collapse:collapse;width:100%;font-size:13px;margin-top:6px}.vl .sc{overflow-x:auto}
.vl th,.vl td{text-align:left;padding:6px 10px 6px 0;border-bottom:1px solid var(--ln);vertical-align:top}
.vl th{color:var(--mu);font-weight:600;white-space:nowrap}.vl .n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;
padding-right:16px}
.vl .kv{display:grid;grid-template-columns:170px 1fr;gap:4px 14px;margin:10px 0}.vl .kv>div{min-width:0;overflow-wrap:anywhere}
.vl .kv>div:nth-child(odd){color:var(--mu)}
@media (max-width:760px){.vl .kv{grid-template-columns:1fr}.vl .kv>div:nth-child(even){margin-bottom:6px}}
.vl .fh{display:flex;justify-content:space-between;gap:12px;align-items:baseline;flex-wrap:wrap}
.vl details{margin-top:10px}.vl summary{cursor:pointer;color:var(--mu)}
.vl .smp{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:12px;margin-top:8px}
.vl .smp>div{background:var(--bg2);border-radius:8px;padding:10px 12px;font-size:12.5px;overflow-wrap:anywhere}
.vl .smp dl{margin:4px 0 0}.vl .smp dt{color:var(--mu)}.vl .smp dd{margin:0 0 3px}
.vl .lg{display:flex;gap:18px;flex-wrap:wrap;font-size:12.5px;color:var(--mu);margin:2px 0 6px}
.vl .lg i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px}
.vl svg{display:block;width:100%;height:auto}.vl svg text{fill:var(--mu);font-size:11px;font-family:inherit}
.vl svg .hit{fill:transparent}.vl svg g:hover .hit{fill:var(--mu);fill-opacity:.12}
"""


def e(s):
    return html.escape("" if s is None else str(s), quote=True)


def svg_timeline(T, args):
    W, H, L, B, top = 1000, 190, 44, 24, 10
    bins, k = T["bins"], len(T["bins"])
    peak = max([sum(b[:3]) for b in bins] or [0])
    if not peak:
        return ""
    unit = 10 ** (len(str(peak)) - 1)
    ymax = next(m * unit for m in (1, 2, 5, 10) if m * unit >= peak)
    if ymax < 2:
        ymax = 2
    ph, slot = H - B - top, (W - L - 4) / float(k)
    bw = max(1.5, min(26, slot - 2))
    o = ['<svg viewBox="0 0 %d %d" role="img" aria-label="Problem entries over time">' % (W, H)]
    for v in (0, ymax / 2.0, ymax):
        y = top + ph - ph * v / ymax
        o.append('<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" stroke="var(--ln)"/><text x="%d" y="%.1f" text-anchor="end">%s</text>'
                 % (L, W, y, y, L - 6, y + 4, ("%g" % v)))
    every = max(1, int(k / 9.0 + .99))
    long = (T["times"][-1] - T["times"][0]).total_seconds() > 86400
    for i, b in enumerate(bins):
        x = L + i * slot + (slot - bw) / 2
        y = top + ph
        t0 = T["times"][i]
        tip = "%s: %s" % (t0.strftime("%d %b %H:%M:%S" if T["step"] < 60 else "%d %b %H:%M"),
                          ", ".join("%s %d" % (SERIES[j].lower(), b[j]) for j in range(3) if b[j]) or "no problem entries")
        tip += ", other entries %d" % b[3]
        o.append("<g><title>%s</title>" % e(tip))
        for j in range(3):
            if b[j]:
                hh = ph * b[j] / float(ymax)
                y -= hh
                o.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="var(--c%d)" rx="%s"/>' % (
                    x, y, bw, max(1, hh - (2 if hh > 5 and j < 2 and any(b[j + 1:3]) else 0)), j + 1, 2 if bw > 6 else 0))
        o.append('<rect class="hit" x="%.1f" y="%d" width="%.1f" height="%d"/></g>' % (L + i * slot, top, slot, ph))
        if i % every == 0 and i * slot < W - L - 50:
            o.append('<text x="%.1f" y="%d">%s</text>' % (L + i * slot, H - 6, t0.strftime("%d %b" if T["step"] >= 86400 else
                     "%d %b %H:%M" if long else "%H:%M:%S" if T["step"] < 60 else "%H:%M")))
    o.append("</svg>")
    return "".join(o)


def table(head, rows, num=()):
    o = ['<div class="sc"><table><tr>']
    o += ['<th%s>%s</th>' % (' class="n"' if i in num else "", e(x)) for i, x in enumerate(head)]
    o.append("</tr>")
    for r in rows:
        o.append("<tr>" + "".join('<td%s>%s</td>' % (' class="n"' if i in num else "", x) for i, x in enumerate(r)) + "</tr>")
    o.append("</table></div>")
    return "".join(o)


def render_fragment(R, args):
    o = ['<div class="vl"><style>%s</style>' % STYLE]
    w = o.append
    vs = [v for v, _ in Counter(x.vs for x in R.win if x.vs).most_common()]
    w('<div class="c"><p class="mu">%s &middot; %s</p><div class="head">%s</div>' % (
        e(join_some(vs, 3, "Virtual service name not in the export")), e(window_text(R, args)), e(R.headline)))
    w("".join("<p>%s</p>" % e(s) for s in R.sub))
    w('<div class="tiles">%s</div></div>' % "".join("<div><span>%s</span><b>%s</b><span>%s</span></div>" % (e(a), e(b), e(c))
                                                    for a, b, c in tiles(R)))
    w('<div class="c"><h2>End to end</h2><div class="hops">')
    for name, sub, cnt, lat in R.hops:
        bad = sum(cnt.values())
        w('<div class="hop%s"><b>%s</b><div class="mu">%s</div><div class="%s">%s</div>%s</div>' % (
            " x" if bad else "", e(name), e(sub) or "&nbsp;", "b" if bad else "g",
            e(hop_text(cnt)[0].upper() + hop_text(cnt)[1:]),
            '<div class="mu">%s %s (median)</div>' % (e(lat[0]), ms(lat[1])) if lat and lat[1] is not None else ""))
    w("</div></div>")
    if R.timeline:
        svg = svg_timeline(R.timeline, args)
        if svg:
            w('<div class="c"><h2>Problem entries over time</h2><p class="mu">Per %s%s. Hover a bar for the numbers.</p>'
              '<div class="lg">%s</div>%s</div>' % (
                  span_step(R.timeline["step"]), "" if R.naive else ", times in " + e(args.zone_label),
                  "".join('<span><i style="background:var(--c%d)"></i>%s</span>' % (i + 1, e(s)) for i, s in enumerate(SERIES)), svg))
    w("<!--DETAILS-->")
    if not R.findings:
        w('<div class="c"><h2>Findings</h2><p>No errors or failed connections in this window.</p></div>')
    for i, f in enumerate(R.findings, 1):
        w('<div class="c"><div class="fh"><h3>%d. %s</h3><span class="%s">%s</span></div><p>%s</p><div class="kv">' % (
            i, e(f["title"]), "mu" if f["hidden"] or TIER[f["cause"]] == 2 else "b", e(plural(f["n"], "entry", "entries")), e(f["why"])))
        for a, t in loc_lines(f):
            w("<div>%s</div><div>%s</div>" % (e(a), e(t)))
        if f["rate"]:
            w("<div>How often</div><div>%s</div>" % e(f["rate"]))
        if f["when"].get("text"):
            w("<div>When</div><div>%s</div>" % e(f["when"]["text"]))
        w("<div>Check next</div><div><ul>%s</ul></div></div>" % "".join("<li>%s</li>" % e(c) for c in f["checks"]))
        w('<details%s><summary>Sample entries, end to end</summary><div class="smp">' % (" open" if i == 1 else ""))
        for s in f["samples"]:
            w("<div><b>%s</b><dl>%s</dl></div>" % (e(args.fmt(s.t, True) if s.t else "No time"), "".join(
                "<dt>%s</dt><dd>%s</dd>" % (e(a), e(t)) for a, t in journey(s, args))))
        w("</div></details></div>")
    if R.slow:
        w('<div class="c"><h2>Slow but successful requests</h2><p>%s</p><div class="kv">' % e(slow_text(R.slow, args)))
        for loc in R.slow["locs"]:
            if loc["text"]:
                w("<div>%s</div><div>%s</div>" % (e(loc["one"][0].upper() + loc["one"][1:]), e(loc["text"])))
        w("</div></div>")
    if R.servers:
        w('<div class="c"><h2>Backend servers</h2><p class="mu">Worked out from the requests Avi sent to them.</p>%s</div>' % table(
            ("Server", "Entries", "Good", "5xx", "4xx", "Conn failed", "App median", "App p95", "Reading"),
            [(e(s["server"]) + ('<div class="mu">%s</div>' % e(s["name"]) if s["name"] and s["name"] != s["server"].rsplit(":", 1)[0]
                                else ""), "{:,}".format(s["n"]), "{:,}".format(s["ok"]), "{:,}".format(s["s5"]), "{:,}".format(s["s4"]),
              "{:,}".format(s["conn"]), ms(s["app50"]), ms(s["app95"]),
              '<span class="%s">%s</span>' % ({"bad": "b", "warn": "w", "good": "g"}[s["level"]], e(s["state"])))
             for s in R.servers[:50]], (1, 2, 3, 4, 5, 6, 7)))
    if R.codes:
        w('<div class="c"><h2>Response codes</h2>%s</div>' % table(
            ("Code", "Meaning", "Entries", "Sent by server", "Generated by Avi", "Not recorded", "Main servers"),
            [(c["code"] or "none", e(CODE_TEXT.get(c["code"], "No response sent" if not c["code"] else "")), "{:,}".format(c["n"]),
              "{:,}".format(c["server"]), "{:,}".format(c["avi"]), "{:,}".format(c["unk"]),
              e(", ".join("%s (%d)" % x for x in c["srv"].most_common(3))) or "-") for c in R.codes], (2, 3, 4, 5)))
    for title, t in (("Context paths with errors", R.ctx), ("Client IPs with errors", R.clients),
                     ("Original clients (X-Forwarded-For) with errors", R.xff)):
        if t["rows"]:
            w('<div class="c"><h2>%s</h2><p class="mu">%d of %d in these logs%s.</p>%s</div>' % (
                title, t["bad"], t["all"], ", top 10 shown" if t["bad"] > 10 else "",
                table((title.split(" with")[0], "Problem entries", "All entries", "Codes"),
                      [(e(v), "{:,}".format(b), "{:,}".format(n), e(c)) for v, n, b, c in t["rows"]], (1, 2))))
    if R.flags:
        w('<div class="c"><h2>Reasons Avi gave for logging these entries</h2>%s</div>' % table(
            ("Reason", "Entries"), [(e(nice_flag(f)), "{:,}".format(n)) for f, n in R.flags.most_common(12)], (1,)))
    w('<div class="c"><h2>About these logs</h2><ul>%s</ul></div></div>' % "".join("<li>%s</li>" % e(n) for n in R.notes))
    return "".join(o)


def span_step(s):
    return "%d seconds" % s if s < 60 else "minute" if s == 60 else "%d minutes" % (s // 60) if s < 3600 else \
        "hour" if s == 3600 else "%d hours" % (s // 3600) if s < 86400 else "day" if s == 86400 else "%d days" % (s // 86400)


def page_html(title, fragment):
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,'
            'initial-scale=1"><title>%s</title><style>:root{color-scheme:light dark}body{margin:0;background:#f9f9f9;'
            'font-family:system-ui,-apple-system,"Segoe UI",sans-serif}main{max-width:1100px;margin:0 auto;padding:24px}'
            'h1{font-size:22px;margin:0;color:#191919}@media (prefers-color-scheme:dark){body{background:#0b0b0b}h1{color:#efefef}}'
            '</style></head><body><main><h1>%s</h1>\n<!--FRAGMENT-->%s<!--/FRAGMENT-->\n</main></body></html>'
            % (e(title), e(title), fragment))


def cell(v):
    """Keep Excel from running a log value as a formula."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in "=+-@\t\r" else s


def write_csv(path, head, rows):
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        wr = csv.writer(fh)
        wr.writerow(head)
        for r in rows:
            wr.writerow([cell(x) for x in r])


def write_all(R, args, out):
    os.makedirs(out, exist_ok=True)
    text = render_text(R, args)
    with open(os.path.join(out, "report.txt"), "w", encoding="utf-8") as fh:
        fh.write(text)
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(page_html(NAME, render_fragment(R, args)))
    with open(os.path.join(out, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump({"findings": [{"title": f["title"], "n": f["n"], "server": ", ".join(f["locs"].get("srv", {}).get("picked", [])),
                                 "first": f["when"]["first"].astimezone(UTC).isoformat(), "last": f["when"]["last"].astimezone(UTC).isoformat()}
                                for f in R.findings if f["when"].get("first")]}, fh)
    title = {}
    for f in R.findings:
        for o in f["recs"]:
            title[id(o)] = f["title"]
    write_csv(os.path.join(out, "errors.csv"),
              ["time", "finding", "where", "client_got", "server_sent", "client_ip", "client_port", "original_client", "vip",
               "vip_port", "method", "host", "path", "service_engine", "snat_ip", "snat_port", "server", "server_name", "pool",
               "client_rtt_ms", "server_rtt_ms", "app_response_ms", "data_transfer_ms", "total_ms", "servers_tried",
               "avi_reasons", "policy_rule", "waf", "request_id", "virtual_service"],
              ([args.fmt(o.t, True) if o.t else "", title[id(o)], CAUSES[o.cause][0], o.code, o.scode, o.client, o.cport, o.xff,
                o.vip, o.vport, o.method, o.host, o.path, o.se, o.snat, o.snatport, o.srv, o.sname, o.pool, o.crtt, o.srtt,
                o.app, o.xfer, o.total, o.tried, " ".join(o.flags), o.rule, o.waf, o.rid, o.vs] for o in R.problems))
    write_csv(os.path.join(out, "servers.csv"),
              ["server", "name", "pool", "entries", "good", "sent_5xx", "sent_4xx", "connection_failed", "app_response_median_ms",
               "app_response_p95_ms", "server_rtt_median_ms", "last_good", "first_failure", "reading"],
              ([s["server"], s["name"], s["pool"], s["n"], s["ok"], s["s5"], s["s4"], s["conn"], s["app50"], s["app95"],
                s["rtt50"], args.fmt(s["last_ok"], True) if s["last_ok"] else "",
                args.fmt(s["first_bad"], True) if s["first_bad"] else "", s["state"]] for s in R.servers))
    rows = []
    for i, f in enumerate(R.findings, 1):
        for a, loc in f["locs"].items():
            for v, n in loc["vals"].most_common(50):
                rows.append([i, f["title"], f["n"], loc["one"], v, n, "%.1f" % (100.0 * n / f["n"])])
    write_csv(os.path.join(out, "patterns.csv"), ["finding", "title", "entries", "field", "value", "entries_with_value", "percent"], rows)
    return text


# ===================================================================== main
def parse_nets(text):
    return [ipaddress.ip_network(p, strict=False) for p in re.split(r"[,; ]+", text or "") if p]


def parse_codes(text):
    out = []
    for p in re.split(r"[,; ]+", (text or "").lower()):
        if p:
            m = re.match(r"^([1-5])xx$|^([1-5]\d\d)$", p)
            if not m:
                raise ValueError(p)
            out.append(int(m.group(1) or m.group(2)))
    return out


def main():
    ap = argparse.ArgumentParser(description="Explains exported Avi virtual service logs: which errors, who sent them, where they are "
                                             "limited to and when they started.")
    ap.add_argument("files", nargs="+", help="exported VS logs (.csv .json .log .txt, also .gz / .zip)")
    ap.add_argument("--window", default="30", help="minutes back from the newest entry, or 'all' (default 30)")
    ap.add_argument("--from", dest="tfrom", help="start time 'YYYY-MM-DD HH:MM' (instead of --window)")
    ap.add_argument("--to", dest="tto", help="end time 'YYYY-MM-DD HH:MM'")
    ap.add_argument("--tz", default="IST", help="time zone for the report and --from/--to: IST, UTC or +HH:MM (default IST)")
    ap.add_argument("--client", help="only these client IPs / subnets")
    ap.add_argument("--server", help="only these backend server IPs / subnets")
    ap.add_argument("--path", help="only URLs starting with this path, e.g. /loans")
    ap.add_argument("--code", help="only these response codes, e.g. 503 or 5xx,404")
    ap.add_argument("--slow-ms", type=int, default=1000, help="call a good request slow from this many ms (default 1000)")
    ap.add_argument("--out", help="output folder (default vslog_report_<time>)")
    a = ap.parse_args()
    try:
        a.tz = parse_zone(a.tz)
    except ValueError:
        sys.exit("--tz: use IST, UTC or an offset such as +05:30.")
    a.zone_label = zone_name(a.tz)
    try:
        a.window = None if a.window.lower() == "all" else int(a.window)
        if a.window is not None and a.window < 1:
            raise ValueError
    except ValueError:
        sys.exit("--window: a number of minutes, or all.")
    try:
        a.client, a.server = parse_nets(a.client), parse_nets(a.server)
    except ValueError as x:
        sys.exit("Not a valid IP or subnet: %s" % x)
    try:
        a.code = parse_codes(a.code)
    except ValueError as x:
        sys.exit("--code: %s is not a response code (use 503 or 5xx)." % x)
    for p in a.files:
        if not os.path.isfile(p):
            sys.exit("File not found: %s" % p)
    try:
        recs, fields, info, dup, bad, zones = load(a.files)
        naive = zones.get(False, 0) > 0
        if naive and zones.get(True, 0):
            naive = False          # mixed files: zone-less times are taken as UTC, like the API writes them
        tz = UTC if naive else a.tz
        a.tz = tz
        a.fmt = lambda t, date=False: t.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S" if date or multi[0] else "%H:%M:%S")
        ts = [o.t for o in recs if o.t]
        multi = [bool(ts) and min(ts).astimezone(tz).date() != max(ts).astimezone(tz).date()]
        a.t_from = a.t_to = None
        for name, val in (("t_from", a.tfrom), ("t_to", a.tto)):
            if val:
                t, _ = to_time(val)
                if t is None:
                    raise LogError("Time not understood: %s. Write it as 2026-12-24 14:30." % val)
                t = t.replace(tzinfo=tz)
                if name == "t_to" and re.match(r"^\S+\s+\d\d:\d\d$", val.strip()):
                    t += datetime.timedelta(seconds=59, microseconds=999999)
                setattr(a, name, t)
        if a.t_from and a.t_to and a.t_from >= a.t_to:
            raise LogError("The start time is not before the end time.")
        if (a.t_from or a.t_to) and not ts:
            raise LogError("The times in this file could not be read, so a time range cannot be used.")
        Result.files, Result.dup, Result.naive = info, dup, naive
        R = build(recs, fields, a)
    except LogError as x:
        sys.exit(str(x))
    out = a.out or "vslog_report_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    sys.stdout.write(write_all(R, a, out))
    print("Report folder: %s   (open report.html in a browser)" % out)


if __name__ == "__main__":
    main()
