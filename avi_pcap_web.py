#!/usr/bin/env python3
r"""
avi_pcap_web.py  (v4, for avi_pcap_analyzer.py, avi_vslog_analyzer.py v2
and avi_techsupport_analyzer.py v1)

Meghdoot: one browser page for the packet capture analyzer (avi_pcap_analyzer.py)
and the log analyzer (avi_vslog_analyzer.py for exported VS logs,
avi_techsupport_analyzer.py for tech support bundles). Runs on the Linux server next to
them; team members open https://<server>:8443 in a browser, enter the team
password, upload captures or exported VS logs and read the report. Nothing to
install on the desktops, and the uploads never leave this server.

WHAT THE PAGE DOES
  - Analyse captures: upload one or more captures, optionally give source IP(s),
    destination IP(s) and port(s).
  - End-to-end trace: upload the source-side capture, up to 3 captures in between
    (Avi SE, WAF ... in path order) and the destination-side capture, with the
    destination IP(s) and optionally source IP(s) and port(s).
  - Log Analyzer, with four upload options, alone or together:
      VS export logs     which response codes, whether the server or Avi sent them,
                         limited to which server, context path or client, since when
      VS tech support    \\
      SE tech support     > crashes, heartbeats, SE and VS down, servers failing the
      Debug logs         /  health monitor and why, in the order it happened
    Uploaded together, all of them are put on one timeline. Logs run in their own
    lines, so a small VS export does not wait behind a capture or a large bundle.
  - The server runs avi_pcap_analyzer.py on the captures (one analysis at a time by
    default; the others wait in line) and shows the report in the page, with
    every CSV and a zip of everything to download.

PRIVACY AND SAFETY
  - HTTPS only (TLS 1.2+). Your own certificate with --cert / --key, otherwise a
    self-signed one is created once with openssl (browsers will warn about it).
  - One shared team password, stored only as a salted hash (PBKDF2-SHA256).
    Change it any time with --set-password: everyone has to log in again.
    5 wrong passwords from one address lock that address out for 15 minutes.
  - Every analysis gets its own unguessable link. The page lists only the
    analyses started from your own browser; a colleague opens yours only if you
    send the link (and they still need the team password).
  - Everything (captures and reports) is deleted 2 hours after upload
    (--retention-minutes), also after a restart. Anyone can delete earlier.
  - audit.log records who (the name typed on the form), from which address, what
    files and when - never the capture contents.
  - TLS session key file (optional, to decode HTTP status codes inside TLS): checked
    on upload, readable by this user only, never offered for download, and deleted
    together with the captures as soon as the analysis finishes. The same happens
    when an uploaded Avi tar contains a key file. A certificate's private key is
    refused and deleted at once.
  - Logs and bundles are deleted as soon as they are analysed. Headers, cookies and
    URL query strings are never shown; passwords, tokens and keys are masked.
  - Uploads: only .pcap .pcapng .cap .gz .tgz .tar (captures) and .csv .json
    .ndjson .log .txt .gz .zip (VS export logs); bundles of any name. At most 2 GB per analysis
    (--max-upload-mb), refused if the disk would drop below 2 GB free.
  - Runs as a normal user (refuses root). No JavaScript in the pages.
  - Python 3.6+ standard library only. No pip install.

SET UP (on the Linux server, as your normal user)
  1. Put avi_pcap_web.py, avi_pcap_analyzer.py, avi_vslog_analyzer.py and
     avi_techsupport_analyzer.py in the same folder.
  2. Set the team password (asked twice, at least 10 characters):
         python3 avi_pcap_web.py --set-password
  3. Start it:
         python3 avi_pcap_web.py
     or keep it running after you log out:
         nohup python3 avi_pcap_web.py > pcap_web.log 2>&1 &
  4. Give the team the link https://<this server>:8443 and the password.
     The port must be reachable from their desktops (firewall / ACL).

  Run --set-password and the server from the same folder (or give both the same
  --data-dir): the password hash, certificate, uploads and audit.log live in
  ./pcap_web_data.
  Stop it with Ctrl+C, or kill <pid> when it runs under nohup. Stopping also stops
  any analysis that is running; analyses still waiting or running start again at
  the next start. Everyone logs in again after a restart.

  To run it as a service, a systemd unit (needs root to install) like:
     [Unit]
     Description=Avi pcap analyzer web
     After=network.target
     [Service]
     User=<your user>
     WorkingDirectory=/path/to/folder
     ExecStart=/usr/bin/python3 /path/to/folder/avi_pcap_web.py
     Restart=on-failure
     [Install]
     WantedBy=multi-user.target

Options:
    --port N                  HTTPS port (default 8443)
    --host ADDR               address to listen on (default all)
    --data-dir DIR            uploads, reports, password hash, logs (default ./pcap_web_data)
    --analyzer PATH           avi_pcap_analyzer.py (default: next to this file)
    --log-analyzer PATH       avi_vslog_analyzer.py (default: next to this file)
    --bundle-analyzer PATH    avi_techsupport_analyzer.py (default: next to this file)
    --cert FILE --key FILE    your own TLS certificate and key (PEM)
    --set-password            set or change the team password, then exit
    --retention-minutes N     delete analyses N minutes after upload (default 120)
    --max-upload-mb N         most MB per analysis (default 2048)
    --workers N               analyses run at the same time (default 1)
    --job-timeout-minutes N   stop an analysis after N minutes (default 30)
"""

import argparse
import datetime
import getpass
import hashlib
import hmac
import html
import http.server
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zipfile

VERSION = "v4"
PBKDF2_ROUNDS = 200000
SESSION_HOURS = 12
OWNER_DAYS = 30
LOCK_FAILS, LOCK_WINDOW, LOCK_MINUTES = 5, 600, 15
MIN_FREE_BYTES = 2 * 1024 ** 3
FIELD_LIMIT = 4096
HEADER_LIMIT = 16384
MAX_KEY_BYTES = 200 * 1024 * 1024
ALLOWED_EXT = (".pcap", ".pcapng", ".cap", ".gz", ".tgz", ".tar")
LOG_EXT = (".csv", ".json", ".ndjson", ".log", ".txt", ".gz", ".zip")
WINDOWS = (("15", "Last 15 minutes"), ("30", "Last 30 minutes"), ("60", "Last hour"), ("240", "Last 4 hours"),
           ("all", "Everything in the file"))
LOG_ROLES = (("logs", "VS export logs", "Applications > Virtual Services > the VS > Logs > Export"),
             ("vstech", "VS Tech support", "show tech-support virtualservice <name>"),
             ("setech", "SE Tech support", "show tech-support serviceengine <name>"),
             ("debug", "Debug logs", "show tech-support debuglogs, or single log files such as se_mgr.INFO"))
BUNDLES = {"vstech": "--vs=", "setech": "--se=", "debug": "--debug="}
ZONES = (("IST", "IST"), ("UTC", "UTC"))
REPORT_SHOW_LIMIT = 3 * 1024 * 1024
JOB_ID = re.compile(r"^[A-Za-z0-9_-]{20,40}$")
FILE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,120}$")

CFG = {}                 # settings from the command line
STATE = {"lock": threading.Lock(), "jobs": {}, "sessions": {}, "fails": {}, "queue": queue.Queue(), "logqueue": queue.Queue(),
         "bundlequeue": queue.Queue(),
         "pw": None, "pw_mtime": None}


# ------------------------------------------------------------------ small helpers
def now():
    return time.time()


def stamp(t=None):
    return datetime.datetime.fromtimestamp(t or now()).strftime("%Y-%m-%d %H:%M:%S")


def h(s):
    return html.escape("" if s is None else str(s), quote=True)


def human(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


def same_text(a, b):
    """Constant-time compare that also copes with non-ASCII input."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def mins(n):
    """120 -> '2 hours', 1 -> '1 minute', 45 -> '45 minutes'."""
    n = int(n)
    if n >= 60 and n % 60 == 0:
        return "1 hour" if n == 60 else "%d hours" % (n // 60)
    return "1 minute" if n == 1 else "%d minutes" % n


def audit(msg):
    line = "%s %s\n" % (stamp(), msg)
    try:
        with open(os.path.join(CFG["data_dir"], "audit.log"), "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError as e:
        sys.stderr.write("audit log not written: %s\n" % e)


def clean_text(s, limit):
    s = re.sub(r"[\x00-\x1f\x7f]", " ", s or "").strip()
    return s[:limit]


def safe_filename(name):
    base = re.split(r"[\\/]", name or "")[-1]
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._") or "capture"
    return base[-100:]


def parse_nets_text(text):
    """IPs / subnets, comma-separated -> normalised text, or raise ValueError."""
    out = []
    for part in re.split(r"[,; ]+", text or ""):
        if part:
            try:
                out.append(str(ipaddress.ip_network(part, strict=False)) if "/" in part
                           else str(ipaddress.ip_address(part)))
            except ValueError:
                raise ValueError(part)
    if len(out) > 50:
        raise ValueError("more than 50 entries")
    return ",".join(out)


def parse_ports_text(text):
    out = []
    for part in re.split(r"[,; ]+", text or ""):
        if part:
            if not re.match(r"^[0-9]{1,5}$", part) or not 0 < int(part) < 65536:
                raise ValueError(part)
            out.append(str(int(part)))
    if len(out) > 50:
        raise ValueError("more than 50 entries")
    return ",".join(out)


# ------------------------------------------------------------------ team password
def parse_flow_text(text):
    """client IP:port, comma-separated."""
    out = []
    for part in re.split(r"[,\s]+", (text or "").strip()):
        if part:
            ip, _, port = part.rpartition(":")
            if not port.isdigit() or not 0 < int(port) < 65536:
                raise ValueError(part)
            if ip:
                ip = str(ipaddress.ip_address(ip.strip("[]")))
            out.append("%s:%s" % ("[%s]" % ip if ":" in ip else ip, port) if ip else port)
    return ",".join(out[:20])


def log_params(fields, params):
    """The VS log form: every value is checked here before it reaches the command line."""
    out = {"src": params["src"], "dst": params["dst"], "window": fields.get("window", "30"), "tz": fields.get("tz", "IST")}
    if out["window"] not in dict(WINDOWS) or out["tz"] not in dict(ZONES):
        raise UploadError("choose the time and time zone from the lists")
    for key in ("from", "to"):
        val = re.sub(r"\s+", " ", fields.get(key, "").replace("T", " ").strip())
        if val:
            try:
                datetime.datetime.strptime(val, "%Y-%m-%d %H:%M:%S" if val.count(":") == 2 else "%Y-%m-%d %H:%M")
            except ValueError:
                raise UploadError("time %s: write it as 2026-12-24 14:30" % val[:40])
            out[key] = val
    name = clean_text(fields.get("object"), 100)
    if name:
        out["object"] = name
    path = clean_text(fields.get("path"), 200)
    if path:
        if not path.startswith("/"):
            path = "/" + path
        out["path"] = path.split("?")[0]
    codes = [c for c in re.split(r"[,; ]+", fields.get("code", "").lower()) if c]
    for c in codes:
        if not re.match(r"^[1-5](xx|\d\d)$", c):
            raise UploadError("%s is not a response code (use 503 or 5xx)" % c[:20])
    if codes:
        out["code"] = ",".join(codes[:20])
    return out


def config_path():
    return os.path.join(CFG["data_dir"], "web_config.json")


def load_password():
    """Reload the password hash when the file changed (a new password logs everyone out)."""
    p = config_path()
    try:
        mt = os.path.getmtime(p)
    except OSError:
        STATE["pw"] = None
        return None
    if mt != STATE["pw_mtime"]:
        with open(p, encoding="utf-8") as fh:
            STATE["pw"] = json.load(fh)
        STATE["pw_mtime"] = mt
        with STATE["lock"]:
            STATE["sessions"] = dict((k, v) for k, v in STATE["sessions"].items()
                                     if v["pw"] == STATE["pw"]["hash"])
    return STATE["pw"]


def check_password(pw):
    cfg = load_password()
    if not cfg:
        return False
    got = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(cfg["salt"]), int(cfg["rounds"])).hex()
    return hmac.compare_digest(got, cfg["hash"])


def read_new_password():
    while True:
        a = getpass.getpass("New team password: ")
        if len(a) < 10:
            print("  Too short: use at least 10 characters.")
            continue
        if getpass.getpass("Again: ") != a:
            print("  The two do not match. Try again.")
            continue
        return a


def set_password():
    if not sys.stdin.isatty():
        sys.exit("Run --set-password in a terminal: it asks for the password. Never pipe it or put it on the "
                 "command line.")
    print("Set the team password for the Meghdoot web page (at least 10 characters).")
    try:
        a = read_new_password()
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nNot changed.")
    salt = secrets.token_bytes(16)
    cfg = {"salt": salt.hex(), "rounds": PBKDF2_ROUNDS, "set_at": stamp(),
           "hash": hashlib.pbkdf2_hmac("sha256", a.encode("utf-8"), salt, PBKDF2_ROUNDS).hex()}
    tmp = config_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, config_path())
    audit("team password changed on the server")
    print("Saved. Everyone who is logged in has to log in again with the new password.")


# ------------------------------------------------------------------ TLS
def ensure_cert():
    if CFG["cert"] or CFG["key"]:
        if not (CFG["cert"] and CFG["key"]):
            sys.exit("Give both --cert and --key.")
        return CFG["cert"], CFG["key"]
    cert, key = os.path.join(CFG["data_dir"], "selfsigned_cert.pem"), os.path.join(CFG["data_dir"], "selfsigned_key.pem")
    if os.path.exists(cert) and os.path.exists(key):
        return cert, key
    if not shutil.which("openssl"):
        sys.exit("openssl is not installed, so no certificate can be created. Give your own with --cert / --key.")
    host = socket.getfqdn() or socket.gethostname()
    san = ["DNS:%s" % host, "DNS:%s" % socket.gethostname()]
    try:
        san.append("IP:%s" % socket.gethostbyname(socket.gethostname()))
    except OSError:
        pass
    cnf = ("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=%s\n"
           "[ext]\nsubjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
           "extendedKeyUsage=serverAuth\n" % (host, ",".join(sorted(set(san)))))
    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as fh:
        fh.write(cnf)
        cnf_path = fh.name
    try:
        r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "825",
                            "-keyout", key, "-out", cert, "-config", cnf_path],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    finally:
        os.unlink(cnf_path)
    if r.returncode != 0:
        sys.exit("openssl could not create a certificate: %s" % r.stderr.decode("utf-8", "replace").strip())
    os.chmod(key, 0o600)
    print("Created a self-signed certificate for %s (browsers will show a warning the first time)." % host)
    return cert, key


# ------------------------------------------------------------------ jobs
def job_dir(jid):
    return os.path.join(CFG["data_dir"], "jobs", jid)


def save_job(job):
    path = os.path.join(job_dir(job["id"]), "job.json")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(dict((k, v) for k, v in job.items() if not k.startswith("_")), fh)
    os.replace(tmp, path)


def delete_job(jid, why):
    with STATE["lock"]:
        job = STATE["jobs"].pop(jid, None)
    if job is not None:
        job["_cancel"] = True
        proc = job.get("_proc")
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
    shutil.rmtree(job_dir(jid), ignore_errors=True)
    if job is not None:
        audit("job=%s deleted (%s) name=%r" % (jid, why, job.get("name")))


def queue_name(job):
    if job.get("mode") != "vslog":
        return "queue"
    return "bundlequeue" if any(f["role"] in BUNDLES for f in job["files"]) else "logqueue"


def queue_for(job):
    return STATE[queue_name(job)]


def log_commands(job, d, rep):
    """One or two programs: exported VS logs first, then the bundles with the VS findings on their timeline."""
    p = job["params"]
    nice = [shutil.which("nice"), "-n", "10"] if shutil.which("nice") else []
    path = lambda f: os.path.join(d, "uploads", f["stored"])
    times = [opt + p[k] for k, opt in (("from", "--from="), ("to", "--to=")) if p.get(k)]
    out = []
    logs = [path(f) for f in job["files"] if f["role"] == "logs"]
    if logs:
        cmd = nice + [sys.executable, CFG["log_analyzer"], "--out", rep, "--tz=" + p["tz"], "--window=" + p["window"]] + times
        out.append(cmd + [opt + p[k] for k, opt in (("src", "--client="), ("dst", "--server="), ("path", "--path="), ("code", "--code="))
                          if p.get(k)] + logs)
    bundles = [BUNDLES[f["role"]] + path(f) for f in job["files"] if f["role"] in BUNDLES]
    if bundles:
        cmd = nice + [sys.executable, CFG["bundle_analyzer"], "--out", rep, "--tz=" + p["tz"]] + times + bundles
        if p.get("object"):
            cmd.append("--name=" + p["object"])
        out.append(cmd + (["--vslogs", os.path.join(rep, "summary.json")] if logs else []))
    return out


def worker(source="queue"):
    while True:
        jid = STATE[source].get()
        with STATE["lock"]:
            job = STATE["jobs"].get(jid)
        if job is None or job.get("_cancel"):
            continue
        d = job_dir(jid)
        rep = os.path.join(d, "report")
        shutil.rmtree(rep, ignore_errors=True)
        cmd = ([shutil.which("nice"), "-n", "10"] if shutil.which("nice") else []) + \
            [sys.executable, CFG["analyzer"], "--no-prompt", "--out", rep]
        p = job["params"]
        if p.get("src"):
            cmd += ["--src", p["src"]]
        if p.get("dst"):
            cmd += ["--dst", p["dst"]]
        if p.get("port"):
            cmd += ["--port", p["port"]]
        if p.get("flow"):
            cmd += ["--flow", p["flow"]]
        files = dict((role, [os.path.join(d, "uploads", f["stored"]) for f in job["files"] if f["role"] == role])
                     for role in ("captures", "source", "middle1", "middle2", "middle3", "dest", "keys"))
        for f in files["keys"]:
            cmd += ["--keys", f]
        if job["mode"] == "trace":
            for f in files["source"]:
                cmd += ["--source", f]
            for role in ("middle1", "middle2", "middle3"):
                for f in files[role]:
                    cmd += ["--middle", f]
            for f in files["dest"]:
                cmd += ["--dest", f]
        else:
            cmd += files["captures"]
        cmds = log_commands(job, d, rep) if job["mode"] == "vslog" else [cmd]
        job.update({"status": "running", "started": now()})
        save_job(job)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
               "HOME": d, "TMPDIR": d, "PYTHONIOENCODING": "utf-8"}
        failed = []
        limit = CFG["job_timeout"] * (4 if queue_name(job) == "bundlequeue" else 1)
        deadline = now() + limit * 60
        rc = 0
        for num, cmd in enumerate(cmds):
            part = os.path.join(d, "part%d.txt" % num)
            try:
                with open(part, "wb") as out:
                    proc = subprocess.Popen(cmd, cwd=d, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                                            env=env, start_new_session=True)
                    job["_proc"], job["pid"] = proc, proc.pid
                    save_job(job)
                    while proc.poll() is None:
                        if job.get("_cancel"):
                            break
                        if now() > deadline:
                            os.killpg(proc.pid, signal.SIGKILL)
                            proc.wait()
                            job["message"] = "Stopped: took longer than %s" % mins(limit)
                            break
                        time.sleep(0.5)
                    rc = proc.poll()
            except OSError as e:
                rc, job["message"] = -1, "Could not start the analyzer: %s" % e
            if job.get("_cancel"):
                break
            if rc != 0:
                failed.append(last_lines(part))
            try:
                with open(part, "rb") as fh, open(os.path.join(d, "analyzer_output.txt"), "ab" if num else "wb") as out:
                    shutil.copyfileobj(fh, out)
                os.unlink(part)
            except OSError:
                pass
        wipe_after(job, d)
        if job.get("_cancel"):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(10)
            except (OSError, NameError, subprocess.TimeoutExpired):
                pass
            continue
        job["finished"], job["exit_code"] = now(), rc
        tidy_paths(d)
        made = [n for n in ("report.txt", "bundle_report.txt") if os.path.exists(os.path.join(rep, n))]
        ok = bool(made) and len(failed) < len(cmds)
        if ok and failed:                       # one of the two logs parts worked: show it, and say what did not
            job["message"] = job.get("message") or "\n".join(failed)
        job["status"] = "done" if ok else "failed"
        if not ok and not job.get("message"):
            job["message"] = last_lines(os.path.join(d, "analyzer_output.txt"))
        if os.path.isdir(rep):
            try:
                with zipfile.ZipFile(os.path.join(d, "report.zip"), "w", zipfile.ZIP_DEFLATED) as z:
                    for name in sorted(os.listdir(rep)):
                        z.write(os.path.join(rep, name), name)
            except OSError:
                pass
        if os.path.isdir(os.path.join(CFG["data_dir"], "jobs", jid)):
            save_job(job)
        audit("job=%s %s in %ds name=%r" % (jid, job["status"], int(job["finished"] - job["started"]),
                                            job.get("name")))


def wipe_after(job, d):
    """Session keys decrypt the capture: remove both as soon as the analysis is over, also when it failed."""
    for name in os.listdir(d) if os.path.isdir(d) else []:
        if name.startswith("pcap_analyzer_"):
            shutil.rmtree(os.path.join(d, name), ignore_errors=True)
    if job["mode"] == "vslog":
        shutil.rmtree(os.path.join(d, "uploads"), ignore_errors=True)
        return
    keys = any(f["role"] == "keys" for f in job["files"])
    if not keys:
        try:
            with open(os.path.join(d, "analyzer_output.txt"), "rb") as fh:
                keys = any(line.startswith(b"Session keys found in ") for line in fh)
        except OSError:
            pass
    if keys:
        shutil.rmtree(os.path.join(d, "uploads"), ignore_errors=True)
        audit("job=%s session keys and captures deleted after the analysis" % job["id"])


KEY_LINE = re.compile(rb"^(?:CLIENT_RANDOM|PMS_CLIENT_RANDOM|(?:CLIENT|SERVER)_(?:HANDSHAKE_)?TRAFFIC_SECRET(?:_\d+)?|RSA)"
                      rb"[ \t]+\S+", re.M)


def check_key_file(path):
    """Only a TLS session key log is accepted; never a certificate's private key."""
    with open(path, "rb") as fh:
        data = fh.read(MAX_KEY_BYTES + 1)
    if b"PRIVATE KEY" in data:
        raise UploadError("that is the private key of a certificate. It was deleted here; never upload or share it. "
                          "Use the session key file from the Avi capture instead")
    if len(data) > MAX_KEY_BYTES or not KEY_LINE.search(data):
        raise UploadError("the key file is not a TLS session key file (lines starting with CLIENT_RANDOM or similar)")


def tidy_paths(d):
    """Show people their own file names, not this server's folders, in the report and the screen output."""
    files = [os.path.join(d, "analyzer_output.txt")]
    rep = os.path.join(d, "report")
    if os.path.isdir(rep):
        files += [os.path.join(rep, f) for f in os.listdir(rep) if f.endswith((".txt", ".csv", ".html"))]
    up = re.compile(re.escape(d.encode("utf-8")) + rb"/uploads/\d\d_[a-z0-9]+/")
    for path in files:
        try:
            if os.path.getsize(path) > 500 * 1024 * 1024:
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            new = up.sub(b"", data).replace(d.encode("utf-8") + b"/", b"")
            if new != data:
                with open(path, "wb") as fh:
                    fh.write(new)
        except OSError:
            pass


def last_lines(path, n=8):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = [x.rstrip() for x in fh.readlines() if x.strip()]
        return "\n".join(lines[-n:])
    except OSError:
        return ""


def cleaner():
    while True:
        limit = CFG["retention"] * 60
        with STATE["lock"]:
            old = [j for j, job in STATE["jobs"].items() if now() - job["created"] >= limit]
        for jid in old:
            delete_job(jid, "kept %s" % mins(CFG["retention"]))
        root = os.path.join(CFG["data_dir"], "jobs")
        for name in os.listdir(root) if os.path.isdir(root) else []:
            path = os.path.join(root, name)
            with STATE["lock"]:
                known = name in STATE["jobs"]
            try:
                if not known and now() - os.path.getmtime(path) >= limit:
                    shutil.rmtree(path, ignore_errors=True)
            except OSError:
                pass
        with STATE["lock"]:
            t = now()
            STATE["sessions"] = dict((k, v) for k, v in STATE["sessions"].items() if v["expires"] > t)
            STATE["fails"] = dict((k, v) for k, v in STATE["fails"].items()
                                  if v.get("locked", 0) > t or (v["times"] and t - v["times"][-1] < LOCK_WINDOW))
        time.sleep(30)


def load_jobs():
    root = os.path.join(CFG["data_dir"], "jobs")
    os.makedirs(root, mode=0o700, exist_ok=True)
    pending = []
    for name in os.listdir(root):
        path = os.path.join(root, name, "job.json")
        try:
            with open(path, encoding="utf-8") as fh:
                job = json.load(fh)
        except (OSError, ValueError):
            continue
        if now() - job.get("created", 0) >= CFG["retention"] * 60:
            shutil.rmtree(os.path.join(root, name), ignore_errors=True)
            audit("job=%s deleted (kept %s, found at start)" % (name, mins(CFG["retention"])))
            continue
        STATE["jobs"][job["id"]] = job
        if job.get("status") == "running" and job.get("pid"):
            kill_leftover(job)
        if job.get("status") in ("queued", "running"):
            job["status"] = "queued"
            pending.append(job)
    for job in sorted(pending, key=lambda j: j["created"]):
        queue_for(job).put(job["id"])


def kill_leftover(job):
    """After a crash, an analyzer from before may still be running: stop it (checked by its command line)."""
    try:
        with open("/proc/%d/cmdline" % int(job["pid"]), "rb") as fh:
            cmdline = fh.read().decode("utf-8", "replace")
    except (OSError, ValueError):
        return
    if job_dir(job["id"]) in cmdline:
        try:
            os.killpg(int(job["pid"]), signal.SIGKILL)
        except OSError:
            pass


def stop_all_jobs():
    with STATE["lock"]:
        procs = [j.get("_proc") for j in STATE["jobs"].values() if j.get("_proc") is not None]
    for proc in procs:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass


def on_stop_signal(signum, frame):
    raise KeyboardInterrupt


def queue_position(jid):
    with STATE["lock"]:
        me = STATE["jobs"].get(jid) or {"mode": "", "files": []}
        waiting = sorted((j for j in STATE["jobs"].values() if j["status"] == "queued" and
                          queue_name(j) == queue_name(me)), key=lambda j: j["created"])
    ids = [j["id"] for j in waiting]
    return ids.index(jid) + 1 if jid in ids else 0


# ------------------------------------------------------------------ uploads (multipart/form-data, streamed)
class UploadError(Exception):
    pass


def drain(rfile, state, seconds=120):
    """Read and discard the rest of a refused upload, so the browser shows the reason instead of a reset."""
    end = now() + seconds
    try:
        while state.get("left", 0) > 0 and now() < end:
            chunk = rfile.read(min(1048576, state["left"]))
            if not chunk:
                break
            state["left"] -= len(chunk)
    except (OSError, ValueError):
        pass


def parse_disposition(value):
    params = {}
    for m in re.finditer(r';\s*([A-Za-z0-9_*-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))', value):
        params[m.group(1).lower()] = (m.group(2) if m.group(2) is not None else m.group(3) or "").replace('\\"', '"')
    return params


def read_multipart(rfile, length, boundary, on_field, open_file, state):
    """Stream a multipart body. on_field(name, text); open_file(field, filename) -> writable file or None.
    state["left"] = bytes of the body not read yet (to drain the rest when an upload is refused)."""
    delim = b"\r\n--" + boundary
    state.update({"left": length, "buf": b""})

    def more():
        if state["left"] <= 0:
            return False
        chunk = rfile.read(min(262144, state["left"]))
        if not chunk:
            raise UploadError("the upload was cut off")
        state["left"] -= len(chunk)
        state["buf"] += chunk
        return True

    first = b"--" + boundary
    while len(state["buf"]) < len(first) + 2:
        if not more():
            raise UploadError("empty upload")
    if not state["buf"].startswith(first):
        raise UploadError("not a form upload")
    state["buf"] = state["buf"][len(first):]
    while True:
        while len(state["buf"]) < 2:
            if not more():
                raise UploadError("the upload was cut off")
        if state["buf"][:2] == b"--":
            return
        if state["buf"][:2] != b"\r\n":
            raise UploadError("malformed upload")
        state["buf"] = state["buf"][2:]
        while b"\r\n\r\n" not in state["buf"]:
            if len(state["buf"]) > HEADER_LIMIT or not more():
                raise UploadError("malformed upload")
        head, state["buf"] = state["buf"].split(b"\r\n\r\n", 1)
        headers = {}
        for line in head.decode("utf-8", "replace").split("\r\n"):
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        disp = parse_disposition(headers.get("content-disposition", ""))
        name = disp.get("name", "")
        is_file = "filename" in disp
        sink = open_file(name, disp.get("filename", "")) if is_file else None
        value = bytearray()
        keep = len(delim) - 1
        while True:
            i = state["buf"].find(delim)
            if i >= 0:
                piece, state["buf"] = state["buf"][:i], state["buf"][i + len(delim):]
                done = True
            else:
                if len(state["buf"]) > keep:
                    piece, state["buf"] = state["buf"][:-keep], state["buf"][-keep:]
                else:
                    piece = b""
                done = False
            if piece:
                if sink is not None:
                    sink.write(piece)
                elif not is_file:
                    value += piece
                    if len(value) > FIELD_LIMIT:
                        raise UploadError("a form field is too long")
            if done:
                break
            if not more():
                raise UploadError("the upload was cut off")
        if sink is not None:
            sink.close()
        elif not is_file:
            on_field(name, value.decode("utf-8", "replace"))


# ------------------------------------------------------------------ pages
CSS = """
:root{color-scheme:light dark;--bg:#f9f9f9;--card:#fff;--text:#191919;--muted:#666;--line:#e7e7e7;--accent:#1f6feb;
--bad:#b42324;--good:#006c10;--warn:#8a5a00;--border:rgba(11,11,11,.10)}
@media (prefers-color-scheme:dark){:root{--bg:#0b0b0b;--card:#191919;--text:#efefef;--muted:#9c9c9c;--line:#303030;
--accent:#58a6ff;--bad:#ff7b7b;--good:#53c556;--warn:#e3b341;--border:rgba(255,255,255,.10)}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",sans-serif;
font-size:14px;line-height:1.45}
.wrap{max-width:1100px;margin:0 auto;padding:24px}
header{display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap}
h1{font-size:22px;margin:0;font-weight:600} h2{font-size:17px;margin:0 0 6px;font-weight:600}
.sub{color:var(--muted);margin:4px 0 0}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:18px 20px;margin-top:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:16px}
label{display:block;font-weight:600;margin:10px 0 4px} .hint{font-weight:400;color:var(--muted)}
input[type=text],input[type=password],select{width:100%;padding:8px 10px;border:1px solid var(--line);border-radius:6px;
background:var(--bg);color:var(--text);font-size:14px}
input[type=file]{width:100%;font-size:13px}
button{background:#1f6feb;color:#fff;border:0;border-radius:6px;padding:9px 16px;font-size:14px;
font-weight:600;cursor:pointer;margin-top:14px} button.link{background:none;color:var(--accent);padding:0;margin:0;
font-weight:400} button.danger{background:#b42324}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end} .row>div{flex:1;min-width:180px}
.mid{display:flex;align-items:center;gap:8px;margin:3px 0} .mid span{color:var(--muted);min-width:14px}
.dl a{white-space:nowrap}
@media (max-width:900px){.grid{grid-template-columns:1fr}}
h2.part{font-size:19px;margin:28px 0 -4px}
table{border-collapse:collapse;width:100%;font-size:13px;margin-top:8px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}
pre{background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:12px;overflow:auto;font-size:12.5px;
line-height:1.4;max-height:75vh;white-space:pre}
.msg{padding:10px 12px;border-radius:6px;border:1px solid var(--line);margin-top:12px}
.msg.bad{border-color:var(--bad);color:var(--bad)} .ok{color:var(--good)} .bad{color:var(--bad)}
.warn{color:var(--warn)} a{color:var(--accent)} code{font-size:12.5px}
.inline{display:inline}
.picks{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:14px}
.pick{border:1px solid var(--line);border-radius:8px;padding:4px 14px 14px} .pick p{margin:0 0 8px;font-size:13px}
@media (max-width:700px){.picks{grid-template-columns:1fr}}
details{margin-top:10px} summary{cursor:pointer;color:var(--accent)}
nav{display:flex;gap:4px;margin-top:16px;border-bottom:1px solid var(--line)}
nav a{padding:8px 14px;text-decoration:none;color:var(--muted);font-weight:600;border-bottom:2px solid transparent;margin-bottom:-1px}
nav a.on{color:var(--text);border-bottom-color:var(--accent)}
"""


def page(title, body, refresh=None):
    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">%s<title>%s</title>"
            "<style>%s</style></head><body><div class=\"wrap\">%s</div></body></html>"
            % ('<meta http-equiv="refresh" content="%d">' % refresh if refresh else "", h(title), CSS, body))


def header_html(sess, tab=""):
    out = ['<header><div><h1>Meghdoot</h1><p class="sub">Packet capture and log analysis for Avi. '
           'Everything is deleted %s after upload.</p></div>' % mins(CFG["retention"])]
    if sess:
        out.append('<form class="inline" method="post" action="/logout"><input type="hidden" name="csrf" value="%s">'
                   '<button class="link" type="submit">Log out</button></form>' % h(sess["csrf"]))
    out.append("</header>")
    if sess:
        out.append('<nav>%s</nav>' % "".join('<a href="%s"%s>%s</a>' % (u, ' class="on" aria-current="page"' if k == tab else "", t)
                                             for k, u, t in (("pcap", "/", "Packet captures"), ("vslog", "/logs", "Log Analyzer"))))
    return "".join(out)


def login_page(msg=""):
    body = (header_html(None) + '<div class="card" style="max-width:440px"><h2>Team password</h2>'
            '<form method="post" action="/login"><label for="pw">Password</label>'
            '<input type="password" id="pw" name="password" autofocus autocomplete="current-password">'
            '<button type="submit">Log in</button></form>%s</div>'
            % ('<div class="msg bad">%s</div>' % h(msg) if msg else ""))
    return page("Meghdoot - log in", body)


def who_html(form, name):
    return ('<div class="row"><div><label>Your name <span class="hint">(for the log)</span></label>'
            '<input type="text" name="name" value="%s" maxlength="60" required></div>'
            '<div><label>Ticket / reference <span class="hint">(optional)</span></label>'
            '<input type="text" name="ticket" value="%s" maxlength="60"></div></div>'
            % (h(form.get("name", name)), h(form.get("ticket", ""))))


def mine_html(owner):
    with STATE["lock"]:
        mine = sorted((j for j in STATE["jobs"].values() if j.get("owner") == owner),
                      key=lambda j: j["created"], reverse=True)
    rows = []
    for j in mine:
        left = max(0, int((j["created"] + CFG["retention"] * 60 - now()) // 60))
        rows.append('<tr><td><a href="/job/%s">%s</a></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(j["id"]), h(stamp(j["created"])), {"trace": "Trace", "vslog": "Logs"}.get(j["mode"], "Capture"),
            h(", ".join(f["name"] for f in j["files"])[:200]), status_html(j), mins(left)))
    return ('<div class="card"><h2>Your analyses</h2><p class="sub">Started from this browser. Send the link '
            'of an analysis to a colleague to share it.</p>%s</div>' % (
                '<table><tr><th>Uploaded</th><th>Type</th><th>Files</th><th>Status</th><th>Deleted in</th>'
                '</tr>%s</table>' % "".join(rows)
                if rows else '<p class="sub">None yet.</p>'))


def select_html(name, options, chosen):
    return '<select name="%s">%s</select>' % (name, "".join(
        '<option value="%s"%s>%s</option>' % (h(k), " selected" if k == chosen else "", h(t)) for k, t in options))


def logs_page(sess, owner, name, msg="", form=None):
    form = form or {}
    v = lambda k: h(form.get(k, ""))
    missing = [os.path.basename(CFG[k]) for k in ("log_analyzer", "bundle_analyzer") if not os.path.isfile(CFG[k])]
    picks = "".join('<div class="pick"><label for="f_%s">%s</label><p class="sub">%s</p><input type="file" id="f_%s" name="%s" multiple></div>'
                    % (k, h(t), h(where), k, k) for k, t, where in LOG_ROLES)
    card = ('<div class="card"><h2>Log Analyzer</h2><p class="sub">Choose one or more. Files from the same incident, uploaded together, are '
            'put on one timeline.</p>'
            '<form method="post" action="/vslogs" enctype="multipart/form-data"><input type="hidden" name="csrf" value="%s">%s'
            '<div class="picks">%s</div>'
            '<div class="row"><div><label>From <span class="hint">optional</span></label>'
            '<input type="text" name="from" value="%s" placeholder="2026-12-24 14:00"></div>'
            '<div><label>To <span class="hint">optional</span></label>'
            '<input type="text" name="to" value="%s" placeholder="2026-12-24 14:30"></div>'
            '<div><label>Times in</label>%s</div></div>'
            '<p class="sub">Give the incident time if you know it, with some minutes before it. Bundles can cover days; without a time, the most '
            'serious incident in them is described and the others are listed.</p>'
            '<details%s><summary>More options</summary>'
            '<div class="row"><div><label>VS export logs: time if From and To are blank</label>%s</div>'
            '<div><label>Bundles: only this VS, pool or server <span class="hint">name</span></label>'
            '<input type="text" name="object" value="%s" maxlength="100" placeholder="portal-vs"></div></div>'
            '<div class="row"><div><label>VS export logs: client IP(s)</label>'
            '<input type="text" name="src" value="%s" placeholder="10.1.1.5, 10.2.0.0/24"></div>'
            '<div><label>Backend server(s)</label><input type="text" name="dst" value="%s" placeholder="10.20.3.21"></div>'
            '<div><label>Path starts with</label><input type="text" name="path" value="%s" placeholder="/loans"></div>'
            '<div><label>Response code(s)</label><input type="text" name="code" value="%s" placeholder="503, 4xx"></div></div>'
            '<p class="sub">Leave the VS log filters blank for the first run: the comparison with other servers, paths and clients '
            'needs all the entries.</p></details><button type="submit">Upload and analyse</button></form></div>'
            % (h(sess["csrf"]), who_html(form, name), picks, v("from"), v("to"), select_html("tz", ZONES, form.get("tz", "IST")),
               " open" if any(form.get(k) for k in ("object", "src", "dst", "path", "code")) else "",
               select_html("window", WINDOWS, form.get("window", "30")), v("object"), v("src"), v("dst"), v("path"), v("code")))
    if missing:
        card = ('<div class="card"><h2>Log Analyzer is not completely installed</h2><p>Put %s in the same folder as '
                'avi_pcap_web.py on the server. No restart is needed.</p></div>' % h(" and ".join(missing)))
    body = (header_html(sess, "vslog") + ('<div class="msg bad">%s</div>' % h(msg) if msg else "") + card + mine_html(owner) +
            '<p class="sub" style="margin-top:14px">Up to %s per analysis. Uploaded logs are deleted as soon as they are analysed, the report '
            'after %s. Passwords, tokens, cookies and URL query strings are never shown.</p>' % (human(CFG["max_upload"]), mins(CFG["retention"])))
    return page("Meghdoot - Log Analyzer", body)


def home_page(sess, owner, name, msg="", form=None):
    form = form or {}
    v = lambda k: h(form.get(k, ""))
    csrf = '<input type="hidden" name="csrf" value="%s">' % h(sess["csrf"])
    who = who_html(form, name)
    ext = " ".join(ALLOWED_EXT)
    analyse = ('<div class="card"><h2>Analyse captures</h2><p class="sub">One or more captures (Avi SE, WAF, ESXi '
               'pktcap-uw, tcpdump, Wireshark). Leave the IPs and port blank to analyse every connection.</p>'
               '<form method="post" action="/analyse" enctype="multipart/form-data">%s%s'
               '<label>Captures <span class="hint">(%s, several allowed)</span></label>'
               '<input type="file" name="captures" multiple required>'
               '<div class="row"><div><label>Source IP(s) <span class="hint">optional</span></label>'
               '<input type="text" name="src" value="%s" placeholder="10.1.1.5, 10.2.0.0/24"></div>'
               '<div><label>Destination IP(s) <span class="hint">optional</span></label>'
               '<input type="text" name="dst" value="%s" placeholder="VIP or server"></div>'
               '<div><label>Port(s) <span class="hint">optional</span></label>'
               '<input type="text" name="port" value="%s" placeholder="443, 8443"></div></div>'
               '<label>Show this conversation <span class="hint">(optional: client IP:port; default: the problem ones)'
               '</span></label><input type="text" name="flow" value="%s" placeholder="10.1.1.5:51234">'
               '<label>TLS session key file <span class="hint">(optional, from the Avi capture: decodes HTTP status codes '
               'inside TLS)</span></label><input type="file" name="keys">'
               '<p class="sub">Never a certificate private key. Keys and captures are deleted as soon as the '
               'analysis finishes.</p>'
               '<button type="submit">Upload and analyse</button></form></div>'
               % (csrf, who, ext, v("src") if form.get("mode") == "analyse" else "",
                  v("dst") if form.get("mode") == "analyse" else "", v("port") if form.get("mode") == "analyse" else "",
                  v("flow") if form.get("mode") == "analyse" else ""))
    trace = ('<div class="card"><h2>End-to-end trace</h2><p class="sub">A capture from the source side and one from '
             'the destination side (plus any in between, in path order). Finds where and why each connection '
             'failed.</p><form method="post" action="/trace" enctype="multipart/form-data">%s%s'
             '<label>Source-side capture</label><input type="file" name="source" multiple required>'
             '<label>In between <span class="hint">(optional, in path order: e.g. 1 = Avi SE, 2 = WAF)</span></label>'
             '<div class="mid"><span>1</span><input type="file" name="middle1"></div>'
             '<div class="mid"><span>2</span><input type="file" name="middle2"></div>'
             '<div class="mid"><span>3</span><input type="file" name="middle3"></div>'
             '<label>Destination-side capture</label><input type="file" name="dest" multiple required>'
             '<div class="row"><div><label>Source IP(s) <span class="hint">optional</span></label>'
             '<input type="text" name="src" value="%s" placeholder="client"></div>'
             '<div><label>Destination IP(s) <span class="hint">required</span></label>'
             '<input type="text" name="dst" value="%s" placeholder="VIP, servers" required></div>'
             '<div><label>Port(s) <span class="hint">optional</span></label>'
             '<input type="text" name="port" value="%s"></div></div>'
             '<p class="sub">Through Avi or another proxy, give the VIP and the server IPs: they are different '
             'connections on each side.</p>'
             '<label>TLS session key file <span class="hint">(optional, from the Avi capture: decodes HTTP status codes '
             'inside TLS)</span></label><input type="file" name="keys">'
             '<p class="sub">Never a certificate private key. Keys and captures are deleted as soon as the '
             'analysis finishes.</p>'
             '<button type="submit">Upload and trace</button></form></div>'
             % (csrf, who, v("src") if form.get("mode") == "trace" else "",
                v("dst") if form.get("mode") == "trace" else "", v("port") if form.get("mode") == "trace" else ""))
    body = (header_html(sess, "pcap") + ('<div class="msg bad">%s</div>' % h(msg) if msg else "") +
            '<div class="grid">%s%s</div>%s<p class="sub" style="margin-top:14px">Up to %s per analysis. '
            'Captures can contain sensitive traffic: they stay on this server and are deleted after %s.</p>'
            % (analyse, trace, mine_html(owner), human(CFG["max_upload"]), mins(CFG["retention"])))
    return page("Meghdoot - packet captures", body)


def status_html(j):
    s = j["status"]
    if s == "queued":
        pos = queue_position(j["id"])
        return '<span class="warn">Waiting%s</span>' % (" (%d in line)" % pos if pos else "")
    if s == "running":
        return '<span class="warn">Running (%d s)</span>' % int(now() - j.get("started", now()))
    if s == "done":
        return '<span class="ok">Done</span>'
    return '<span class="bad">Failed</span>'


def report_fragments(rep, kinds):
    """The findings parts of the two log reports (every log value in them is already escaped)."""
    found = []
    for name, title in (("bundle_report.html", "Tech support and debug logs"), ("report.html", "VS export logs")):
        try:
            with open(os.path.join(rep, name), encoding="utf-8") as fh:
                text = fh.read(REPORT_SHOW_LIMIT * 2)
        except OSError:
            continue
        a, b = text.find("<!--FRAGMENT-->"), text.rfind("<!--/FRAGMENT-->")
        if 0 <= a < b:
            found.append((title, text[a + 15:b]))
    if len(found) < 2:
        return "".join(t for _, t in found)
    return "".join('<h2 class="part">%s</h2>%s' % (h(a), t) for a, t in found)


def job_page(sess, job):
    jid = job["id"]
    d = job_dir(jid)
    rep = os.path.join(d, "report")
    left = max(0, int((job["created"] + CFG["retention"] * 60 - now()) // 60))
    p = job["params"]
    logs = job["mode"] == "vslog"
    words = {"src": "source", "dst": "destination", "port": "port", "flow": "conversation"}
    if logs:
        words = {"src": "client", "dst": "server", "path": "path", "code": "code", "from": "from", "to": "to", "object": "name"}
    params = "; ".join("%s %s" % (words[k], p[k].replace(",", ", ")) for k in ("from", "to", "src", "dst", "port", "flow",
                                                                               "path", "code", "object")
                       if p.get(k) and k in words) or ("all entries" if logs else "all traffic")
    kinds = set(f["role"] for f in job["files"])
    if "logs" in kinds and not (p.get("from") or p.get("to")):
        params = ("VS export logs: " if len(kinds) > 1 else "") + dict(WINDOWS)[p["window"]].lower() + "; " + params
    roles = {"captures": "", "source": "source", "middle1": "in between 1", "middle2": "in between 2",
             "middle3": "in between 3", "dest": "destination", "keys": "session keys"}
    roles.update((k, t) for k, t, _ in LOG_ROLES)
    files = "".join("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (h(roles[f["role"]]), h(f["name"]), human(f["size"]))
                    for f in job["files"])
    out = [header_html(sess, "vslog" if logs else "pcap"),
           '<p class="sub"><a href="%s">&larr; New analysis</a></p>' % ("/logs" if logs else "/"),
           '<div class="card"><h2>%s - %s</h2>' % ({"trace": "End-to-end trace", "vslog": "Log analysis"}.get(job["mode"], "Analysis"),
                                                  status_html(job)),
           '<p class="sub">Uploaded %s by %s%s. Filter: %s. Deleted automatically in %s.</p>'
           % (h(stamp(job["created"])), h(job.get("name")), (" (%s)" % h(job["ticket"])) if job.get("ticket") else "",
              h(params), mins(left)),
           '<table><tr><th>%s</th><th>File</th><th>Size</th></tr>%s</table>' % ("Type" if logs else "Capture point", files),
           '<form class="inline" method="post" action="/job/%s/delete"><input type="hidden" name="csrf" value="%s">'
           '<button class="danger" type="submit">Delete now</button></form></div>' % (h(jid), h(sess["csrf"]))]
    refresh = None
    if job["status"] in ("queued", "running"):
        refresh = 2 if logs else 5
        out.append('<div class="card"><p>%s This page refreshes by itself.</p></div>' % (
            "Waiting for the analysis before it to finish." if job["status"] == "queued" else
            "The analyzer is reading the logs. Large bundles take several minutes." if logs else
            "The analyzer is reading the captures. Large captures take a few minutes."))
    else:
        if job["status"] == "failed":
            out.append('<div class="card"><h2 class="bad">The analysis did not finish</h2><pre>%s</pre></div>'
                       % h(job.get("message") or "no details"))
        if job["status"] == "done" and job.get("message") and logs:
            out.append('<div class="card"><h2 class="bad">One part could not be analysed</h2><pre>%s</pre></div>' % h(job["message"]))
        fragment = report_fragments(rep, kinds) if logs else ""
        downloads = []
        if os.path.isdir(rep):
            for name in sorted(n for n in os.listdir(rep) if n != "summary.json"):
                downloads.append('<a href="/job/%s/file/%s">%s</a> <span class="hint">(%s)</span>' % (
                    h(jid), h(name), h(name), human(os.path.getsize(os.path.join(rep, name)))))
        if os.path.exists(os.path.join(d, "report.zip")):
            downloads.append('<a href="/job/%s/zip">everything as a zip</a>' % h(jid))
        if os.path.exists(os.path.join(d, "analyzer_output.txt")):
            downloads.append('<a href="/job/%s/file/analyzer_output.txt">analyzer screen output</a>' % h(jid))
        if downloads:
            card = '<div class="card"><h2>Download</h2><p class="dl">%s</p></div>' % " &middot; ".join(downloads)
            out += [fragment, card] if fragment else [card]
        rp = os.path.join(rep, "report.txt")
        if os.path.exists(rp) and not fragment:
            with open(rp, "rb") as fh:
                data = fh.read(REPORT_SHOW_LIMIT + 1)
            more = len(data) > REPORT_SHOW_LIMIT
            out.append('<div class="card"><h2>Report</h2>%s<pre>%s</pre></div>' % (
                '<p class="sub">Long report: the first %s are shown; download report.txt for all of it.</p>'
                % human(REPORT_SHOW_LIMIT) if more else "",
                h(data[:REPORT_SHOW_LIMIT].decode("utf-8", "replace"))))
    return page("Meghdoot - analysis %s" % jid[:8], "".join(out), refresh)


def message_page(sess, title, text):
    body = header_html(sess) + '<div class="card"><h2>%s</h2><p>%s</p><p><a href="/">Back</a></p></div>' % (
        h(title), h(text))
    return page(title, body)


# ------------------------------------------------------------------ HTTP handler
class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "pcap-web"
    sys_version = ""
    timeout = 300

    def log_message(self, fmt, *args):
        return

    def handle(self):
        try:
            http.server.BaseHTTPRequestHandler.handle(self)
        except (ssl.SSLError, ConnectionError, socket.timeout, OSError):
            pass

    # ---- plumbing
    def client(self):
        return self.client_address[0]

    def cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=None, cookies=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.security_headers()
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        for c in cookies or []:
            self.send_header("Set-Cookie", c)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        self.close_connection = True

    def security_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; "
                         "base-uri 'none'")

    def redirect(self, where, cookies=None):
        self.send(303, "", headers={"Location": where}, cookies=cookies)

    def session(self):
        load_password()
        tok = self.cookies().get("pw_session", "")
        with STATE["lock"]:
            s = STATE["sessions"].get(tok)
            if s and s["expires"] > now() and STATE["pw"] and s["pw"] == STATE["pw"]["hash"]:
                return s
        return None

    def owner(self):
        o = self.cookies().get("pw_owner", "")
        return o if re.match(r"^[A-Za-z0-9_-]{20,60}$", o) else ""

    def read_small_form(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 8192:
            raise UploadError("form too large")
        data = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        return dict((k, v[0]) for k, v in urllib.parse.parse_qs(data, keep_blank_values=True).items())

    def csrf_ok(self, sess, form):
        return sess is not None and same_text(form.get("csrf", ""), sess["csrf"])

    def job_for(self, jid):
        if not JOB_ID.match(jid or ""):
            return None
        with STATE["lock"]:
            return STATE["jobs"].get(jid)

    # ---- GET
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        sess = self.session()
        if path == "/login":
            if sess:
                return self.redirect("/")
            expired = "expired=1" in (urllib.parse.urlsplit(self.path).query or "")
            return self.send(200, login_page("Your login has ended (after %d hours, a server restart or a new team "
                                             "password). Log in and upload again." % SESSION_HOURS if expired else ""))
        if sess is None:
            return self.redirect("/login")
        if path == "/":
            name = urllib.parse.unquote(self.cookies().get("pw_name", ""))[:60]
            return self.send(200, home_page(sess, self.owner(), name))
        if path == "/logs":
            name = urllib.parse.unquote(self.cookies().get("pw_name", ""))[:60]
            return self.send(200, logs_page(sess, self.owner(), name))
        m = re.match(r"^/job/([^/]+)(/file/([^/]+)|/zip)?/?$", path)
        if not m:
            return self.send(404, message_page(sess, "Not found", "There is no such page."))
        job = self.job_for(m.group(1))
        if job is None:
            return self.send(404, message_page(sess, "Not found", "This analysis does not exist or was deleted "
                                                                   "(analyses are kept %s)." % mins(CFG["retention"])))
        d = job_dir(job["id"])
        if m.group(2) is None:
            return self.send(200, job_page(sess, job))
        if m.group(2) == "/zip":
            return self.send_file(os.path.join(d, "report.zip"), "capture_report_%s.zip" % job["id"][:8], sess)
        name = urllib.parse.unquote(m.group(3))
        if not FILE_NAME.match(name):
            return self.send(404, message_page(sess, "Not found", "No such file."))
        if name == "analyzer_output.txt":
            full = os.path.join(d, name)
        else:
            rep = os.path.join(d, "report")
            if not os.path.isdir(rep) or name not in os.listdir(rep):
                return self.send(404, message_page(sess, "Not found", "No such file."))
            full = os.path.join(rep, name)
        return self.send_file(full, name, sess)

    def send_file(self, full, name, sess):
        if not os.path.isfile(full):
            return self.send(404, message_page(sess, "Not found", "No such file."))
        size = os.path.getsize(full)
        ctype = "text/plain; charset=utf-8" if name.endswith(".txt") else (
            "text/csv; charset=utf-8" if name.endswith(".csv") else
            "text/html; charset=utf-8" if name.endswith(".html") else "application/zip")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % name)
        self.security_headers()
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            with open(full, "rb") as fh:
                shutil.copyfileobj(fh, self.wfile, 262144)
        self.close_connection = True

    # ---- POST
    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/login":
            return self.post_login()
        sess = self.session()
        if sess is None:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if path in ("/analyse", "/trace", "/vslogs") and self.owner() and 0 < length <= CFG["max_upload"] + 65536:
                drain(self.rfile, {"left": length})     # a team member whose login ran out: say so, not a reset
                return self.redirect("/login?expired=1")
            return self.redirect("/login")
        if path in ("/analyse", "/trace", "/vslogs"):
            return self.post_upload(sess, {"/trace": "trace", "/vslogs": "vslog"}.get(path, "analyse"))
        try:
            form = self.read_small_form()
        except UploadError:
            return self.send(400, message_page(sess, "Not accepted", "The form was too large."))
        if not self.csrf_ok(sess, form):
            return self.send(403, message_page(sess, "Not accepted", "The page was out of date. Go back, reload "
                                                                     "and try again."))
        if path == "/logout":
            with STATE["lock"]:
                STATE["sessions"].pop(self.cookies().get("pw_session", ""), None)
            return self.redirect("/login", cookies=["pw_session=; Path=/; Max-Age=0; Secure; HttpOnly; "
                                                    "SameSite=Strict"])
        m = re.match(r"^/job/([^/]+)/delete$", path)
        if m:
            job = self.job_for(m.group(1))
            if job is not None:
                delete_job(job["id"], "deleted by %s from %s" % (job.get("name"), self.client()))
            return self.redirect("/")
        return self.send(404, message_page(sess, "Not found", "There is no such page."))

    def post_login(self):
        ip = self.client()
        with STATE["lock"]:
            f = STATE["fails"].setdefault(ip, {"times": [], "locked": 0})
            locked = f["locked"] > now()
        if locked:
            return self.send(429, login_page("Too many wrong passwords from this address. Try again in %s."
                                             % mins(int((f["locked"] - now()) // 60) + 1)))
        try:
            form = self.read_small_form()
        except UploadError:
            return self.send(400, login_page("Not accepted."))
        if not load_password():
            return self.send(503, login_page("No team password is set on the server yet (run with --set-password)."))
        if not check_password(form.get("password", "")):
            time.sleep(1)
            with STATE["lock"]:
                f["times"] = [t for t in f["times"] if now() - t < LOCK_WINDOW] + [now()]
                if len(f["times"]) >= LOCK_FAILS:
                    f["locked"], f["times"] = now() + LOCK_MINUTES * 60, []
                    audit("login locked for %d minutes: %s (%d wrong passwords)" % (LOCK_MINUTES, ip, LOCK_FAILS))
            return self.send(401, login_page("Wrong password."))
        tok = secrets.token_urlsafe(32)
        with STATE["lock"]:
            STATE["fails"].pop(ip, None)
            STATE["sessions"][tok] = {"expires": now() + SESSION_HOURS * 3600, "csrf": secrets.token_urlsafe(24),
                                      "pw": STATE["pw"]["hash"], "ip": ip}
        cookies = ["pw_session=%s; Path=/; Max-Age=%d; Secure; HttpOnly; SameSite=Strict" % (tok, SESSION_HOURS * 3600)]
        if not self.owner():
            cookies.append("pw_owner=%s; Path=/; Max-Age=%d; Secure; HttpOnly; SameSite=Strict"
                           % (secrets.token_urlsafe(24), OWNER_DAYS * 86400))
        audit("login from %s" % ip)
        return self.redirect("/", cookies=cookies)

    def post_upload(self, sess, mode):
        ip = self.client()
        owner = self.owner()
        ctype = self.headers.get("Content-Type", "")
        m = re.search(r'boundary="?([^";]+)"?', ctype)
        try:
            length = int(self.headers.get("Content-Length") or -1)
        except ValueError:
            length = -1
        if not ctype.startswith("multipart/form-data") or not m or length < 0:
            drain(self.rfile, {"left": max(0, length)})
            return self.send(400, message_page(sess, "Not accepted", "Upload the files with the form."))
        if length > CFG["max_upload"] + 65536:
            drain(self.rfile, {"left": length})
            audit("upload refused from %s: %s is over the %s limit" % (ip, human(length), human(CFG["max_upload"])))
            return self.send(413, message_page(sess, "Too large", "The upload is %s; at most %s per analysis."
                                                % (human(length), human(CFG["max_upload"]))))
        if shutil.disk_usage(CFG["data_dir"]).free - length < MIN_FREE_BYTES:
            drain(self.rfile, {"left": length})
            audit("upload refused from %s: not enough free disk for %s" % (ip, human(length)))
            return self.send(507, message_page(sess, "Server disk full", "Not enough free disk space on the server "
                                                                         "for this upload. Try again later or ask "
                                                                         "the server owner."))
        if not owner:
            owner = secrets.token_urlsafe(24)
        jid = secrets.token_urlsafe(18)
        d = job_dir(jid)
        os.makedirs(os.path.join(d, "uploads"), mode=0o700)
        fields, files, state = {}, [], {"csrf": False, "bytes": 0, "left": length}

        def on_field(name, value):
            if name == "csrf":
                state["csrf"] = same_text(value, sess["csrf"])
                if not state["csrf"]:
                    raise UploadError("the page was out of date: reload it and try again")
            else:
                fields[name] = value

        exts = LOG_EXT if mode == "vslog" else ALLOWED_EXT
        roles = tuple(k for k, _, _ in LOG_ROLES) if mode == "vslog" else ("captures", "keys") if mode == "analyse" else (
            "source", "middle1", "middle2", "middle3", "dest", "keys")

        def open_file(field, filename):
            if not state["csrf"]:
                raise UploadError("the page was out of date: reload it and try again")
            if field not in roles or not filename:
                return None
            name = safe_filename(filename)
            if field != "keys" and field not in BUNDLES and not name.lower().endswith(exts):
                raise UploadError("%s is not %s (allowed: %s)" % (
                    name, "an exported log file" if mode == "vslog" else "a capture file", " ".join(exts)))
            if len(files) >= 30:
                raise UploadError("at most 30 files per analysis")
            sub = "%02d_%s" % (len(files) + 1, field)
            stored = sub + "/" + name
            rec = {"role": field, "name": name, "stored": stored, "size": 0}
            files.append(rec)
            os.mkdir(os.path.join(d, "uploads", sub), 0o700)
            fh = open(os.path.join(d, "uploads", sub, name), "wb")
            rec["_fh"] = fh

            class Counting(object):
                def write(self, b):
                    rec["size"] += len(b)
                    state["bytes"] += len(b)
                    if state["bytes"] > CFG["max_upload"]:
                        raise UploadError("the upload is larger than %s" % human(CFG["max_upload"]))
                    fh.write(b)

                def close(self):
                    fh.close()
            return Counting()

        try:
            read_multipart(self.rfile, length, m.group(1).encode("latin-1"), on_field, open_file, state)
            if not state["csrf"]:
                raise UploadError("the page was out of date: reload it and try again")
            name = clean_text(fields.get("name"), 60)
            ticket = clean_text(fields.get("ticket"), 60)
            if not name:
                raise UploadError("enter your name (it goes in the log)")
            try:
                params = {"src": parse_nets_text(fields.get("src", "")), "dst": parse_nets_text(fields.get("dst", "")),
                          "port": parse_ports_text(fields.get("port", "")), "flow": parse_flow_text(fields.get("flow", ""))}
            except ValueError as e:
                raise UploadError("not a valid IP, subnet, port or conversation: %s" % e)
            if mode == "vslog":
                params = log_params(fields, params)
            files[:] = [f for f in files if f["size"] > 0]
            have = set(f["role"] for f in files)
            for f in files:
                if f["role"] == "keys":
                    check_key_file(os.path.join(d, "uploads", f["stored"]))
            if mode == "vslog":
                if not have:
                    raise UploadError("choose at least one file")
                for k, need in (("log_analyzer", True), ("bundle_analyzer", have & set(BUNDLES))):
                    if need and not os.path.isfile(CFG[k]):
                        raise UploadError("%s is not on the server" % os.path.basename(CFG[k]))
            if mode == "analyse" and "captures" not in have:
                raise UploadError("choose at least one capture file")
            if mode == "trace":
                if "source" not in have or "dest" not in have:
                    raise UploadError("a trace needs a source-side and a destination-side capture")
                if not params["dst"]:
                    raise UploadError("a trace needs the destination IP(s)")
        except (UploadError, OSError) as e:
            for f in files:
                try:
                    f.get("_fh") and f["_fh"].close()
                except OSError:
                    pass
            shutil.rmtree(d, ignore_errors=True)
            drain(self.rfile, state)
            audit("upload refused from %s: %s" % (ip, e))
            form = dict(fields, mode=mode)
            return self.send(400, (logs_page if mode == "vslog" else home_page)(sess, owner, fields.get("name", ""), "Not accepted: %s." % e, form))
        keep = set(x["stored"].split("/")[0] for x in files)
        for sub in os.listdir(os.path.join(d, "uploads")):
            if sub not in keep:
                shutil.rmtree(os.path.join(d, "uploads", sub), ignore_errors=True)
        for f in files:
            f.pop("_fh", None)
        job = {"id": jid, "created": now(), "owner": owner, "name": name, "ticket": ticket, "client": ip,
               "mode": mode, "params": params, "files": files, "status": "queued", "message": ""}
        save_job(job)
        with STATE["lock"]:
            STATE["jobs"][jid] = job
        queue_for(job).put(jid)
        audit("job=%s uploaded by name=%r ticket=%r from %s mode=%s filter=%s files=%s" % (
            jid, name, ticket, ip, mode, json.dumps(params), ", ".join("%s(%s)" % (f["name"], human(f["size"]))
                                                                        for f in files)))
        cookies = ["pw_name=%s; Path=/; Max-Age=%d; Secure; HttpOnly; SameSite=Strict"
                   % (urllib.parse.quote(name), OWNER_DAYS * 86400)]
        if owner != self.owner():
            cookies.append("pw_owner=%s; Path=/; Max-Age=%d; Secure; HttpOnly; SameSite=Strict"
                           % (owner, OWNER_DAYS * 86400))
        return self.redirect("/job/%s" % jid, cookies=cookies)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        err = sys.exc_info()[1]
        if not isinstance(err, (ssl.SSLError, ConnectionError, socket.timeout)):
            sys.stderr.write("%s error from %s: %r\n" % (stamp(), client_address[0], err))


# ------------------------------------------------------------------ main
def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Meghdoot web page: packet capture and log analysis (HTTPS, team password).")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--data-dir", default=os.path.join(os.getcwd(), "pcap_web_data"))
    ap.add_argument("--analyzer", default=os.path.join(here, "avi_pcap_analyzer.py"))
    ap.add_argument("--log-analyzer", default=os.path.join(here, "avi_vslog_analyzer.py"))
    ap.add_argument("--bundle-analyzer", default=os.path.join(here, "avi_techsupport_analyzer.py"))
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--set-password", action="store_true")
    ap.add_argument("--retention-minutes", type=int, default=120)
    ap.add_argument("--max-upload-mb", type=int, default=2048)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--job-timeout-minutes", type=int, default=30)
    ap.add_argument("--allow-root", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()

    if hasattr(os, "geteuid") and os.geteuid() == 0 and not args.allow_root:
        sys.exit("Run this as your normal user, not root.")
    if not 1 <= args.retention_minutes <= 7 * 24 * 60:
        sys.exit("--retention-minutes must be between 1 and 10080.")
    if not 1 <= args.max_upload_mb <= 50 * 1024:
        sys.exit("--max-upload-mb must be between 1 and 51200.")
    if not 1 <= args.workers <= 8:
        sys.exit("--workers must be between 1 and 8.")
    if not 1 <= args.job_timeout_minutes <= 24 * 60:
        sys.exit("--job-timeout-minutes must be between 1 and 1440.")
    os.umask(0o077)
    CFG.update({"data_dir": os.path.abspath(args.data_dir), "analyzer": os.path.abspath(args.analyzer),
                "log_analyzer": os.path.abspath(args.log_analyzer),
                "bundle_analyzer": os.path.abspath(args.bundle_analyzer),
                "cert": args.cert, "key": args.key, "retention": args.retention_minutes,
                "max_upload": args.max_upload_mb * 1024 * 1024, "job_timeout": args.job_timeout_minutes})
    os.makedirs(CFG["data_dir"], mode=0o700, exist_ok=True)
    if args.set_password:
        set_password()
        return
    if not os.path.isfile(CFG["analyzer"]):
        sys.exit("avi_pcap_analyzer.py not found at %s (put it next to this file or use --analyzer)." % CFG["analyzer"])
    if not load_password():
        sys.exit("No team password yet. Set it first:  python3 %s --set-password" % os.path.basename(__file__))
    for k in ("log_analyzer", "bundle_analyzer"):
        if not os.path.isfile(CFG[k]):
            print("Note: %s is missing, so the Log Analyzer page is off until it is there." % CFG[k])
    cert, key = ensure_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    try:
        ctx.load_cert_chain(cert, key)
    except (ssl.SSLError, OSError) as e:
        sys.exit("Cannot load the certificate / key: %s" % e)
    load_jobs()
    for _ in range(args.workers):
        threading.Thread(target=worker, daemon=True).start()
    for q in ("logqueue", "bundlequeue"):
        threading.Thread(target=worker, args=(q,), daemon=True).start()
    threading.Thread(target=cleaner, daemon=True).start()
    try:
        srv = Server((args.host, args.port), Handler)
    except OSError as e:
        sys.exit("Cannot listen on port %d: %s" % (args.port, e))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    host = socket.getfqdn() or socket.gethostname()
    audit("server started on port %d (retention %d minutes, max upload %d MB)"
          % (args.port, args.retention_minutes, args.max_upload_mb))
    print("Meghdoot web page: https://%s:%d" % (host, args.port))
    print("Data folder: %s   (uploads deleted after %s; audit.log is kept)"
          % (CFG["data_dir"], mins(args.retention_minutes)))
    print("Stop with Ctrl+C.")
    signal.signal(signal.SIGTERM, on_stop_signal)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        stop_all_jobs()
        audit("server stopped (analyses still waiting or running start again at the next start)")
        print("Stopped.")


if __name__ == "__main__":
    main()
