#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
meghdoot.py - runs Meghdoot (packet captures and logs) from ONE ENCRYPTED FILE
-------------------------------------------------------------------------------
meghdoot.enc holds the three analyzers and the web page, encrypted with a passphrase
that only you know. It is decrypted in memory only: the readable script is never
written to disk while it runs. If anyone changes a single byte of meghdoot.enc,
it refuses to start.

FIRST TIME (as your own Linux user, in a folder of your own)
  python3 meghdoot.py build
  It takes avi_pcap_analyzer.py, avi_pcap_web.py, avi_vslog_analyzer.py and
  avi_techsupport_analyzer.py from this folder (or from: build FOLDER). A
  meghdoot.enc that is already there is kept as meghdoot.enc.old.
  Then move the four .py files off this server: keep them somewhere safe.
EVERY DAY
  python3 meghdoot.py start            start the web page (asks the passphrase)
  python3 meghdoot.py stop | status    no passphrase needed
  python3 meghdoot.py analyze <files and options>      command-line analysis
  python3 meghdoot.py team-password    change the web page's team password
OWNER ONLY
  python3 meghdoot.py unlock FOLDER    write the readable scripts back out
  python3 meghdoot.py passphrase       change the passphrase

The passphrase cannot be recovered. After a server restart, only you can start
the web page again.

WHAT THIS DOES NOT STOP: someone with root on this server can read any program's
memory or record what you type. Ask for a server where only trusted people have
root if that matters. This launcher file itself is not secret; compare its
sha256sum with your own note before typing the passphrase.

Python 3.6 or later, standard library, and the openssl command.
"""
import ctypes
import getpass
import hashlib
import hmac
import json
import os
import resource
import signal
import stat
import subprocess
import sys
import time

MAGIC = b"MEGHDOOT-ENC-1\n"
HERE = os.path.dirname(os.path.realpath(__file__))
ENC = os.path.join(HERE, "meghdoot.enc")
PID = os.path.join(HERE, "meghdoot.pid")
LOG = os.path.join(HERE, "meghdoot.log")
# name in the encrypted file, script, text that must be in it
PARTS = (("analyzer", "avi_pcap_analyzer.py", "MEGHDOOT PACKET"), ("web", "avi_pcap_web.py", "LOG_SOURCES"),
         ("vslog", "avi_vslog_analyzer.py", "MEGHDOOT VS LOG"), ("techsupport", "avi_techsupport_analyzer.py", "MEGHDOOT TECH"))
SAFE_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
SCRYPT = {"n": 2 ** 16, "r": 8, "p": 1}
MIN_LEN = 14


def protect_process():
    """No core dumps, and other processes of the same user cannot read this one's memory."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0)          # PR_SET_DUMPABLE = 0
    except (OSError, AttributeError):
        pass


# ------------------------------------------------------------------ files nobody else can change
def check_places(paths):
    """Refuse to ask for the passphrase when someone else could have changed these files."""
    me, bad = os.geteuid(), []
    todo = []
    for p in paths:
        p = os.path.realpath(p)
        while True:
            if p not in todo:
                todo.append(p)
            up = os.path.dirname(p)
            if up == p:
                break
            p = up
    for p in todo:
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_uid not in (0, me):
            bad.append("%s belongs to another user" % p)
        elif st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            bad.append("%s can be changed by other users.  Fix: chmod go-w '%s'" % (p, p))
    if bad:
        sys.exit("STOPPED: other people on this server could change the launcher or the encrypted file:\n  " +
                 "\n  ".join(bad) + "\nPut them in a folder of your own (not /tmp), for example ~/meghdoot.")


# ------------------------------------------------------------------ encryption
def keys(passphrase, salt):
    k = hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, dklen=64, maxmem=256 * 1024 * 1024, **SCRYPT)
    return k[:32].hex().encode("ascii"), k[32:]


def openssl(args, key, data):
    """AES-256 by openssl. The key goes through a pipe: never on the command line or on disk."""
    rfd, wfd = os.pipe()
    try:
        os.write(wfd, key + b"\n")
        os.close(wfd)
        wfd = None
        p = subprocess.Popen(["openssl", "enc", "-aes-256-ctr", "-pbkdf2", "-iter", "10000", "-md", "sha256",
                              "-pass", "fd:%d" % rfd] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, pass_fds=(rfd,), env={"PATH": SAFE_PATH})
        out, err = p.communicate(data)
    except OSError as e:
        sys.exit("The openssl command is needed: %s" % e)
    finally:
        os.close(rfd)
        if wfd is not None:
            os.close(wfd)
    if p.returncode != 0:
        sys.exit("openssl failed: %s" % err.decode("utf-8", "replace").strip()[:300])
    return out


def seal(files, passphrase):
    salt = os.urandom(32)
    enc_key, mac_key = keys(passphrase, salt)
    body = MAGIC + salt + openssl(["-e", "-salt"], enc_key, json.dumps(files).encode("utf-8"))
    tmp = ENC + ".tmp"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
        fh.write(body + hmac.new(mac_key, body, hashlib.sha256).digest())
    os.replace(tmp, ENC)


def unseal(passphrase):
    try:
        with open(ENC, "rb") as fh:
            data = fh.read()
    except OSError:
        sys.exit("meghdoot.enc is not here. Create it first:  python3 meghdoot.py build")
    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + 64:
        sys.exit("STOPPED: meghdoot.enc is damaged or is not a Meghdoot file.")
    body, tag = data[:-32], data[-32:]
    enc_key, mac_key = keys(passphrase, body[len(MAGIC):len(MAGIC) + 32])
    if not hmac.compare_digest(tag, hmac.new(mac_key, body, hashlib.sha256).digest()):
        time.sleep(2)
        sys.exit("STOPPED: wrong passphrase, or meghdoot.enc was changed by someone. Nothing was run.")
    return json.loads(openssl(["-d"], enc_key, body[len(MAGIC) + 32:]).decode("utf-8"))


def ask(prompt="Meghdoot passphrase: "):
    if not sys.stdin.isatty():
        sys.exit("Run this in a terminal: it asks for the passphrase. Never put it in a file or on the command line.")
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nStopped.")


def ask_new():
    print("Choose a passphrase of at least %d characters. Only you should know it. It cannot be recovered." % MIN_LEN)
    while True:
        a = ask("New passphrase: ")
        if len(a) < MIN_LEN:
            print("Too short (at least %d characters)." % MIN_LEN)
        elif a != ask("Same again: "):
            print("The two did not match.")
        else:
            return a


def open_box():
    check_places([__file__, ENC])
    return unseal(ask())


# ------------------------------------------------------------------ commands
def run_module(source, name, argv, extra=None):
    sys.argv = [name] + argv
    scope = {"__name__": "__main__", "__file__": os.path.join(HERE, name), "__builtins__": __builtins__}
    scope.update(extra or {})
    exec(compile(source, name, "exec"), scope)


def cmd_build(args):
    if len(args) > 1:
        sys.exit("Use:  python3 meghdoot.py build          (the four scripts are in this folder)\n"
                 "or:   python3 meghdoot.py build FOLDER   (they are in FOLDER)")
    folder = os.path.realpath(args[0]) if args else HERE
    check_places([__file__])
    files, paths = {}, []
    for key, name, text in PARTS:
        path = os.path.join(folder, name)
        try:
            with open(path, encoding="utf-8") as fh:
                files[key] = fh.read()
            compile(files[key], name, "exec")
        except (OSError, SyntaxError, ValueError) as e:
            sys.exit("Cannot use %s: %s" % (path, e))
        if text not in files[key].upper():
            sys.exit("%s is an older version or not the right file. Nothing was changed." % path)
        paths.append(path)
    p = ask_new()
    if os.path.exists(ENC):
        os.replace(ENC, ENC + ".old")
        print("The previous version is kept as meghdoot.enc.old.")
    seal(files, p)
    if unseal(p) != files:
        sys.exit("The check of meghdoot.enc failed; do not delete the original files.")
    print("\nCreated and checked: %s" % ENC)
    print("Now copy these four files to a safe place that is NOT this server, then delete them here:")
    for path in paths:
        print("  shred -u '%s'" % os.path.abspath(path))
    print("Next:  python3 meghdoot.py %s" % ("stop   and then   python3 meghdoot.py start" if running() else "start"))


def running():
    try:
        with open(PID) as fh:
            pid = int(fh.read().strip())
        with open("/proc/%d/cmdline" % pid, "rb") as fh:
            return pid if b"meghdoot.py" in fh.read() else None
    except (OSError, ValueError):
        return None


def sources(box):
    """What the web page needs to run the analyzers from memory."""
    out = {"ANALYZER_SOURCE": box["analyzer"]}
    if "vslog" in box and "techsupport" in box:
        out["LOG_SOURCES"] = {"vslog": box["vslog"], "techsupport": box["techsupport"]}
    return out


def web_args(args):
    return args if any(a.startswith("--data-dir") for a in args) else ["--data-dir", os.path.join(HERE, "pcap_web_data")] + args


def cmd_start(args):
    if running():
        sys.exit("Already running (process %d). Use stop first." % running())
    box = open_box()
    sys.stdout.flush()
    pid = os.fork()
    if pid:
        for _ in range(40):
            time.sleep(0.25)
            done, _st = os.waitpid(pid, os.WNOHANG)
            text = tail()
            if done:
                sys.exit("The web page did not start:\n" + text)
            if "web page: https" in text:
                break
        print(text)
        print("Running in the background (process %d). Stop it with:  python3 meghdoot.py stop" % pid)
        return
    os.setsid()
    protect_process()
    os.umask(0o077)
    fd = os.open(LOG, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.dup2(fd, 1)
    os.dup2(fd, 2)
    sys.stdout = os.fdopen(1, "w", buffering=1)
    sys.stderr = os.fdopen(2, "w", buffering=1)
    with open(PID, "w") as fh:
        fh.write("%d\n" % os.getpid())
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    code = 0
    try:
        run_module(box["web"], "avi_pcap_web.py", web_args(args), sources(box))
    except SystemExit as e:
        if e.code not in (None, 0):
            print(e.code)
            code = 1
    finally:
        try:
            os.unlink(PID)
        except OSError:
            pass
        sys.stdout.flush()
        os._exit(code)


def tail():
    try:
        with open(LOG, encoding="utf-8", errors="replace") as fh:
            return "".join(fh.readlines()[-8:]).rstrip()
    except OSError:
        return ""


def cmd_stop(_args):
    pid = running()
    if not pid:
        print("Not running.")
        return
    os.kill(pid, signal.SIGTERM)
    for _ in range(40):
        time.sleep(0.25)
        if not running():
            print("Stopped.")
            return
    print("Still stopping (process %d)." % pid)


def cmd_status(_args):
    pid = running()
    print("Running (process %d)." % pid if pid else "Not running.")
    if pid:
        print(tail())


def cmd_analyze(args):
    run_module(open_box()["analyzer"], "avi_pcap_analyzer.py", args)


def cmd_team(args):
    box = open_box()
    os.umask(0o077)
    run_module(box["web"], "avi_pcap_web.py", web_args(args) + ["--set-password"], sources(box))


def cmd_unlock(args):
    if len(args) != 1:
        sys.exit("Use:  python3 meghdoot.py unlock FOLDER")
    box = open_box()
    os.makedirs(args[0], mode=0o700, exist_ok=True)
    for key, name, _ in PARTS:
        if key not in box:
            continue
        path = os.path.join(args[0], name)
        if os.path.exists(path):
            sys.exit("%s already exists: not overwritten." % path)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
            fh.write(box[key])
        print("Written: %s" % path)
    print("These are readable now. Remove them with shred -u when finished.")


def cmd_passphrase(_args):
    box = open_box()
    seal(box, ask_new())
    print("Passphrase changed.")


def main():
    cmds = {"build": cmd_build, "start": cmd_start, "stop": cmd_stop, "status": cmd_status, "analyze": cmd_analyze,
            "team-password": cmd_team, "unlock": cmd_unlock, "passphrase": cmd_passphrase}
    if len(sys.argv) < 2 or sys.argv[1] not in cmds:
        print(__doc__.strip())
        sys.exit(0 if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "help") else 2)
    if not hasattr(hashlib, "scrypt"):
        sys.exit("This Python has no scrypt support (it needs OpenSSL 1.1 or later).")
    protect_process()
    cmds[sys.argv[1]](sys.argv[2:])


if __name__ == "__main__":
    main()
