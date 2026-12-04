#!/usr/bin/env python3
"""Summarize s_server -trace logs: per connection, what the client offered and any fatal alert.

usage: client-hello.py [port-prefix ...]
Restart the servers (run-servers.sh restart) before each client run to get fresh logs.
"""
import glob
import os
import re
import sys

LOGS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
PQ_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024"}


def items(lines, start):
    """Item names listed under the extension header at lines[start]."""
    out = []
    for l in lines[start + 1:]:
        if not re.match(r"\s{10,}\S", l) or "extension_type=" in l:
            break
        out.append(re.sub(r"\s+\(.*\)$", "", l.strip()))
    return out


def connections(lines):
    """Split into connections: each starts at the record header preceding a ClientHello."""
    starts = []
    for i, l in enumerate(lines):
        if re.search(r"^\s+ClientHello, Length=", l):
            j = i
            while j > 0 and not lines[j].startswith(("Received", "Sent")):
                j -= 1
            starts.append(j)
    return [lines[s:e] for s, e in zip(starts, starts[1:] + [len(lines)])]


def fatal_alerts(conn):
    """(direction, description) for each fatal alert; direction from the enclosing record header."""
    out, direction = [], "?"
    for l in conn:
        if l.startswith("Sent"):
            direction = "server->client"
        elif l.startswith("Received"):
            direction = "client->server"
        m = re.search(r"Level=fatal\(2\), description=([\w ]+)\(", l)
        if m:
            out.append(f"{direction}:{m.group(1).strip()}")
    return out


def summarize(path):
    lines = open(path, errors="replace").read().replace("\r", "").splitlines()
    conns = connections(lines)
    print(f"=== {os.path.basename(path)[:-4]}  connections={len(conns)}")
    for n, c in enumerate(conns, 1):
        ext = {}
        for i, l in enumerate(c):
            m = re.search(r"extension_type=(\w+)\(\d+\)", l)
            if m and m.group(1) not in ext:  # first occurrence = ClientHello (ServerHello comes later)
                ext[m.group(1)] = items(c, i)
        groups, sigalgs = ext.get("supported_groups", []), ext.get("signature_algorithms", [])
        alerts = fatal_alerts(c)
        print(f"  [{n}] fatal_alerts={alerts or 'none'}")
        print(f"      versions : {', '.join(ext.get('supported_versions', [])) or '-'}")
        print(f"      groups   : {', '.join(groups) or '-'}")
        print(f"      sigalgs  : {', '.join(sigalgs) or '-'}")
        print(f"      PQ groups offered: {[g for g in groups if g in PQ_GROUPS] or 'none'}"
              f"   ML-DSA offered: {[s for s in sigalgs if s.startswith('mldsa')] or 'none'}")


def main():
    for p in sys.argv[1:] or [""]:
        for f in sorted(glob.glob(os.path.join(LOGS, f"{p}*.log"))):
            summarize(f)


if __name__ == "__main__":
    main()
