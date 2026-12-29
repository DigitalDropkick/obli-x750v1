#!/usr/bin/env python3
"""Tests for ddk-lane POST /v1/inbox (tree sorting + INDEX.tsv).

Spawns the lane on a loopback port with a temp inbox and token, then exercises
the endpoint over HTTP. Run: python3 scripts/test-lane-inbox.py
"""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LANE = os.path.join(HERE, "..", "files", "usr", "libexec", "ddk-lane")
TOKEN = "lane-test-token-0123456789"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def post(base, path, body, token=TOKEN):
    request = urllib.request.Request(base + path, data=body, method="POST", headers={
        "X-DDK-Lane-Token": token,
        "Content-Type": "application/octet-stream",
    })
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


def main():
    root = tempfile.mkdtemp(prefix="lane-inbox-test-")
    token_file = os.path.join(root, "token")
    inbox = os.path.join(root, "inbox")
    with open(token_file, "w") as handle:
        handle.write(TOKEN + "\n")
    port = free_port()
    env = dict(os.environ, DDK_LANE_TOKEN_FILE=token_file, DDK_LANE_INBOX=inbox,
               DDK_LANE_BIND="127.0.0.1", DDK_LANE_PORT=str(port))
    proc = subprocess.Popen([sys.executable, LANE], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    base = "http://127.0.0.1:%d" % port
    results = []

    def check(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%s %s%s" % ("PASS" if ok else "FAIL", name, (" — " + detail) if detail and not ok else ""))

    try:
        for _ in range(50):
            try:
                request = urllib.request.Request(base + "/healthz", headers={"X-DDK-Lane-Token": TOKEN})
                with urllib.request.urlopen(request, timeout=2) as response:
                    if response.status == 200:
                        break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("lane did not start")

        body = b"pcap-bytes-" + b"x" * 1000
        digest = hashlib.sha256(body).hexdigest()

        status, payload = post(base, "/v1/inbox?job=job-1798520791-26055&name=wireless.pcap", body, token="wrong")
        check("bad token rejected", status == 401, str(status))

        status, payload = post(base, "/v1/inbox?job=job-1798520791-26055&name=wireless.pcap", body)
        check("no tree stores under job id", status == 200 and payload.get("tree") == "job-1798520791-26055", json.dumps(payload))
        path = os.path.join(inbox, "job-1798520791-26055", "wireless.pcap")
        check("no tree file written", os.path.isfile(path) and open(path, "rb").read() == body)
        check("sha256 returned matches", payload.get("sha256") == digest)

        tree = "phone/78-20-51-30-bd-f6__apple/2026-12-29-0418-handshake-lft1"
        status, payload = post(base, "/v1/inbox?job=job-1798520791-26055&name=handshake.txt&tree=" + tree, b"verdict")
        check("tree accepted", status == 200 and payload.get("tree") == tree, json.dumps(payload))
        tree_path = os.path.join(inbox, *tree.split("/"), "handshake.txt")
        check("tree file written", os.path.isfile(tree_path) and open(tree_path, "rb").read() == b"verdict")
        check("tree path in reply", payload.get("path") == tree_path, str(payload.get("path")))

        for bad in ("../etc", "a/../../b", "bad space/x", "x" * 70, "a/b/c/d/e/f"):
            status, payload = post(base, "/v1/inbox?job=job-1798520791-26055&name=x.bin&tree=" + urllib.request.quote(bad), b"z")
            check("bad tree rejected: %s" % bad[:24], status == 400, str(status))

        status, payload = post(base, "/v1/inbox?job=job-1798520791-26055&name=..evil", b"z")
        check("bad name rejected", status == 400, str(status))
        status, payload = post(base, "/v1/inbox?job=notajob&name=x.bin", b"z")
        check("bad job rejected", status == 400, str(status))
        status, payload = post(base, "/v1/inbox?job=job-1798520791-26055&name=empty.bin", b"")
        check("empty body rejected", status == 400, str(status))

        index = os.path.join(inbox, "INDEX.tsv")
        lines = open(index).read().splitlines() if os.path.isfile(index) else []
        check("index header written once", lines[:1] == ["stored_utc\tpath\tbytes\tsha256\tjob"], str(lines[:1]))
        check("index has both entries", len(lines) == 3, "%d lines" % len(lines))
        check("index entry carries tree path and digest",
              any(l.split("\t")[1] == tree + "/handshake.txt" and l.split("\t")[3] == hashlib.sha256(b"verdict").hexdigest() for l in lines[1:]),
              str(lines))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(root, ignore_errors=True)

    failed = [name for name, ok, _ in results if not ok]
    print("%d/%d passed" % (len(results) - len(failed), len(results)))
    if failed:
        print("FAILED: " + ", ".join(failed))
        sys.exit(1)


if __name__ == "__main__":
    main()
