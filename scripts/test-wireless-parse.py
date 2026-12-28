#!/usr/bin/env python3
"""Synthetic-PCAP checks for ddk_wireless.py, ddk-live-reader, ddk-ie-parse.

Builds a small radiotap+802.11 capture in a temp dir, then asserts:
  - beacon/probe/assoc/EAPOL/DHCP/DNS/encrypted parsing
  - pair_ok() accepts M1+M2 (same replay) and M2+M3, rejects M1 alone
  - ddk-live-reader writes text lines and live.json
  - ddk-ie-parse aps / clients output
Run: python3 scripts/test-wireless-parse.py
"""
import json
import os
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = os.path.join(ROOT, "files", "usr", "libexec")
sys.path.insert(0, LIB)
import ddk_wireless as W  # noqa: E402

AP = bytes.fromhex("3894edeb5982")
CL = bytes.fromhex("f09e4a112233")
BC = b"\xff" * 6


def rt(sig=-42, freq=5745):
    # present: flags(1) rate(2) channel(3) antsignal(5)
    body = bytes([0x00])  # flags
    body += bytes([0x02])  # rate 1M
    body += struct.pack("<HH", freq, 0)  # channel freq, flags
    body += struct.pack("<b", sig)
    body += b"\x00"  # pad to even
    hdr = struct.pack("<BBHI", 0, 0, 8 + len(body), 0x0000002e)
    return hdr + body


def ie(eid, val):
    return bytes([eid, len(val)]) + val


def rsn(akm=2, mfpc=False, mfpr=False):
    body = struct.pack("<H", 1) + b"\x00\x0f\xac\x04"
    body += struct.pack("<H", 1) + b"\x00\x0f\xac\x04"
    body += struct.pack("<H", 1) + b"\x00\x0f\xac" + bytes([akm])
    caps = (0x0040 if mfpc else 0) | (0x0080 if mfpr else 0)
    body += struct.pack("<H", caps)
    return body


def mgmt(subtype, addr1, addr2, addr3, body):
    fc = struct.pack("<H", (subtype << 4) | 0x0000)
    return fc + b"\x00\x00" + addr1 + addr2 + addr3 + b"\x00\x00" + body


def beacon(ssid="LFT1", ch=153, akm=2, mfpc=False, mfpr=False, wps=None):
    ies = ie(0, ssid.encode()) + ie(1, b"\x82\x84") + ie(3, bytes([ch]))
    ies += ie(48, rsn(akm, mfpc, mfpr))
    if wps:
        man, model = wps[0].encode(), wps[1].encode()
        attrs = struct.pack(">HH", 0x1021, len(man)) + man
        attrs += struct.pack(">HH", 0x1023, len(model)) + model
        ies += ie(221, b"\x00\x50\xf2\x04" + attrs)
    hdr = b"\x00\x00\x00\x00\x00\x00\x00\x00" + struct.pack("<H", 0x0411) + b"\x00\x00"
    return rt() + mgmt(8, BC, AP, AP, hdr + ies)


def probe_req(ssid="HomeNet", src=CL):
    return rt(-68) + mgmt(4, BC, src, BC, ie(0, ssid.encode()) + ie(1, b"\x82\x84"))


def assoc_req(src=CL):
    body = struct.pack("<HH", 0x0411, 10) + ie(0, b"LFT1") + ie(48, rsn())
    return rt(-50) + mgmt(0, AP, src, AP, body)


def data_frame(direction, payload, src=CL, dst=AP, protected=False, ethertype=0x888E):
    """direction 'to' = client->AP (ToDS), 'from' = AP->client (FromDS)."""
    fc = 0x0008 | (0x0100 if direction == "to" else 0x0200)
    if protected:
        fc |= 0x4000
    if direction == "to":
        a1, a2, a3 = dst, src, dst
    else:
        a1, a2, a3 = dst, src, src
    hdr = struct.pack("<H", fc) + b"\x00\x00" + a1 + a2 + a3 + b"\x00\x00"
    return rt(-45) + hdr + b"\xaa\xaa\x03\x00\x00\x00" + struct.pack(">H", ethertype) + payload


def eapol(msg, replay=1, nonce=b"\x11" * 32, pmkid=False):
    keyinfo = {"M1": 0x0080, "M2": 0x0100, "M3": 0x0180 | 0x0040, "M4": 0x0300}[msg]
    body = struct.pack(">BBH", 2, 3, 95) + bytes([2]) + struct.pack(">H", keyinfo)
    body += struct.pack(">H", 16) + struct.pack(">Q", replay) + nonce
    body += b"\x00" * 16 + b"\x00" * 8 + b"\x00" * 8 + b"\x00" * 16
    kd = b""
    if pmkid:
        kd = ie(0xdd, b"\x00\x0f\xac\x04" + b"\xab" * 16)
    body += struct.pack(">H", len(kd)) + kd
    return body


def udp_payload(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def ipv4(proto, payload, src=b"\x0a\x00\x00\x02", dst=b"\x0a\x00\x00\x01"):
    total = 20 + len(payload)
    hdr = struct.pack(">BBHHHBBH", 0x45, 0, total, 0, 0, 64, proto, 0) + src + dst
    return hdr + payload


def dhcp_req(host="Addams-iPhone"):
    pkt = b"\x01\x01\x06\x00" + b"\x00" * 24
    pkt += b"\x00" * 16 + b"\x00" * 64 + b"\x00" * 128
    pkt += b"\x63\x82\x53\x63"
    pkt += bytes([53, 1, 3]) + bytes([12, len(host)]) + host.encode() + bytes([255])
    return pkt


def dns_query(name="example.com"):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)


def write_pcap(path, packets):
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))
        for i, pkt in enumerate(packets):
            handle.write(struct.pack("<IIII", 1700000000 + i, 0, len(pkt), len(pkt)))
            handle.write(pkt)


def write_pcapng(path, packets):
    def block(btype, body):
        body += b"\x00" * ((4 - len(body) % 4) % 4)
        total = 12 + len(body)
        return struct.pack("<II", btype, total) + body + struct.pack("<I", total)

    with open(path, "wb") as handle:
        handle.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        handle.write(block(0x00000001, struct.pack("<HHI", 127, 0, 65535)))
        for i, pkt in enumerate(packets):
            ts = 1700000000 + i
            handle.write(block(0x00000006, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF,
                                                        len(pkt), len(pkt)) + pkt))


def main():
    tmp = tempfile.mkdtemp(prefix="ddk-wparse-")
    pcap = os.path.join(tmp, "t.pcap")
    pkts = [
        beacon(wps=("Ubiquiti", "UAP-AC-Pro")),
        probe_req(),
        assoc_req(),
        data_frame("to", eapol("M1", replay=1, nonce=b"\x11" * 32)),
        data_frame("from", eapol("M2", replay=1, nonce=b"\x22" * 32)),
        data_frame("to", ipv4(17, udp_payload(68, 67, dhcp_req())), ethertype=0x0800),
        data_frame("to", ipv4(17, udp_payload(5353, 53, dns_query())), ethertype=0x0800),
        data_frame("from", b"\xde\xad\xbe\xef" * 10, protected=True),
    ]
    write_pcap(pcap, pkts)

    reader = W.PcapReader(pcap)
    frames = reader.read()
    assert len(frames) == len(pkts), len(frames)
    b = frames[0]
    assert b["ssid"] == "LFT1" and b["channel"] == 153, b
    assert b["security"]["label"] == "WPA2-PSK", b["security"]
    assert b["wps"] == ("Ubiquiti", "UAP-AC-Pro"), b["wps"]
    assert frames[1]["ssid"] == "HomeNet" and frames[1]["signal"] == -68
    assert frames[2]["ssid"] == "LFT1"
    m1 = frames[3]["eapol"]
    m2 = frames[4]["eapol"]
    assert m1["msg"] == "M1" and m2["msg"] == "M2", (m1["msg"], m2["msg"])
    assert frames[5]["dhcp_host"] == "Addams-iPhone", frames[5].get("dhcp_host")
    assert frames[6]["dns_query"] == "example.com", frames[6].get("dns_query")
    assert frames[7]["protected"] is True

    # pcapng: same frames through SHB/IDB/EPB, plus a truncated tail block
    ng = os.path.join(tmp, "t.pcapng")
    write_pcapng(ng, pkts)
    with open(ng, "ab") as handle:
        handle.write(struct.pack("<II", 0x00000006, 999))
    nreader = W.PcapReader(ng)
    nframes = nreader.read()
    assert nreader.pcapng and not nreader.unsupported, (nreader.pcapng, nreader.unsupported)
    assert nreader.linktype == 127, nreader.linktype
    assert len(nframes) == len(pkts), len(nframes)
    assert nframes[0]["ssid"] == "LFT1" and nframes[3]["eapol"]["msg"] == "M1"
    assert nreader.read() == []

    # pair rules
    base = {"client": "f0:9e:4a:11:22:33", "nonce": b"\x01" * 32}
    ok = dict(base, msg="M1", replay=(1).to_bytes(8, "big"))
    ok2 = dict(base, msg="M2", replay=(1).to_bytes(8, "big"))
    bad2 = dict(base, msg="M2", replay=(2).to_bytes(8, "big"))
    zero = dict(base, msg="M2", replay=(1).to_bytes(8, "big"), nonce=b"\x00" * 32)
    m3 = dict(base, msg="M3", replay=(2).to_bytes(8, "big"))
    assert W.pair_ok([ok, ok2]) == "M1+M2"
    assert W.pair_ok([ok, bad2]) is None
    assert W.pair_ok([ok, zero]) is None
    assert W.pair_ok([ok]) is None
    assert W.pair_ok([ok2, m3]) == "M2+M3"

    # pmf detection
    pmf = W.parse_frame(beacon(mfpc=True, mfpr=True))
    assert pmf["security"]["mfpr"] and pmf["security"]["mfpc"]
    sae = W.parse_frame(beacon(akm=8))
    assert sae["security"]["label"] == "WPA3-SAE", sae["security"]

    # live reader: run one tick over the file
    txt = os.path.join(tmp, "live.txt")
    js = os.path.join(tmp, "live.json")
    proc = subprocess.Popen(["python3", os.path.join(LIB, "ddk-live-reader"),
                             pcap, txt, js, "0.3"])
    time.sleep(1.5)
    proc.terminate()
    proc.wait(timeout=5)
    lines = open(txt).read()
    state = json.load(open(js))
    for want in ("probe  f0:9e:4a", "beacon LFT1", "ch153", "assoc  f0:9e:4a -> LFT1",
                 "eapol  M1", "host \"Addams-iPhone\"", "query example.com",
                 "frames (text not readable)"):
        assert want in lines, (want, lines)
    assert state["frames"] == len(pkts), state["frames"]
    assert state["eapol"] == 2 and state["cursor"] == os.path.getsize(txt), state

    # ie-parse
    out = subprocess.run(["python3", os.path.join(LIB, "ddk-ie-parse"), "aps", pcap],
                         stdout=subprocess.PIPE, check=True).stdout.decode()
    assert "38:94:ed:eb:59:82\t153\tLFT1\t-42\tWPA2-PSK\tUAP-AC-Pro" in out, out
    out = subprocess.run(["python3", os.path.join(LIB, "ddk-ie-parse"), "clients", pcap,
                          "38:94:ed:eb:59:82"], stdout=subprocess.PIPE, check=True).stdout.decode()
    assert "f0:9e:4a:11:22:33" in out, out
    print("OK: parse, pair rules, live reader, ie-parse (%d packets)" % len(pkts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
