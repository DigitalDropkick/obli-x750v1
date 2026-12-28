#!/usr/bin/env python3
"""Shared 802.11 / RadioTap parsing for the field-console capture helpers.

Used by ddk-live-reader, ddk-ie-parse and ddk-handshake-capture. No third-party
packages: python3 stdlib only, because the router has no pip.
"""
import struct

# Radiotap field table: index -> (size, alignment) in bytes.
_RT = [
    (8, 8), (1, 1), (1, 1), (4, 2), (2, 2), (1, 1), (1, 1), (2, 2), (2, 2),
    (2, 2), (1, 1), (1, 1), (1, 1), (1, 1), (2, 2), (2, 2), (1, 1), (1, 1),
    (8, 4), (3, 1), (8, 4), (12, 2), (12, 8), (12, 2), (12, 2), (6, 2),
    (1, 1), (4, 2),
]

BCAST = b"\xff\xff\xff\xff\xff\xff"
ZERO = b"\x00\x00\x00\x00\x00\x00"


def mac(b):
    return ":".join("%02x" % x for x in b)


def short_mac(b):
    return "%02x:%02x:%02x" % (b[0], b[1], b[2])


def radiotap(buf):
    """Return {len, signal, freq} for a radiotap-prefixed packet, else None."""
    if len(buf) < 8 or buf[0] != 0:
        return None
    it_len = struct.unpack_from("<H", buf, 2)[0]
    if it_len < 8 or it_len > len(buf):
        return None
    off = 4
    words = []
    while True:
        if off + 4 > it_len:
            break
        word = struct.unpack_from("<I", buf, off)[0]
        words.append(word)
        off += 4
        if not (word & 0x80000000):
            break
    signal = None
    freq = None
    for wi, word in enumerate(words):
        for bit in range(31):
            if not (word >> bit) & 1:
                continue
            idx = wi * 32 + bit
            if idx >= len(_RT):
                break
            size, align = _RT[idx]
            off = (off + align - 1) & ~(align - 1)
            if off + size > it_len:
                break
            if idx == 3:
                freq = struct.unpack_from("<H", buf, off)[0]
            elif idx == 5:
                signal = struct.unpack_from("<b", buf, off)[0]
            off += size
    return {"len": it_len, "signal": signal, "freq": freq}


def parse_ies(data):
    """Parse a tag-length-value IE sequence into {eid: [value, ...]}."""
    ies = {}
    i = 0
    n = len(data)
    while i + 2 <= n:
        eid = data[i]
        elen = data[i + 1]
        val = data[i + 2:i + 2 + elen]
        if len(val) < elen:
            break
        ies.setdefault(eid, []).append(val)
        i += 2 + elen
    return ies


def _rsn_body(body):
    """Parse an RSN/WPA IE body: returns (akms, mfpc, mfpr)."""
    akms = []
    mfpc = False
    mfpr = False
    try:
        off = 2  # version
        off += 4  # group cipher
        pc = struct.unpack_from("<H", body, off)[0]
        off += 2 + 4 * pc
        ac = struct.unpack_from("<H", body, off)[0]
        off += 2
        for _ in range(ac):
            suite = body[off:off + 4]
            if len(suite) == 4 and suite[:3] == b"\x00\x0f\xac":
                akms.append(suite[3])
            off += 4
        if off + 2 <= len(body):
            caps = struct.unpack_from("<H", body, off)[0]
            mfpc = bool(caps & 0x0040)
            mfpr = bool(caps & 0x0080)
    except (struct.error, IndexError):
        pass
    return akms, mfpc, mfpr


def security(ies, privacy=False):
    """Derive a security label from beacon/probe-response IEs.

    Returns {label, mfpc, mfpr, akm}. Only what the beacon says; nothing guessed.
    """
    rsn = ies.get(48)
    wpa = None
    for v in ies.get(221, []):
        if len(v) >= 4 and v[:4] == b"\x00\x50\xf2\x01":
            wpa = v[4:]
            break
    akm = []
    mfpc = False
    mfpr = False
    if rsn:
        akm, mfpc, mfpr = _rsn_body(rsn[0])
    wpa_akm = []
    if wpa:
        wpa_akm, _, _ = _rsn_body(wpa)
    sae = any(a in (8, 9) for a in akm)
    psk = any(a in (2, 4, 6) for a in akm)
    ent = any(a in (1, 3, 5) for a in akm)
    if sae and psk:
        label = "WPA2/WPA3"
    elif sae:
        label = "WPA3-SAE"
    elif psk and ent:
        label = "WPA2-PSK/Enterprise"
    elif psk:
        label = "WPA2-PSK"
    elif ent:
        label = "WPA2-Enterprise"
    elif rsn:
        label = "WPA2"
    elif wpa:
        label = "WPA-PSK" if any(a in (2, 4) for a in wpa_akm) else "WPA"
    elif privacy:
        label = "WEP"
    else:
        label = "Open"
    return {"label": label, "mfpc": mfpc, "mfpr": mfpr, "akm": akm}


def wps_model(ies):
    """Return (manufacturer, model) from a WPS vendor IE, or (None, None)."""
    for v in ies.get(221, []):
        if len(v) >= 4 and v[:4] == b"\x00\x50\xf2\x04":
            body = v[4:]
            attrs = {}
            i = 0
            while i + 4 <= len(body):
                atype, alen = struct.unpack_from(">HH", body, i)
                val = body[i + 4:i + 4 + alen]
                if len(val) < alen:
                    break
                attrs[atype] = val
                i += 4 + alen
            man = attrs.get(0x1021)
            model = attrs.get(0x1023)
            return (
                man.decode("utf-8", "replace") if man else None,
                model.decode("utf-8", "replace") if model else None,
            )
    return None, None


def eapol_info(payload):
    """Classify an EAPOL-Key frame. payload starts at the EAPOL version byte."""
    if len(payload) < 99 or payload[1] != 3 or payload[4] != 2:
        return None
    keyinfo = struct.unpack_from(">H", payload, 5)[0]
    replay = payload[9:17]
    nonce = payload[17:49]
    klen = struct.unpack_from(">H", payload, 97)[0]
    keydata = payload[99:99 + klen]
    ack = bool(keyinfo & 0x0080)
    mic = bool(keyinfo & 0x0100)
    install = bool(keyinfo & 0x0040)
    secure = bool(keyinfo & 0x0200)
    if ack and not mic and not install and not secure:
        msg = "M1"
    elif not ack and mic and not secure and not install:
        msg = "M2"
    elif ack and mic and install:
        msg = "M3"
    elif not ack and mic and secure and not install:
        msg = "M4"
    else:
        msg = "M?"
    pmkid = None
    i = 0
    while i + 2 <= len(keydata):
        t = keydata[i]
        l = keydata[i + 1]
        v = keydata[i + 2:i + 2 + l]
        if t == 0xdd and len(v) >= 20 and v[:4] == b"\x00\x0f\xac\x04":
            pmkid = v[4:20].hex()
            break
        i += 2 + l
    if pmkid is None and msg == "M1" and klen == 16:
        pmkid = keydata.hex()
    return {
        "msg": msg,
        "replay": replay,
        "nonce": nonce,
        "pmkid": pmkid,
        "ack": ack,
        "mic": mic,
        "install": install,
        "secure": secure,
    }


def _ipv4_udp(frame, start):
    """Return (src_port, dst_port, payload) for an IPv4 UDP packet, else None."""
    if len(frame) < start + 20 or frame[start] >> 4 != 4:
        return None
    ihl = (frame[start] & 0x0f) * 4
    if ihl < 20 or frame[start + 9] != 17:
        return None
    udp = start + ihl
    if len(frame) < udp + 8:
        return None
    sport, dport, ulen = struct.unpack_from(">HHH", frame, udp)
    return sport, dport, frame[udp + 8:udp + max(8, ulen)]


def dhcp_hostname(payload):
    """Return the hostname (option 12) from a DHCP request/ack, else None."""
    if len(payload) < 240 or payload[0] != 1:
        return None
    i = 240
    while i < len(payload):
        opt = payload[i]
        if opt == 255:
            break
        if opt == 0:
            i += 1
            continue
        if i + 1 >= len(payload):
            break
        ln = payload[i + 1]
        val = payload[i + 2:i + 2 + ln]
        if opt == 12 and val:
            return val.decode("utf-8", "replace").strip("\x00 ") or None
        i += 2 + ln
    return None


def dns_query(payload):
    """Return the first question name from a DNS query, else None."""
    if len(payload) < 13:
        return None
    flags = struct.unpack_from(">H", payload, 2)[0]
    if flags & 0x8000:
        return None
    qd = struct.unpack_from(">H", payload, 4)[0]
    if qd < 1:
        return None
    i = 12
    labels = []
    while i < len(payload):
        ln = payload[i]
        if ln == 0:
            i += 1
            break
        if ln & 0xc0 or i + 1 + ln > len(payload):
            return None
        labels.append(payload[i + 1:i + 1 + ln].decode("ascii", "replace"))
        i += 1 + ln
        if len(labels) > 8:
            return None
    return ".".join(labels) if labels else None


def parse_frame(pkt):
    """Parse one radiotap+802.11 packet into a flat dict, or None."""
    rt = radiotap(pkt)
    if rt is None:
        return None
    f = pkt[rt["len"]:]
    if len(f) < 10:
        return None
    fc = struct.unpack_from("<H", f, 0)[0]
    ftype = (fc >> 2) & 3
    subtype = (fc >> 4) & 0x0f
    protected = bool(fc & 0x4000)
    out = {
        "signal": rt["signal"],
        "freq": rt["freq"],
        "type": ftype,
        "subtype": subtype,
        "protected": protected,
        "addr1": f[4:10],
        "addr2": f[10:16] if len(f) >= 16 else b"",
        "addr3": f[16:22] if len(f) >= 22 else b"",
    }
    if ftype == 0:
        hdr = 24
        if subtype in (8, 5):  # beacon, probe response
            if len(f) < hdr + 12:
                return out
            cap = struct.unpack_from("<H", f, hdr + 10)[0]
            ies = parse_ies(f[hdr + 12:])
            out["ies"] = ies
            out["ssid"] = ies.get(0, [b""])[0].decode("utf-8", "replace")
            out["security"] = security(ies, bool(cap & 0x0010))
            out["wps"] = wps_model(ies)
            out["channel"] = ies.get(3, [b""])[0][0] if ies.get(3) and ies[3][0] else None
        elif subtype == 4:  # probe request
            ies = parse_ies(f[hdr:])
            out["ies"] = ies
            out["ssid"] = ies.get(0, [b""])[0].decode("utf-8", "replace")
        elif subtype in (0, 2):  # assoc/reassoc request
            if len(f) >= hdr + 4:
                cap = struct.unpack_from("<H", f, hdr + 2)[0]
                ies = parse_ies(f[hdr + 4:])
                out["ies"] = ies
                out["ssid"] = ies.get(0, [b""])[0].decode("utf-8", "replace")
                out["security"] = security(ies, bool(cap & 0x0010))
    elif ftype == 2:  # data
        hdr = 24
        if (fc >> 8) & 3 == 3:
            hdr += 6
        if subtype & 8:
            hdr += 2
        if len(f) < hdr + 8:
            return out
        llc = f[hdr:hdr + 8]
        if llc[:6] == b"\xaa\xaa\x03\x00\x00\x00":
            ethertype = struct.unpack_from(">H", llc, 6)[0]
            out["ethertype"] = ethertype
            payload = f[hdr + 8:]
            if ethertype == 0x888e and len(payload) >= 99:
                info = eapol_info(payload)
                if info:
                    out["eapol"] = info
            elif ethertype == 0x0800 and not protected:
                udp = _ipv4_udp(f, hdr + 8)
                if udp:
                    sport, dport, upayload = udp
                    out["udp"] = (sport, dport)
                    if dport in (67, 68) or sport in (67, 68):
                        host = dhcp_hostname(upayload)
                        if host:
                            out["dhcp_host"] = host
                    elif dport == 53:
                        q = dns_query(upayload)
                        if q:
                            out["dns_query"] = q
    return out


def pair_ok(msgs):
    """Return 'M1+M2' or 'M2+M3' when a crackable pair exists in msgs.

    msgs: list of {client, msg, replay, nonce}. A pair is sound when both
    frames share the client and both nonces are non-zero; M1+M2 must share
    the replay counter, M2+M3 may differ by one (M3 increments it).
    """
    for a in msgs:
        for b in msgs:
            if a["client"] != b["client"]:
                continue
            if not any(a["nonce"]) or not any(b["nonce"]):
                continue
            pair = {a["msg"], b["msg"]}
            if pair == {"M1", "M2"}:
                if a["replay"] == b["replay"]:
                    return "M1+M2"
            elif pair == {"M2", "M3"}:
                ra = int.from_bytes(a["replay"], "big")
                rb = int.from_bytes(b["replay"], "big")
                if ra == rb or abs(ra - rb) == 1:
                    return "M2+M3"
    return None


class PcapReader:
    """Incremental PCAP reader: keeps a byte offset and yields parsed frames."""

    def __init__(self, path):
        self.path = path
        self.offset = 0
        self.header = False
        self.linktype = None
        self.big = False
        self.nano = False
        self.unsupported = False
        self.pcapng = False
        self.interfaces = {}

    def _u32(self, buf, off):
        return struct.unpack_from(">I" if self.big else "<I", buf, off)[0]

    def read(self, limit=4194304):
        """Read new complete packets since the last call. Returns a list."""
        try:
            size = __import__("os").path.getsize(self.path)
        except OSError:
            return []
        if size <= self.offset:
            return []
        with open(self.path, "rb") as handle:
            handle.seek(self.offset)
            data = handle.read(min(limit, size - self.offset))
        pos = 0
        frames = []
        if not self.header:
            if len(data) < 4:
                return []
            if data[:4] == b"\x0a\x0d\x0d\x0a":
                self.pcapng = True
                self.header = True
            else:
                if len(data) < 24:
                    return []
                magic = data[:4]
                self.big = magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d")
                self.nano = magic in (b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1")
                if magic not in (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1",
                                 b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1"):
                    self.unsupported = True
                    self.offset = size
                    return []
                self.linktype = self._u32(data, 20)
                if self.linktype not in (127, 105):
                    self.unsupported = True
                self.header = True
                pos = 24
        if self.pcapng:
            return self._read_pcapng(data, pos)
        while pos + 16 <= len(data):
            incl = self._u32(data, pos + 8)
            if incl == 0 or incl > 262144:
                break
            if pos + 16 + incl > len(data):
                break
            pkt = data[pos + 16:pos + 16 + incl]
            pos += 16 + incl
            if self.linktype == 105:
                pkt = b"\x00\x00\x08\x00\x00\x00\x00\x00" + pkt
            frame = parse_frame(pkt)
            if frame is not None:
                frames.append(frame)
        self.offset += pos
        return frames

    def _read_pcapng(self, data, pos):
        """Incremental pcapng: SHB sets byte order, IDB the linktype, EPB the packets."""
        frames = []
        while pos + 12 <= len(data):
            if data[pos:pos + 4] == b"\x0a\x0d\x0d\x0a":
                if pos + 12 > len(data):
                    break
                bom = struct.unpack_from("<I", data, pos + 8)[0]
                if bom == 0x1A2B3C4D:
                    self.big = False
                elif bom == 0x4D3C2B1A:
                    self.big = True
                else:
                    break
            btype = self._u32(data, pos)
            blen = self._u32(data, pos + 4)
            if blen < 12 or blen % 4 or pos + blen > len(data):
                break
            body = data[pos + 8:pos + blen - 4]
            if btype == 0x00000001 and len(body) >= 8:
                linktype = struct.unpack_from(">H" if self.big else "<H", body, 0)[0]
                self.interfaces[len(self.interfaces)] = linktype
                if self.linktype is None:
                    self.linktype = linktype
                    if linktype not in (127, 105):
                        self.unsupported = True
            elif btype == 0x00000006 and len(body) >= 20:
                iface = struct.unpack_from(">I" if self.big else "<I", body, 0)[0]
                caplen = struct.unpack_from(">I" if self.big else "<I", body, 12)[0]
                linktype = self.interfaces.get(iface, self.linktype)
                pkt = body[20:20 + caplen]
                if len(pkt) == caplen and linktype in (127, 105):
                    if linktype == 105:
                        pkt = b"\x00\x00\x08\x00\x00\x00\x00\x00" + pkt
                    frame = parse_frame(pkt)
                    if frame is not None:
                        frames.append(frame)
            pos += blen
        self.offset += pos
        return frames
