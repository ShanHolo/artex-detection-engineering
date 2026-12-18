#!/usr/bin/env python3
"""Read only selected classic PCAP and companion logs from AIR-DS-2026-001."""
import argparse
import hashlib
import json
import struct
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
from pathlib import Path

RUN = "20261206T1848Z"
SOURCES = ("egress01b", "lnx01", "lnx01b", "web01", "k8s02")
PCAP_RECORD = struct.Struct("<IIII")
TCP_HEADER = struct.Struct("!HHII")
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
MICRO = 1_000_000


def utc(t):
    return (EPOCH + timedelta(microseconds=t)).isoformat(timespec="microseconds").replace("+00:00", "Z")


def require(ok, label):
    if not ok:
        raise ValueError(f"Dataset check failed for {label}")


def lines(path):
    with path.open("rb") as f:
        for i, line in enumerate(f, 1):
            yield i, json.loads(line)


def zeek(path):
    """Select HTTP GETs by suffix and server port. Never store their targets."""
    flows = {}
    for n, z in lines(path):
        if z.get("method") != "GET":
            continue
        p = z["id.resp_p"]
        target = z.get("uri", "").split("?", 1)[0].lower()
        if p == 80 and target.endswith(".tgz"):
            kind = "archive"
        elif p == 9911 and target.endswith(".py"):
            kind = "script"
        else:
            continue
        key = (IPv4Address(z["id.orig_h"]).packed, z["id.orig_p"],
               IPv4Address(z["id.resp_h"]).packed, p)
        require(key not in flows and z["trans_depth"] == 1, f"non-unique TCP flow at row {n}")
        flows[key] = dict(row=n, kind=kind, status=z["status_code"], zeek_bytes=z["response_body_len"],
                          ts=round(z["ts"] * MICRO), packets=[], alerts=[], eve_http=[])
    return flows


def evidence(path, flows):
    """EVE event references are independent of the actual response frame."""
    for n, e in lines(path):
        typ = e.get("event_type")
        if typ not in ("http", "alert") or e.get("proto") != "TCP":
            continue
        key = (IPv4Address(e["src_ip"]).packed, e.get("src_port"),
               IPv4Address(e["dest_ip"]).packed, e.get("dest_port"))
        flow = flows.get(key) or flows.get(key[2:] + key[:2])
        if not flow:
            continue
        x = dict(line=n, pcap_cnt=e.get("pcap_cnt"), status=e.get("http", {}).get("status"))
        if typ == "alert":
            x["sid"] = e["alert"]["signature_id"]
            flow["alerts"].append(x)
        else:
            flow["eve_http"].append(x)


def scan(cap, expected_sha, flows):
    """Classic Ethernet PCAP only. No stream reconstruction or payload extraction."""
    h = hashlib.sha256()
    ports = {k[1] for k in flows}
    peers = {k[3] for k in flows}
    n = 0
    with cap.open("rb") as f:
        header = f.read(24)
        require(header[:8] == b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" and
                header[20:] == b"\x01\x00\x00\x00", "little-endian Ethernet PCAP")
        h.update(header)
        buf = b""
        while True:
            chunk = f.read(8 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            buf += chunk
            pos = 0
            while pos + 16 <= len(buf):
                sec, us, size, orig = PCAP_RECORD.unpack_from(buf, pos)
                ip = pos + 16 + 14
                end = pos + 16 + size
                if end > len(buf):
                    break
                pos = end
                n += 1
                last = sec * MICRO + us
                if n == 1:
                    first = last
                if size < 54 or buf[ip-2:ip] != b"\x08\x00" or buf[ip+9] != 6:
                    continue
                tcp = ip + 4 * (buf[ip] & 15)
                if tcp + 20 > end:
                    continue
                sp, dp, seq, ack = TCP_HEADER.unpack_from(buf, tcp)
                if sp in ports and dp in peers:
                    key = (buf[ip+12:ip+16], sp, buf[ip+16:ip+20], dp)
                    client = True
                elif dp in ports and sp in peers:
                    key = (buf[ip+16:ip+20], dp, buf[ip+12:ip+16], sp)
                    client = False
                else:
                    continue
                if key not in flows:
                    continue
                ip_end = ip + int.from_bytes(buf[ip+2:ip+4], "big")
                start = tcp + 4 * (buf[tcp+12] >> 4)
                require(orig == size and start <= ip_end <= end and
                        not (int.from_bytes(buf[ip+6:ip+8], "big") & 0x3fff), f"complete TCP frame {n}")
                event = dict(frame=n, t=last, seq=seq, ack=ack,
                             ip_id=int.from_bytes(buf[ip+4:ip+6], "big"), octets=ip_end-start)
                if buf[tcp+13] & 2:
                    event["type"] = "syn" if client else "synack"
                elif client and buf[start:start+4] == b"GET ":
                    event["type"] = "get"
                    # Ephemeral comparisons only. No target, digest or raw packet is exported.
                    target = buf[start+4:ip_end].split(b" ", 1)[0]
                    event["same_target"] = hashlib.sha256(target).digest()
                    suffix = b".tgz" if dp == 80 else b".py"
                    require(target.split(b"?", 1)[0].lower().endswith(suffix), f"request type at {n}")
                elif not client and buf[start:start+7] == b"HTTP/1.":
                    event["type"] = "status"
                    require(int(buf[start+9:start+12]) == flows[key]["status"], f"status frame {n}")
                else:
                    continue
                flows[key]["packets"].append(event)
            buf = buf[pos:]
    require(n and not buf and h.hexdigest() == expected_sha, f"PCAP integrity for {cap.name}")
    return dict(frames=n, first=utc(first), last=utc(last), sha256=h.hexdigest())


def view(key, flow):
    """A single GET and response on this tuple. Preserve any Zeek time offset."""
    t = flow["ts"]
    packets = flow["packets"]
    req = [p for p in packets if p["type"] == "get"]
    require(len(req) == 1, f"Zeek transaction at row {flow['row']}")
    req = req[0]
    resp = [p for p in packets if p["type"] == "status" and p["frame"] > req["frame"]]
    require(len(resp) == 1, f"HTTP response at row {flow['row']}")
    resp = resp[0]
    syn = [p for p in packets if p["type"] == "syn" and p["frame"] < req["frame"]]
    synack = [p for p in packets if p["type"] == "synack" and p["frame"] < req["frame"]]
    public = {k: flow[k] for k in ("row", "kind", "status", "zeek_bytes", "alerts", "eve_http")}
    public.update(get_frame=req["frame"], get_utc=utc(req["t"]), zeek_minus_get_us=t-req["t"], response_frame=resp["frame"],
                  response_utc=utc(resp["t"]), get_frames=sum(p["type"] == "get" for p in packets),
                  response_frames=sum(p["type"] == "status" for p in packets))
    return dict(key=key, req=req, resp=resp, syn=syn, synack=synack, public=public)

def same_packet(a, b):
    return all(a[k] == b[k] for k in ("ip_id", "seq", "ack", "octets"))


def replay(root):
    d = root / "Network Logs & PCAPs" / RUN
    expected = {Path(file).name: h for h, file in
                (line.split() for line in (d / "SHA256SUMS").read_text().splitlines())}
    captures = {}
    tx = {}
    for name in SOURCES:
        stem = f"pcap-{RUN}-{name}"
        cap = d / (stem + ".cap")
        flows = zeek(d / "zeek" / stem / "http.log")
        evidence(d / "suricata" / stem / "eve.json", flows)
        print(f"Reading {name}", file=sys.stderr, flush=True)
        captures[name] = scan(cap, expected[cap.name], flows)
        captures[name]["transactions"] = []
        for key, flow in flows.items():
            obj = view(key, flow)
            if name != "k8s02" or flow["row"] not in (4696, 4804):
                require(obj["public"]["zeek_minus_get_us"] == 0, f"GET timestamp for {name}")
            tx[name, flow["row"]] = obj
            captures[name]["transactions"].append(obj["public"])
    gap = (datetime.fromisoformat(captures["lnx01b"]["first"].replace("Z", "+00:00")) -
           datetime.fromisoformat(captures["lnx01"]["last"].replace("Z", "+00:00")))
    out = dict(captures=captures, lnx_gap_us=round(gap.total_seconds() * MICRO),
               egress_pairs=[], shared_frames=[])
    for i, o in ((32, 31), (95, 94), (102, 101)):
        a, b = tx["egress01b", i], tx["egress01b", o]
        syn = b["syn"][0]
        require(a["key"][2:] == b["key"][2:] and a["key"][:2] != b["key"][:2]
                and a["req"]["frame"] + 1 == syn["frame"] and a["synack"] and b["synack"]
                and a["req"]["t"] < syn["t"] < b["req"]["t"] < b["resp"]["t"] < a["resp"]["t"]
                and a["public"]["status"] == b["public"]["status"] == 308,
                f"egress pair {i}/{o}")
        out["egress_pairs"].append(dict(
            internal_row=i, outward_row=o, outward_syn_frame=syn["frame"],
            get_to_syn_us=syn["t"]-a["req"]["t"],
            get_to_get_us=b["req"]["t"]-a["req"]["t"],
            response_to_response_us=a["resp"]["t"]-b["resp"]["t"],
            same_request_target=a["req"]["same_target"] == b["req"]["same_target"],
            same_get_fields=[k for k in ("ip_id", "seq", "ack", "octets") if a["req"][k] == b["req"][k]],
            same_initial_seq=a["syn"][0]["seq"] == syn["seq"]))
    for first, second in [(("lnx01", 27854), ("egress01b", 32)),
                          (("k8s02", 4695), ("lnx01", 26569)),
                          (("k8s02", 4799), ("lnx01", 26671)),
                          (("web01", 50964), ("lnx01b", 625))]:
        a, b = tx[first], tx[second]
        require(a["key"] == b["key"] and same_packet(a["req"], b["req"])
                and same_packet(a["resp"], b["resp"]) and
                a["req"]["same_target"] == b["req"]["same_target"], f"common frames {first} and {second}")
        out["shared_frames"].append(dict(from_view=first, to_view=second,
                                         get_offset_us=b["req"]["t"]-a["req"]["t"],
                                         response_offset_us=b["resp"]["t"]-a["resp"]["t"]))
    for pod, node in ((4696, 4695), (4804, 4799)):
        a, b = tx["k8s02", pod], tx["k8s02", node]
        require(a["key"][2:] == b["key"][2:] and a["key"][0] != b["key"][0]
                and a["key"][1] != b["key"][1] and same_packet(a["req"], b["req"])
                and same_packet(a["resp"], b["resp"]) and
                a["req"]["same_target"] == b["req"]["same_target"] and
                b["req"]["t"] - a["req"]["t"] == 5, f"k8s02 rows {pod}/{node}")
    sids = Counter(a["sid"] for x in tx.values() for a in x["public"]["alerts"])
    out["observations"] = dict(zeek_rows=len(tx), suricata_alert_rows_by_sid=dict(sids))
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True, help="Root of AIR-DS-2026-001")
    print(json.dumps(replay(parser.parse_args().dataset), indent=2, sort_keys=True))

