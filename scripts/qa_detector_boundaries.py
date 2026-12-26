"""Offline synthetic protocol and policy oracle. Emits separate capability and decision results."""
import ipaddress
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

import generate_malicious_pcap as pcap
from scripts.qa_labelled_replay import measure


def run(engine, root, workers=1):
    random.seed(1121)
    capture=root/"boundaries.pcap"
    writer=pcap.PCAPWriter(capture)
    labels=[]
    def add(packet, label):
        writer.write_packet(packet,1710000000,len(labels))
        labels.append(label)
    eth=pcap.create_ethernet_header()
    dst="198.51.100.18"
    def udp(src, sport, dport, payload):
        return pcap.create_udp_header(src,dst,sport,dport,payload)+payload
    def ipv4(src, segment, fragment=0):
        header=bytearray(pcap.create_ip_header(src,dst,17,len(segment)))
        struct.pack_into("!HH",header,4,45,fragment)
        header[10:12]=b"\0\0"
        struct.pack_into("!H",header,10,pcap._ones_complement_checksum(bytes(header)))
        return eth+header+segment
    for i in range(512):
        # Frequent identical service access is benign and does not increase port cardinality.
        src="192.0.2.1"
        add(ipv4(src,udp(src,31000,9000,b"periodic-health")), "ordinary")
    for i in range(4):
        src=f"192.0.2.{10+i}"
        add(ipv4(src,udp(src,32000+i,51820,b"\x01"+bytes(147))),"vpn-signature")
    src="192.0.2.30"
    for i in range(5):
        add(ipv4(src,udp(src,33000,9100+i,b"threshold fixture")),"ordinary" if i<3 else "anomaly")
    src="192.0.2.40"
    segment=udp(src,34000,9200,b"benign-fragment-payload")
    add(ipv4(src,segment[:16],0x2000),"fragment-start")
    add(ipv4(src,segment[16:],2),"fragment-continuation")
    src6,dst6=(ipaddress.IPv6Address(s).packed for s in ("2001:db8::1","2001:db8::2"))
    body=b"IPv6 UDP fixture"
    h=struct.pack("!HHHH",35000,9300,len(body)+8,0)
    checksum=pcap._ones_complement_checksum(src6+dst6+struct.pack("!I3xB",len(body)+8,17)+h+body)
    segment=h[:6]+struct.pack("!H",checksum or 65535)+body
    add(pcap.create_ethernet_header(ethertype=0x86dd)+struct.pack("!IHBB16s16s",6<<28,len(segment),17,64,
        src6,dst6)+segment,"ipv6")
    add(b"short","malformed")
    writer.close()
    result=subprocess.run([engine,capture,root/"output.pcap","--verbose","--fps",str(workers),"--lbs","1",
                           "--port-scan-thresh","3","--block-vpn"],capture_output=True,timeout=30,check=True)
    rows=sorted((l.split("\t") for l in result.stderr.decode().splitlines() if l.startswith("DECISION\t")),
                key=lambda r:int(r[1]))
    assert [int(r[1]) for r in rows]==list(range(len(labels)))
    labelled=[(r,l) for r,l in zip(rows,labels) if l in ("ordinary","anomaly","vpn-signature")]
    cases={l:dict(flow=r[2],app=r[3],reason=r[7],status=r[-1]) for r,l in zip(rows,labels)
           if l in ("fragment-start","fragment-continuation","malformed","ipv6")}
    continuation = cases["fragment-continuation"]
    assert continuation["flow"] == "-" and continuation["status"] == "rejected", continuation
    assert continuation["reason"] == "fragment_requires_reassembly", continuation
    assert cases["fragment-start"]["status"] == "forwarded"
    import hashlib
    digest = hashlib.sha256(json.dumps(rows).encode()).hexdigest()
    print(json.dumps(dict(workers=workers, decision_digest=digest, records=len(rows),vpn_signature=measure([l=="vpn-signature" for _,l in labelled],
          [r[7]=="VPN" for r,_ in labelled]),anomaly=measure([l=="anomaly" for _,l in labelled],
          [r[4]=="anomaly" for r,_ in labelled]),capabilities=cases)))


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), Path(tmp), int(sys.argv[2]) if len(sys.argv) > 2 else 1)
