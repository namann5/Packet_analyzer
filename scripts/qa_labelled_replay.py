"""Offline policy and protocol labels from generated payloads and an explicit local feed."""
import argparse
import collections
import json
from pathlib import Path
import random
import subprocess
import tempfile

import generate_malicious_pcap as pcap


def measure(truth, prediction):
    tp, tn, fp, fn = (sum((actual, observed) == pair for actual, observed in zip(truth, prediction))
                      for pair in ((True, True), (False, False), (False, True), (True, False)))
    def ratio(a, b):
        return a/b if b else None
    return dict(tp=tp, tn=tn, fp=fp, fn=fn, precision=ratio(tp,tp+fp), recall=ratio(tp,tp+fn),
                f1=ratio(2*tp,2*tp+fp+fn), fpr=ratio(fp,tn+fp), fnr=ratio(fn,fn+tp))


def run(engine, root):
    random.seed(7716)
    capture = root/"labels.pcap"
    writer = pcap.PCAPWriter(capture)
    labels = []
    for index in range(48):
        src, dst = f"192.0.2.{index+1}", "198.51.100.53"
        domain = f"host{index}.example.test"
        listed = index % 4 == 0
        if index % 3 == 0:
            payload, dport, protocol = pcap.create_dns_query(domain), 53, 17
            app = "DNS"
        elif index % 3 == 1:
            payload, dport, protocol = f"GET / HTTP/1.1\r\nHost: {domain}\r\n\r\n".encode(), 80, 6
            app = "HTTP"
        else:
            payload, dport, protocol = pcap.create_tls_client_hello(domain), 443, 6
            app = "HTTPS"
        if protocol == 6:
            header = pcap.create_tcp_header(src, dst, 2000+index, dport, 1, 1, 0x18, payload)
        else:
            header = pcap.create_udp_header(src, dst, 2000+index, dport, payload)
        packet = (pcap.create_ethernet_header() + pcap.create_ip_header(src, dst, protocol, len(header)+len(payload))
                  + header + payload)
        writer.write_packet(packet, 1710000000, index)
        labels.append((domain, listed, app, protocol))
    writer.close()
    feed = root/"feed.txt"
    feed.write_text("".join(domain+"\n" for domain, listed, _, _ in labels if listed))
    result = subprocess.run([engine, capture, root/"out.pcap", "--verbose", "--urlhaus", feed],
                            capture_output=True, check=True, timeout=15)
    rows = sorted((r.split("\t") for r in result.stderr.decode().splitlines() if r.startswith("DECISION\t")),
                  key=lambda r:int(r[1]))
    assert [int(row[1]) for row in rows] == list(range(len(labels)))
    apps = collections.Counter((label[2], row[3]) for label, row in zip(labels, rows))
    print(json.dumps(dict(records=len(rows), policy=measure([l[1] for l in labels],
                     [r[-1]=="blocked" for r in rows]), application_confusion=[
                     dict(label=k[0], reported=k[1], count=n) for k,n in sorted(apps.items())],
                     transport_correct=sum(row[2].endswith("/"+str(label[3])) for label,row in zip(labels,rows)))))
    assert all(row[3] == app and row[2].endswith("/"+str(protocol)) and
               (row[-1] == "blocked") == listed
               for (_, listed, app, protocol), row in zip(labels, rows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path)
    with tempfile.TemporaryDirectory() as temp:
        run(parser.parse_args().engine.resolve(), Path(temp))
