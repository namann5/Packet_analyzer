# Detection accuracy report

## Candidate verification, 19 December 2026

Tested candidate `d87db3937e397030b3b3148a5f590700767dfbbc`. The change after `2ec7019` only builds the standalone viewer in the coverage workflow. Local measurements used Windows x64, isolated fixtures and SQLite stores. [Hosted execution on d87db39](https://github.com/namann5/Packet_analyzer/actions/runs/50507637704).

The 525-record synthetic fixture adds 512 ordinary high-volume observations, VPN-signature inputs, anomaly threshold crossings and four parser capability probes. Generator-defined labels precede engine execution. On 521 records with binary ground truth:

| Detector | TP | TN | FP | FN | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| VPN signature | 4 | 517 | 0 | 0 | 1 | 1 | 1 | 0 | 0 |
| Anomaly threshold | 2 | 519 | 0 | 0 | 1 | 1 | 1 | 0 | 0 |

The malformed probe was rejected. Valid IPv6 UDP was rejected as unsupported. The first IPv4 fragment was forwarded, while the continuation was attributed to unrelated transport ports. Keep these outcomes separate from binary detector metrics. Test command: `python -m scripts.qa_detector_boundaries build-final/sprint-rc/dpi_engine.exe`; raw output: build-final/advanced-detectors.json. Existing DNS/HTTP/TLS, blocklist and overlap fixtures also ran in the native suite. Real-world VPN, threat prevalence and field precision remain unverified.

### Earlier assessments


The independently authored 48-record policy corpus caught 16 plaintext HTTP requests labelled HTTPS. After fixing hostname fallback, each of the 16 DNS, 16 HTTP and 16 TLS records matched its application and transport labels. The local domain-feed policy produced TP 12, TN 36, FP 0 and FN 0. These synthetic records establish fixture precision, recall and F1 of 1.0, and false-positive and false-negative rates of zero. They do not estimate performance on enterprise traffic or quantify VPN detection. [Sprint release gates](RELEASE_GATE_MATRIX.md)

## Earlier evidence

The new policy fixture has eight valid UDP records and one malformed record. Positive means the declared policy requires blocking. TP=3, TN=5, FP=0, FN=0 on eight valid records. Precision, recall and F1 equal 1.0, FPR and FNR equal 0. These are fixture-level policy conformance metrics. Representative traffic and detector-specific accuracy remain open. [December 16 release gates](RELEASE_GATE_MATRIX.md)

No labeled benign/malicious PCAP corpus was available in the repository evidence reviewed. The repeated fixture was not labeled and contains synthetic repetition. Its 13,496 dropped packets cannot be treated as correct detections.

True-positive, true-negative, false-positive, false-negative, precision, recall, F1, false-positive rate and false-negative rate are therefore **unverified**. No traffic was obtained from external systems. A labeled, isolated corpus and explicit labeling protocol are needed before claiming detector accuracy.
