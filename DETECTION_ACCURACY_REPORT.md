# Detection accuracy report

The new policy fixture has eight valid UDP records and one malformed record. Positive means the declared policy requires blocking. TP=3, TN=5, FP=0, FN=0 on eight valid records. Precision, recall and F1 equal 1.0, FPR and FNR equal 0. These are fixture-level policy conformance metrics. Representative traffic and detector-specific accuracy remain open. [December 16 release gates](RELEASE_GATE_MATRIX.md)

No labeled benign/malicious PCAP corpus was available in the repository evidence reviewed. The repeated fixture was not labeled and contains synthetic repetition. Its 13,496 dropped packets cannot be treated as correct detections.

True-positive, true-negative, false-positive, false-negative, precision, recall, F1, false-positive rate and false-negative rate are therefore **unverified**. No traffic was obtained from external systems. A labeled, isolated corpus and explicit labeling protocol are needed before claiming detector accuracy.
