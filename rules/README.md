# Detection rules

Rules are the detection-as-code half of the harness. Each `*.rule` file is a
small record: an id, the traffic family it applies to, a detector name, and
the thresholds that detector reads. `#` comments are the design notes.

The verifier loads every file in this directory, runs the matching family
against each labeled PCAP, and turns the alert bit into a confusion matrix.

| Rule | Family | Fires when |
| --- | --- | --- |
| `DNS-HIGH-ENTROPY-LABEL` | dns | A query label is at least 30 characters and at least 4.0 bits of Shannon entropy |
| `BEACON-LOW-CV-PERIODIC` | beacon | A flow has at least 30 packets, CV ≤ 0.25, and periodicity ≥ 0.40 |
| `TLS-NONBASELINE-CLIENTHELLO` | tls | A ClientHello JA3 or JA4 differs from the synthetic browser baseline |

These are Suricata/Sigma-style decisions written as data so the thresholds
stay next to the reason they were chosen. They are not drop-in Suricata
rules: entropy and this autocorrelation score are computed in
`greaseproof.analyzer` from the dissected bytes.

`GREASEPROOF_RULES` overrides the directory. A source checkout finds this
folder next to `src/`. The container image sets the variable to the copy
under `/opt/greaseproof/rules`.
