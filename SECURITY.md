# Security policy

## Synthetic captures

Every PCAP this repository builds is synthetic and inert. `src/greaseproof/scenarios.py` writes Ethernet/IPv4 frames in process from `random.Random(seed)` and fixed profile constants. Payloads are ordinary protocol fields (DNS queries, a TLS ClientHello) or a short inert marker. Generation does not open a socket, does not read a live interface, and does not transmit packets.

No capture in the tree comes from a real network. `demo` and `generate` rebuild the corpus from the seed.

## Authorized defensive scope

greaseproof is a detection-engineering lab. It checks a rule against a labeled benign baseline and an anomalous twin so a false positive shows up as a unit test.

Use it for defensive work you are authorized to perform: writing detection logic, reviewing why a threshold fires, and teaching that workflow on the synthetic corpus.

Keep it off networks, hosts, and captures you are not allowed to analyze. The fixtures are not exploit traffic, and the tool is not an intrusion utility.

A rule that alerts on a benign fixture is a detection bug. Report that through a GitHub issue with the seed and the command. Treat parser crashes on untrusted input, packaging problems, and anything that breaks the local, inert generation promise as a vulnerability and use the private channel below.

## Reporting a vulnerability

Report privately with a [GitHub Security Advisory](https://github.com/AlborzNazari/greaseproof/security/advisories/new).

Include the commit or version, the Python version, the command, and the seed when a generated corpus is involved. Skip public issues and public pull requests for the report. We will acknowledge it and coordinate a fix.
