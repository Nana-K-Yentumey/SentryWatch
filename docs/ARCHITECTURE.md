# Architecture

## How a packet becomes an alert

```mermaid
flowchart TB
    subgraph sources[Packet sources]
        direction LR
        live[Live capture<br/>Scapy, CAP_NET_RAW]
        pcap[Recorded capture<br/>pcap replay]
    end

    decode[Decode: IPv4 and ARP, capture time kept]

    subgraph core[Detection core: no I/O]
        direction LR
        conn[Connection table<br/>handshake state, capped, LRU] --> behaviour[Behaviour detectors<br/>port scan, host sweep,<br/>brute force]
        content[Content rules<br/>payload patterns]
    end

    alerts[Alert manager: one alert per incident, with evidence]

    subgraph out[Outputs]
        direction LR
        store[(SQLite and<br/>alerts.jsonl)] --> api[FastAPI] --> ui[Dashboard<br/>React, nginx]
        policy{Response policy} -->|established, serious,<br/>not protected, under limit| ufw[UFW block<br/>with expiry]
    end

    live --> decode
    pcap --> decode
    decode --> conn
    decode --> content
    behaviour --> alerts
    content --> alerts
    alerts --> store
    alerts --> policy
```

- **Live capture:** packets go onto a bounded queue, and a writer thread processes them in batches, so a burst of traffic doesn't hold SQLite's write lock packet by packet. Each packet has its own savepoint within the batch, so one that fails, such as on a briefly locked database, loses only its own alerts. If the queue is full, packets are dropped and counted, never silently lost.
- **Offline replay:** recorded traffic goes through the same decoder and the same detection core. The `load-capture` command writes the results into the dashboard; `evaluate` scores them against labelled attacks.

## Measuring it

```mermaid
flowchart LR
    lab[Attack lab<br/>Docker: attacker, victim,<br/>office client] --> rec[Labelled recording<br/>pcap + attack times]
    rec --> replay[Replay through<br/>the detection core]
    replay --> score[Score against<br/>attack episodes]
    score --> reports[Reports<br/>docs/evaluation]
    score --> gate[Regression check<br/>in CI]
    score --> page[Evaluation page]
    rec --> suricata[Suricata 8,<br/>ET Open] --> score
```

## Design decisions

### 1. Detection runs on packet time, not the system clock

Every time window ("20 ports in 10 seconds"), alert grouping and alert timestamp uses the time recorded in the packet. Replaying a recording therefore gives exactly the results live capture would have, which is what makes repeatable testing, evaluation and the regression check possible.

### 2. The detection core has no I/O

`backend/app/detection/` takes parsed packets in and returns `Detection` results out. It has no database, threads, network or firewall calls. The live engine does the saving and responding around it. Unit tests, the replay and the evaluation call the core directly, so they are fast and deterministic, and need no root access and no Linux. It is also the package type-checked strictly with mypy.

### 3. Two kinds of detector behind one interface

- **Behaviour detectors** keep per-source state over a sliding time window: distinct ports for a port scan, distinct hosts for a host sweep, completed connections to a login port for password guessing. They work on encrypted traffic too, because they count connections rather than reading them.
- **Content rules** match patterns in packets. The web-attack rules see only HTTP requests: URL-decoded twice, with SQL comments treated as spaces, and matched by attack structure rather than keywords.

Both produce the same `Detection` type, with an ATT&CK technique ID and evidence. The rest of the system doesn't care which kind fired.

### 4. Connection state is capped

The connection table tracks each TCP connection's handshake state and first and last packet. Only a SYN creates an entry, so stray packets can't fill it. It holds at most 65,536 connections, evicts the least recently used when full, drops idle ones, and counts evictions. An IDS whose memory an attacker can exhaust by faking connections is itself an attack surface.

### 5. Automatic blocking only acts on evidence a spoofed address can't produce

A SYN scan is just SYN packets, and their source address is trivially forged (`nmap -D` decoys). A completed TCP handshake can't be forged from an address that never receives the replies. So a detection may cause a block only if it rests on an established connection. Besides that rule, a block needs all of these:

- a severity threshold
- a source that isn't protected (the sensor itself, its gateway, an allowlist)
- room under a per-minute limit

Blocks expire, and blocked sources keep being inspected. The lab's spoofing recording checks this: decoy scans forged from innocent hosts never get them blocked. Details: [RESPONSE.md](RESPONSE.md).

### 6. One alert per incident, with evidence

Behaviour detectors fire at most once per window while the behaviour continues. The alert manager folds repeats from the same rule, source and destination within 60 seconds into one alert, counting packets rather than adding rows. Every alert stores its evidence, for example `{"distinct_ports": 47, "window_s": 10}`, so an analyst can judge it without opening a capture.

### 7. Measured against attack episodes, not packets

The ground truth for each recording is a list of attack episodes: source, ATT&CK technique, start and end.

- **True positive:** an alert from the attacker, during the attack, from a rule that names the attack's technique.
- **False positive:** every other alert.
- **Missed:** an attack with no true positive.

Time to detect and, for web attacks, the share of requests caught are reported too. Method: [EVALUATION.md](EVALUATION.md).

### 8. A small lab of its own, not a public dataset

The lab is rebuilt with one command, and every attack's start and end is recorded on the same clock as the packets. Public datasets are large and have documented labelling problems: studies of CIC-IDS2017 found more than 20% of its traffic mis-constructed or mislabelled ([Engelen et al., 2021](https://lirias.kuleuven.be/retrieve/713070); [Lanvin et al., 2022](https://hal.archives-ouvertes.fr/hal-03775466)). The cost of the lab is realism, as [EVALUATION.md](EVALUATION.md#limitations) sets out.

### 9. Least privilege when deployed

The Linux sensor runs as an ordinary user holding only `CAP_NET_RAW`, on a read-only filesystem, with its API on loopback. It is alert-only, because UFW requires root. Details: [DEPLOYMENT.md](DEPLOYMENT.md).

## Deliberately not built

| Not built | Why |
|---|---|
| Machine-learning anomaly detection | Hard to evaluate honestly on a small lab; rule-based detection with measured numbers says more |
| Suricata or Snort rule syntax | A large parser that adds little; Suricata itself is compared instead ([COMPARISON.md](COMPARISON.md)) |
| TCP stream reassembly | Each packet is checked alone, so a request body sent in its own packet is missed; reassembly is the next step |
| TLS decryption, inline blocking (IPS), multiple sensors | Each is a project of its own |
| A faster engine in another language | Throughput is measured and stated instead: about three-quarters of the time goes into parsing packets with Scapy |
| Separate capture and API processes | The sensor setup gets much of the benefit with an ordinary user and one capability; full separation is the next step |
