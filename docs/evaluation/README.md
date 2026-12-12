# Evaluation Results

Every result here comes from replaying a labelled lab recording through the detection engine with `python -m app.cli evaluate` (method: [lab/README.md](../../lab/README.md) and each report's *Method* section).

- **Development recording** (`lab/captures/baseline`): 12 attacks. Detectors are developed against this one.
- **Held-out recording** (`lab/captures/holdout`): 6 variants of those attacks with different tools, speeds and thread counts. Used to check that detection wasn't fitted to the development recording.

## Summary

| Engine | Recording | Attacks detected | Alerts that point at a real attack | False-positive alerts | Report |
|---|---|---|---|---|---|
| v1: per-packet rules | Development | 8 of 12 | 11 of 94 (12%) | 83 | [baseline.md](baseline.md) |
| v1: per-packet rules | Held-out | 5 of 6 | 3 of 71 (4%) | 68 | [baseline-holdout.md](baseline-holdout.md) |
| v2, first version | Development | 5 of 12 | 6 of 25 (24%) | 19 | `behaviour.md` at commit `7da09a3` |
| v2, first version | Held-out (unseen) | 2 of 6 | 3 of 18 (17%) | 15 | `behaviour-holdout.md` at commit `7da09a3` |
| **v2, current** | Development | 5 of 12 | 6 of 25 (24%) | 19 | [behaviour.md](behaviour.md) |
| **v2, current** | Held-out (seen once) | 3 of 6 | 3 of 18 (17%) | 15 | [behaviour-holdout.md](behaviour-holdout.md) |

*v2* runs the behaviour detectors ([DETECTIONS.md](../DETECTIONS.md)) and the content rules they don't replace. The only change between v2's first and current version is [change 1](../DETECTIONS.md#changes): reporting an attack while it continues.

## What the numbers mean

- **The behaviour detectors raised no false positives** on either recording. Every remaining v2 false positive comes from content rules that are still running unchanged: rules that only check a port number (Telnet, RDP, SMB, DNS, FTP) firing on scan probes and normal FTP use, and a SQL rule matching a menu search.
- **v1's higher recall is mostly noise that happens to overlap attacks.** Its ping rule alerts on *every* ping and its SSH rule on *every* packet to port 22, so it "detects" sweeps and brute force while raising 60 to 68 false alarms per recording. Precision shows that: 12% and 4%.
- **v2's misses, and why:**
  - **Local host sweeps (ICMP and TCP):** a machine on the same network has to resolve each address over ARP before it can send to it, so a sweep of the local subnet puts IP packets on the wire only for hosts that exist (4 of 254 here). The rest of the sweep is ARP, which the IDS doesn't decode. Sweeps of *other* networks, through a router, do send IP packets to every address.
  - **SSH password guessing:** Hydra tried several passwords per connection, so it opened 9 connections in 51 s on the development recording, one under the threshold. This blind spot was documented before testing, and the threshold was not lowered to fit the result.
  - **Slow scans** (one port every 3–6 s): below the rate threshold, as documented.
  - **Web attacks** (XSS, command injection, web-form brute force): URL-encoded payloads defeat the content rules, and no detector counts web logins. These are content-rule problems, not behaviour ones.
