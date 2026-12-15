# Automatic Response

SentryWatch can block the source of an attack in the host firewall (UFW). This document sets out when it may do so. Blocking is **off by default**.

## Why it is off by default

The first version blocked the source of any single critical-severity rule match. Replaying the lab's baseline recording through the live engine showed what that does:

1. A harmless menu search containing SQL words blocked the office client.
2. An early `nmap` probe tripped the command-injection rule and blocked the attacker. The engine then ignored the attacker's packets, so the host sweep and brute force that followed were never detected.

It had no allowlist, blocks never expired, and nothing limited how many addresses could be blocked. UFW rules were also appended after existing rules, so an earlier `allow` rule could override a block.

## The rules (written 2026-12-14, before building)

A detection leads to a block only if **all** of these hold. Otherwise it raises an alert as usual, and the decision and its reason are counted.

### 1. The evidence can't come from a spoofed address

A forged source address can send packets but never receives the replies, so it can't complete a TCP handshake: its final ACK would have to acknowledge the sequence number in a SYN-ACK it never saw, and the connection tracker checks that number ([DETECTIONS.md](DETECTIONS.md#connection-tracking)). Only detections on **established TCP connections** may lead to a block:

- **Brute force** qualifies: it counts completed handshakes.
- **Port scan and host sweep** never qualify. They're built from SYNs, pings and ARP requests, all of which can be forged. `nmap -D` sends decoy scans from other addresses precisely to confuse defenders.
- **Content rules** qualify only if the matching packet belongs to a connection the connection tracker has seen established. A single forged packet carrying an attack payload, with no handshake behind it, doesn't qualify.

### 2. The detection is serious

Its severity is at least `AUTO_BLOCK_MIN_SEVERITY`, `high` by default.

### 3. The address isn't protected

These are never blocked:

- the sensor's own addresses
- its default gateway
- loopback
- the networks in `AUTO_BLOCK_ALLOWLIST` (CIDRs, such as an administrators' network)

There is deliberately no blanket exemption for private address ranges: attacks from inside the network are realistic, and the lab itself uses private addresses.

### 4. The block limit hasn't been reached

At most `AUTO_BLOCK_MAX_PER_MINUTE` automatic blocks, 10 by default, are made in any 60 seconds. Detections beyond that still raise alerts. This stops an attacker, or a burst of false positives, from using SentryWatch to block a whole network.

### 5. The source isn't already blocked

It isn't blocked again, but its traffic **keeps being inspected** and still raises alerts (#15). A block in the host firewall doesn't stop the sensor from capturing packets, so ignoring blocked sources only makes the IDS blind to them.

### How a block is made

- **The rule goes first:** `ufw insert 1 deny from <ip>`, so no earlier `allow` rule can override it (#14).
- **The firewall and the block list stay in step:** a block is recorded in the same transaction as the alert behind it, and UFW is only asked to block once that is committed. If the UFW command then fails, the record is removed, and the failure is logged and counted. If the alerts can't be written, no UFW rule is made. So there's never a firewall rule without a record, which would never expire and couldn't be removed from the dashboard.
- **Automatic blocks expire** after `AUTO_BLOCK_TTL_SECONDS`, one hour by default, and the UFW rule and the record are then removed. A single false positive can't lock someone out for good. Manual blocks don't expire.
- **Every decision is counted** by reason (blocked, or skipped for each rule above) in the engine status, so it's visible why something was or wasn't blocked.

### Settings

| Setting | Default | Meaning |
|---|---|---|
| `AUTO_BLOCK_ENABLED` | `false` | Switches automatic blocking on |
| `AUTO_BLOCK_MIN_SEVERITY` | `high` | Lowest severity that may lead to a block |
| `AUTO_BLOCK_ALLOWLIST` | `["127.0.0.0/8", "::1/128"]` | Networks never blocked, in addition to the sensor's own addresses and gateway |
| `AUTO_BLOCK_MAX_PER_MINUTE` | `10` | Most automatic blocks in any 60 seconds |
| `AUTO_BLOCK_TTL_SECONDS` | `3600` | How long an automatic block lasts |

The old `AUTO_BLOCK_CRITICAL` setting is still accepted. `true` switches blocking on with a minimum severity of `critical`, and logs a warning that the setting has been replaced.

## How automatic blocking could be abused, and the defence

| Abuse | Defence |
|---|---|
| Forge scans "from" a victim's address so the IDS blocks the victim | Scan and sweep detections never lead to a block (rule 1) |
| Forge a single packet carrying an attack payload | Content detections need an established connection (rule 1) |
| Forge whole handshakes "from" a victim's address, guessing the ACK | The connection tracker only accepts an ACK of the server's actual SYN-ACK sequence number, and never trusts a connection with two disagreeing SYN-ACKs |
| Get the gateway, the sensor or administrators blocked | Protected addresses (rule 3) |
| Trigger detections from many addresses to block a whole network or fill the firewall | Block limit (rule 4); expiry keeps the rule set from growing for ever |
| Lock a user out permanently with one false positive | Blocks expire |
| Get blocked once, then continue unseen | Blocked sources keep being inspected (rule 5) |

**Limit that remains:** blocking an address that many people share, such as a NAT gateway or a campus proxy, also blocks everyone behind it. The allowlist and expiry reduce the harm, but don't remove it.

## How it will be checked

- **Unit tests:** one for each rule.
- **Lab:** a recording with a **decoy scan** (`nmap -D`, using the office client's and the spare host's addresses as decoys) followed by password guessing. Replaying it with the response policy should block the attacker for the password guessing, and **never** block the decoy addresses, even though the scan detector reports scans "from" them.

## Results (2026-12-14)

**Lab recording** (`lab/captures/spoofing`, `run_lab.py --set spoofing`). While building, a SQL injection step was added between the decoy scan and the password guessing, so content detections are tested on real connections too. Because of it, the attacker is blocked for the SQL injection, before the password guessing begins.

```text
python -m app.cli evaluate ../lab/captures/spoofing
python -m app.cli evaluate ../lab/captures/spoofing --block-min-severity low
```

| | Minimum severity high (default) | Minimum severity low |
|---|---|---|
| Blocked | attacker, for SQL injection | attacker, for SQL injection |
| Decoy addresses blocked | 0 | 0 |
| Scan detections, real and decoy | 3 skipped: below the minimum severity | 3 skipped: could come from a spoofed address |

The scan detector reports scans from both decoy addresses, so the detection report counts 2 false-positive alerts. A forged scan looks the same as a real one, so this is expected. The response policy is the part that has to tell them apart. At the default severity, port scans never reach rule 1, because they are medium severity. The run with the minimum lowered to `low` checks rule 1 on its own: it refuses all three scan detections.

**Every recording**, with the same two settings:

| Recording | Hosts other than the attacker blocked (high / low) | Attacker blocked for |
|---|---|---|
| Development (`baseline`) | 0 / 0 | Brute force (high); Nmap Service Detection on a real connection (low) |
| Held-out | 0 / 0 | Brute force |
| Held-out web | 0 / 0 | SQL injection |
| Held-out SQL injection | 0 / 0 | SQL injection |
| Spoofing | 0 / 0 | SQL injection |

Under the old rule (block on any critical content match), replaying the development recording blocked the office client, because one of its menu searches contained SQL words.

These are simulations: the evaluation runs the same `ResponsePolicy` as the live engine, timed by capture time, and doesn't run UFW. The live test below does.

## Live test with real UFW (2026-12-15)

**Setup:**
- **The server:** SentryWatch installed by hand on a copy of the lab's victim (Ubuntu 24.04, SSH, FTP and the web app), at 172.28.0.50 on the lab network.
- **Its firewall:** UFW enabled, allowing everything by default, so only SentryWatch's rules block.
- **Settings:** automatic blocking on, with a 60-second block lifetime so expiry could be watched.
- **The attackers:** the lab's attacker container, with the office client and spare host as bystanders and decoys.
- **Kernel:** real Linux (Docker Desktop's virtual machine), with real UFW and iptables.

| Check | Result |
|---|---|
| Hydra guesses FTP passwords, UFW has no rules yet | SentryWatch raised **Brute force** and added `DENY IN from 172.28.0.10` as UFW rule 1. The attacker could no longer connect to FTP; the office client still could |
| The block's 60 s expire | At the next expiry check, the UFW rule and the block record were both removed, and the attacker could connect again |
| An `allow 21/tcp` rule exists, then the attack repeats | The deny went in as rule 1, **above** the allow, and the attacker was blocked while FTP stayed open to everyone else |
| Decoy scan (`nmap -D` from the office client's and spare host's addresses), minimum severity lowered to `low` | Three port-scan alerts, one from the attacker and one from each decoy, all refused as possibly spoofed (`NOT_ESTABLISHED`: 3); no UFW rule added |
| The server's own address | Protected: never a block candidate |

**Found by the first run, and fixed before the results above:**

- **Blocking failed on an empty UFW:** UFW rejects inserting at position 1 when it has no rules (`Invalid position '1'`), so nothing was blocked. SentryWatch, as designed, recorded no block it hadn't made. It now adds the rule normally in that case.
- **The server didn't protect its own address:** local addresses were found by asking which address reaches the internet, which finds nothing on a network with no internet route. Every interface's addresses are now read.
- **Decisions were invisible:** the status API didn't return the decision counts. It now does.

None of these could appear in unit tests or the offline simulation, which never run UFW and use fixed addresses.

**Still not tested:** a physical machine's network card, and blocking under sustained attack from many sources at once.
