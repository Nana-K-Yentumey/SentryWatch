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

A forged source address can send packets but never receives the replies, so it can't complete a TCP handshake. Only detections on **established TCP connections** may lead to a block:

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
- **Failures aren't recorded as blocks:** if the UFW command fails, no block is recorded, and the failure is logged and counted. The block list never claims a block that isn't in force.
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
| Get the gateway, the sensor or administrators blocked | Protected addresses (rule 3) |
| Trigger detections from many addresses to block a whole network or fill the firewall | Block limit (rule 4); expiry keeps the rule set from growing for ever |
| Lock a user out permanently with one false positive | Blocks expire |
| Get blocked once, then continue unseen | Blocked sources keep being inspected (rule 5) |

**Limit that remains:** blocking an address that many people share, such as a NAT gateway or a campus proxy, also blocks everyone behind it. The allowlist and expiry reduce the harm, but don't remove it.

## How it will be checked

- **Unit tests:** one for each rule.
- **Lab:** a recording with a **decoy scan** (`nmap -D`, using the office client's and the spare host's addresses as decoys) followed by password guessing. Replaying it with the response policy should block the attacker for the password guessing, and **never** block the decoy addresses, even though the scan detector reports scans "from" them.
