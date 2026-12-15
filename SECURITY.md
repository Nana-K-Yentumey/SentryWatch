# Security policy

## Supported versions

SentryWatch has no releases yet. Security fixes go to the `main` branch.

## Reporting a vulnerability

Please report vulnerabilities privately, never in a public issue or pull request: open the **Security** tab of this repository and choose **Report a vulnerability**.

Please include:
- the commit you tested
- what the weakness is and what an attacker gains
- steps to reproduce it, or a proof of concept

This is a personal project, so responses are best effort, usually within a week. Please allow time for a fix before any public disclosure. Reporters are credited in the fix's pull request, if they'd like.

## What counts

**In scope:**
- **The API, the dashboard and the detection engine:** for example, an authentication bypass, injection, or leaking alerts or credentials.
- **Automatic blocking:** any way to get an address blocked without its owner's traffic, such as with forged packets. [docs/RESPONSE.md](docs/RESPONSE.md) sets out the guarantees.
- **The Docker setups** in `compose.demo.yml` and `compose.sensor.yml`: for example, a way out of the least-privilege sensor.

**Not vulnerabilities:**
- **Detection evasions** already listed under *Known evasions* in [docs/DETECTIONS.md](docs/DETECTIONS.md), such as slow scans. A new evasion is welcome as a public issue, unless it also defeats the blocking guarantees.
- **The attack lab** (`lab/`): its containers and lab-only credentials are deliberately simple, and it runs on an isolated network.
