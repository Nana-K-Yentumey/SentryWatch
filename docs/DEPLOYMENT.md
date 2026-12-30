# Running SentryWatch in Docker

There are two Docker setups, plus a [browser demo](#the-browser-demo) that needs no Docker at all. They differ in where they can run, because a container sees only the network of the machine its kernel belongs to.

| Setup | Runs on | What it does |
|---|---|---|
| [`compose.demo.yml`](../compose.demo.yml) | Any OS with Docker | Dashboard and API, filled with alerts from the lab recordings. Captures nothing live. |
| [`compose.sensor.yml`](../compose.sensor.yml) | **Linux only** | Watches a network interface of the host and raises alerts live. |

On Windows and macOS, Docker Desktop runs containers in a hidden Linux virtual machine, so a container there sees that machine's network, not the real network card. That's why live capture is Linux only. Suricata's images and Security Onion are deployed the same way.

## The demo

See [Try It with Docker](../README.md#try-it-with-docker) in the README.

## The browser demo

[nana-k-yentumey.github.io/SentryWatch](https://nana-k-yentumey.github.io/SentryWatch/) is the dashboard alone, published to GitHub Pages. Pages serves only static files, so there is no API or detection engine behind it:

- **The data is real.** [`pages.yml`](../.github/workflows/pages.yml) replays the committed lab recordings through the engine on every push to `main` (`python -m app.cli export-demo`) and saves what the API would return. A test checks its alert counts against the published evaluation.
- **The dashboard answers its own requests** from that data (`frontend/src/demo/`). Triage, rule edits and blocks work, but only in the visitor's page: nothing is sent anywhere, and reloading resets it.
- **No password form.** Visitors are already signed in, and the account settings are left out.
- **Other builds don't contain it.** Only `npm run build:demo` includes the demo code.

To run it locally:

```bash
cd backend && python -m app.cli export-demo ../frontend/public/demo-data.json
cd ../frontend && npm run build:demo && npx vite preview --mode demo --outDir dist-demo
```

Then open `http://localhost:4173/SentryWatch/`.

## The Linux sensor

```bash
SENTRYWATCH_INTERFACE=eth0 docker compose -f compose.sensor.yml up -d --build
docker compose -f compose.sensor.yml logs backend | grep -A2 "shown only now"   # the admin password
```

Then open the dashboard and press **Start**. It listens on `127.0.0.1:8080`, so reach it over an SSH tunnel (`ssh -L 8080:127.0.0.1:8080 sensor-host`), or set `SENTRYWATCH_DASHBOARD=0.0.0.0:8080` and firewall the port. `SENTRYWATCH_INTERFACE` must be set; compose stops with a message if it isn't.

### Privileges, and why each is there

The backend container runs as an ordinary user (uid 10001) and holds one Linux capability, `CAP_NET_RAW`, which is what opening a raw socket to capture packets needs. How it gets there:

- **On the binary, not the user:** the `sensor` image target puts `cap_net_raw` on the Python binary as a file capability (`setcap`). An ordinary user running that binary gets raw sockets, and nothing else.
- **Bounding set:** `cap_drop: [ALL]` then `cap_add: [NET_RAW]`, so the container's bounding set holds `NET_RAW` and nothing else. Even a process that became root inside the container would get no other capability.
- **No `no-new-privileges`:** Python is started by the entrypoint shell, which holds no capabilities. `no-new-privileges` stops a process gaining more than its parent had, so it would cancel the file capability. Tested both ways:

  | Through the real entrypoint | Effective capabilities |
  |---|---|
  | Without `no-new-privileges` | `CAP_NET_RAW` |
  | With `no-new-privileges` | none |

  The flag mainly guards against setuid programs, so the sensor image removes the setuid bit from every program instead (11 in the base image, 0 left).
- **Read-only root filesystem:** only the data volume and a temporary `/tmp` are writable.
- **API on loopback:** the API listens on `127.0.0.1:8000` only, so only the dashboard's nginx, on the same host, can reach it.
- **Dashboard container:** runs as nginx's ordinary user, with every capability dropped, `no-new-privileges`, and a read-only root filesystem.

How the app decides whether it may capture: on Linux it reads the effective capability set from `/proc/self/status`, the kernel's own answer. Running as root isn't enough: root in a container that drops `CAP_NET_RAW` can't capture.

### Why the sensor is alert-only

Automatic blocking calls UFW. UFW refuses to run as anyone but root, and it manages the host's own firewall configuration (`/etc/ufw`). Driving it from a container would mean running as root, mounting the host's firewall configuration, and adding `NET_ADMIN`. That would undo most of the hardening above. So the sensor setup raises alerts and doesn't block. To use automatic blocking, run SentryWatch directly on the host, following [SETUP.md](SETUP.md) and [RESPONSE.md](RESPONSE.md).

### Troubleshooting

- **`exec /opt/venv/bin/python: operation not permitted` at start-up:** the container doesn't allow `NET_RAW`. The kernel refuses to start a binary that demands a capability the container forbids. Keep `cap_add: [NET_RAW]`.
- **Detection starts but captures nothing:** check `SENTRYWATCH_INTERFACE` names an interface on the host (`ip link`).

### How it was tested

- **Docker Desktop's Linux virtual machine, 2026-12-14:** the sensor watched the attack lab's network bridge (`br-sentrylab`). A port scan and a SQL injection request from the lab's attacker raised a "Port scan" and a "SQL Injection Attempt" alert within seconds. Detection ran as uid 10001, with capture permitted and only `CAP_NET_RAW`. This is a real Linux kernel, but not a physical host's network card.
- **CI, on every change:** a GitHub Actions job (a real Linux host) starts the sensor on the runner's `docker0` bridge. It starts detection, generates traffic from a short-lived container, and fails unless detection is running, capture is permitted, and packets were processed.
- **Not yet tested:** a physical Linux machine watching a real network card.
