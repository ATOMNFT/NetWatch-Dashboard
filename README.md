# NetWatch-Dashboard

[Latest stable release](https://github.com/ATOMNFT/NetWatch-Dashboard/releases/latest) · [Release history](https://github.com/ATOMNFT/NetWatch-Dashboard/releases)

NetWatch-Dashboard is a lightweight local network visibility and review tool built for self-hosting with Docker. It provides a clean web UI for discovering hosts, reviewing open ports and detected services, applying lightweight enrichment, exporting results to CSV, and running recurring scans on your internal network.

<img src="./docs/images/dashboard-overview.png" alt="NetWatch Dashboard Overview" width="80%" />

## Network Guardian

NetWatch includes a **Network Guardian** tab with persistent SQLite scan history, change detection (new/missing devices, changed ports, IP changes when MAC is available), trusted device profiles, and friendly device names. It also adds optional HTTP Basic login protection, Docker build fixes, and automated test checks.

Read [Network Guardian setup and limitations](docs/network-guardian.md) before deploying. The first successful scan of a target establishes a baseline; changes are detected from subsequent successful scans of that same target. This is not continuous network intrusion monitoring.

## NetWatch Pulse (v1.1.4)

Pulse adds adaptive behavioral baselines to periodic network scans, with explainable anomaly scores, device frequency profiles, a learning progress indicator and a persistent anomaly timeline. It learns from comparable successful scans rather than treating every change as equally unusual.

- Configurable learning window, sensitivity and resolved episode retention
- Evidence-based scores from 0 to 100, with severity and occurrence counts
- Optional ntfy summary notifications with persistent duplicate suppression
- Local SQLite storage and automatic additive migration of Guardian data

Pulse is enabled by default; automatic notifications are off by default. No AI service or additional container is required. Read [Pulse setup, settings and limitations](docs/network-pulse.md).

### Pulse dashboard

<img src="./docs/images/pulse-dashboard.webp" alt="Pulse behavioral profiles and anomaly timeline" width="80%" />

### Pulse settings

<img src="./docs/images/pulse-settings.webp" alt="Pulse learning and notification settings" width="80%" />

## What it does

NetWatch-Dashboard is designed for internal network inventory and defensive review. It can:

- scan a single IP, comma-separated IP list, or subnet
- identify responding hosts
- detect open ports and common services
- enrich host labels with reverse DNS, MAC vendor lookup, HTTP title checks on ports 80/443, and simple device-type heuristics
- export current results to CSV
- save scan preferences locally
- run recurring scans against configured targets at a chosen interval

## Best fit

This project is best suited for:

- home labs
- small office networks
- maker spaces
- internal infrastructure review
- quick visibility into routers, printers, NAS devices, cameras, workstations, and servers

## Platform notes

NetWatch-Dashboard is intended primarily for **Linux hosts**, especially **Ubuntu Server**, because it uses Docker host networking for better LAN visibility.

On Docker Desktop for macOS or Windows, networking behavior may differ from Linux and scan visibility may be limited.

## Interface

### Dashboard

The main dashboard provides:

- summary cards for hosts up, open ports, alerts, and last scan time
- discovered device inventory
- scan controls
- findings panel
- live console output
- CSV export

<img src="./docs/images/dashboard-main.png" alt="NetWatch Dashboard Main Overview" width="80%" />

### Network Map View
The Network Map view gives you a visual snapshot of discovered devices on your network. It groups hosts by type—such as gateways, servers, endpoints, printers, cameras, and IoT devices—so you can quickly understand what is online at a glance. Clickable device nodes make it easier to spot key systems, review details, and get a more organized view of scan results beyond the standard device list.

### Settings

The Settings page allows you to configure:

- port scan mode
- custom comma-separated ports
- scheduled scan targets
- recurring scan interval
- persisted local settings
- Pulse learning, sensitivity, retention and notification controls

<img src="./docs/images/settings-view.png" alt="Settings View" width="80%" />

## Scan behavior

NetWatch-Dashboard supports three target styles:

- **This Host**  
  Scans only the machine running the dashboard.

- **Single IP**  
  Best for a router, printer, NAS, camera, or one workstation.

- **Local Subnet**  
  Best for a broader LAN sweep and will take the longest.

### Port modes

The scanner supports:

- **Top 200 ports**  
  Balanced default for useful visibility with reasonable runtime.

- **All ports**  
  Full port sweep. Slowest option.

- **Custom ports**  
  Comma-separated ports or ranges such as:
  - `22,80,443,3389`
  - `1-1024,8080,8443`

### Enrichment

The scanner adds lightweight enrichment to make host labels more useful:

- reverse DNS lookups
- MAC vendor lookup
- HTTP title grabbing on ports 80/443
- simple device-type heuristics

This helps reduce generic labels and makes it easier to identify likely routers, printers, NAS devices, cameras, Windows hosts, Linux systems, and IoT devices.

## Scheduled scans

The built-in scheduler can run recurring scans against configured targets at a set interval.

You can configure:

- whether recurring scans are enabled
- target IPs or ranges
- interval in minutes
- port mode used for scheduled runs

Settings are stored locally in the mounted data folder.

## Security and intended use

NetWatch-Dashboard is meant for **systems you own or are explicitly authorized to assess**.

Use it responsibly and keep it on internal networks unless you fully understand the exposure and operational risks.

Pulse and Guardian use scan snapshots, not continuous traffic monitoring. Anomaly scores are not proof of compromise.

This project is intended for:

- internal visibility
- inventory
- defensive review
- basic service identification

It is **not** a full authenticated vulnerability scanner and does not replace formal security assessment tooling.

For existing installs, see [updating, pinning, and rolling back Docker images](docs/docker-upgrade.md).

## Quick start

### Docker Compose

Create a `docker-compose.yml` file:

```yaml
services:
  netwatch:
    container_name: netwatch-dashboard
    image: ${NETWATCH_IMAGE:-ghcr.io/atomnft/netwatch-dashboard:latest}
    environment:
      - DEFAULT_SCAN_TARGET=192.168.1.0/24
      - DEFAULT_TOP_PORTS=200
      - APP_PORT=4998
      - SETTINGS_DIR=/app/data
      # Optional: set NETWATCH_PASSWORD in a local .env to require login
      - NETWATCH_USERNAME=${NETWATCH_USERNAME:-admin}
      - NETWATCH_PASSWORD=${NETWATCH_PASSWORD:-}
      - PULSE_NTFY_URL=${PULSE_NTFY_URL:-}
      - PULSE_NTFY_TOKEN=${PULSE_NTFY_TOKEN:-}
    network_mode: host
    restart: unless-stopped
    volumes:
      - ./data:/app/data
    healthcheck:
      test: ["CMD", "python", "-c", "import os,sys,urllib.request; port=os.getenv('APP_PORT','4998'); urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=3); sys.exit(0)"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 20s
```

> Optional: set `NETWATCH_USERNAME` and `NETWATCH_PASSWORD` in the Compose environment to enable HTTP Basic authentication. Use HTTPS via a trusted reverse proxy for access beyond a trusted LAN.

Start the service with `docker compose up -d` and open `http://<server-ip>:4998` on your trusted LAN. Check `docker compose ps` for health. Keep `./data` backed up. Configure optional credentials and ntfy variables in a local `.env` file, restrict its permissions, and never commit it. See the [upgrade guide](docs/docker-upgrade.md) before updating an existing installation.
