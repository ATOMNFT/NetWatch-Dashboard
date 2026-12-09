# NetWatch Pulse

Pulse is a local, snapshot-based behavioral analysis feature introduced in v1.1.4. It learns from successful scans with the same target string and exact Nmap argument list. Changing coverage starts a separate baseline. Existing Guardian records are preserved by additive SQLite migration; legacy scans without coverage information are not imported into Pulse.

## Getting started

1. Persist /app/data and back up existing data before upgrading.
2. Open Settings and enable Pulse (enabled by default).
3. Run at least five successful scans with the same target and scan options, or configure scheduled scans of authorized systems.
4. Open Pulse to review learning progress, profiles and anomaly episodes. Each device also needs the configured minimum number of sightings before its learned behavior is scored.

## Configuration

![Pulse settings](images/pulse-settings.webp)

| Setting | Default | Behavior |
| --- | --- | --- |
| Enabled | On | Pause collection and automatic notifications without deleting history |
| Sensitivity | Balanced | Low, balanced or high |
| Minimum learning scans | 5 | 3–100; cannot exceed window |
| Baseline window | 30 | 5–100 observations per scope |
| Resolved episode retention | 90 days | 1–365 days; pruned on successful enabled scans |
| Automatic notifications | Off | Optional ntfy summaries |
| Minimum notification severity | High | Low, moderate, high or critical |

Settings persist in settings.json. Reducing the window prunes older observations on subsequent scans; increasing it requires new observations. Global limits are 3000 observations and 5000 episodes, with active episodes preferred during episode pruning.

## Scoring and evidence

Presence frequency is sightings divided by comparable scans. Port and IP frequencies are conditional on device sightings. Scoring uses the prior window before inserting the current observation.

| Evidence | Points |
| --- | ---: |
| New device after scope learning | 40 |
| Unseen port on learned device | 30 |
| Rare port on learned device | 15 |
| New IP with MAC identity | 10 |
| Missing frequently observed learned device | 20 |
| Multiple evidence items | 10 additional |

Scores are capped at 100. Low is 0–24, moderate 25–49, high 50–74, critical 75–100. Low/balanced/high sensitivity uses rare-port thresholds 10/20/35% and missing-device presence thresholds 95/80/65%; weights remain unchanged.

Identical active device/evidence signatures update an episode instead of inserting another. Unseen and rare versions of a port share a signature. Changed evidence sets create new episodes. Recurrence after resolution creates a new episode. Latest score and evidence replace previous values; first/last timestamps and occurrence counts persist.

## Dashboard

![Pulse dashboard](images/pulse-dashboard.webp)

Choose the latest or a retained scan scope. The learning progress bar shows progress toward the scope minimum. Behavioral Stability is the percentage of learned devices without active episodes, not uptime or a security rating; it is unavailable until learning completes. Profiles show presence, port and IP frequencies. The timeline filters the latest 500 episodes by status and severity. Polling runs every ten seconds while the tab is active.

GET /api/pulse supports optional target and coverage (SHA-256) filters and uses existing optional authentication.

## Optional ntfy notifications

Set the following in a local .env beside the supplied Compose file:

```dotenv
PULSE_NTFY_URL=https://ntfy.example.com/your-private-topic
PULSE_NTFY_TOKEN=
```

Replace the example URL with your actual topic URL. Use a private access-controlled topic; an unguessable public topic alone is not access control. Subscribe using your ntfy client. If a token is configured, HTTPS is required. Redirects are not followed. Restrict .env permissions and recreate the container with docker compose up -d --force-recreate netwatch. Older Compose files must explicitly pass both variables into the container.

Use Test notification in Settings, then enable automatic notifications and save the desired severity threshold. Manual testing works even when automatic notifications are disabled. The test endpoint has a process-wide 30-second cooldown including failures; restart resets it.

A persistent claim before delivery gives at-most-once attempts per episode, including across restart. Failures are logged without retries, so delivery is not guaranteed. Up to 100 unclaimed episodes are considered per scan; one summary contains count and maximum score, not device identifiers.

## Limitations and operational notes

- Pulse is not continuous packet capture, intrusion detection or a vulnerability assessment.
- Missing hosts are observations, not proof of disconnection. MAC identity falls back to IP; DHCP changes may cause identity churn.
- Scores are heuristic deviations, not compromise probabilities. Trusted devices are not exempt.
- Repeated behavior can become normal. Resolved means no longer flagged, not necessarily remediated. New-device episodes can resolve as soon as the device enters learning.
- The latest evidence is retained, not peak scores or every historical score. Explicit behavioral approval/rejection is not implemented.
- Settings writes use a same-directory temporary file, fsync and atomic replacement. Recoverable Pulse write failures roll back to a SQLite savepoint, preserving Guardian scan changes.
- Paused Pulse shows retained history. Use authentication on shared networks and HTTPS when credentials cross untrusted networks.

Run `python -m unittest discover -s tests -v` for automated tests. See [Docker upgrade and rollback](docker-upgrade.md).
