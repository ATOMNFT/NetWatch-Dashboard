# NetWatch Pulse — baseline foundation

Pulse learns from successful scans with the same target string and exact Nmap argument list. Changing coverage starts a separate baseline. The additive SQLite table is initialized automatically; existing Guardian tables and profiles are not modified. Legacy scans without recorded coverage are deliberately not imported.

The engine retains 30 observations per target/coverage and at most 3000 observations globally. Five comparable scans establish initial scope learning; each device also needs five sightings. Presence frequency is sightings divided by comparable scans; port and IP frequencies are conditional on device sightings. Missing hosts are observations, not proof of disconnection. MAC identity uses Guardian's existing fallback to IP, with its limitations.

The baseline reader can exclude a candidate observation by ID. Scoring evaluates the full prior window before inserting the candidate. The internal Python readers expose baseline and anomaly history; no UI, push notifications, feedback or sensitivity controls yet. Retention is count-based for now, not 90-day expiry. No packet capture or external services.

Run python -m unittest discover -s tests -v.

## Anomaly episodes

After five comparable scans, unseen devices score 40. Learned devices (five sightings) score 30 per unseen port, 15 per rare port (frequency at most 20%), 10 for a new IP with MAC identity, and 20 when absent after at least 80% presence. Multiple evidence items add 10, capped at 100. Evidence stores frequencies, sample counts and points. Scores are heuristic deviations, not compromise probabilities. Low 0–24, moderate 25–49, high 50–74, critical 75–100.

Identical active device/evidence signatures update an episode instead of inserting another; unseen and rare versions of a port share a signature. Changed evidence sets create new episodes. An episode resolves when no longer flagged in a comparable scan, including adaptation to repeated behavior; this is not proof of remediation. Recurrence after resolution creates a new episode. The latest score/evidence replaces the previous values; first/last timestamps and occurrence counts persist. New-device episodes can resolve as soon as the device enters learning. Trusted devices are not exempt. Retain at most 5000 episodes globally, preferring active episodes. Count-based retention only. All changes share Guardian's scan transaction.

## Dashboard

The Pulse tab uses GET /api/pulse with optional target and coverage (SHA-256) filters. Latest scope is the default. The response includes retained scopes, baseline profiles, exact active/resolved counts, active severity counts and the latest 500 episodes. The displayed stability percentage is the share of learned devices without active episodes, not network uptime or a security rating. It is unavailable until learning completes. Profiles show presence, port and IP frequencies. Timeline filters apply to the latest 500 episodes. Polling runs every ten seconds while the tab is active. All reads use existing optional authentication. No new writes or external services.
