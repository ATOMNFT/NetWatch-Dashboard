# NetWatch Pulse — baseline foundation

Pulse learns from successful scans with the same target string and exact Nmap argument list. Changing coverage starts a separate baseline. The additive SQLite table is initialized automatically; existing Guardian tables and profiles are not modified. Legacy scans without recorded coverage are deliberately not imported.

The engine retains 30 observations per target/coverage and at most 3000 observations globally. Five comparable scans establish initial scope learning; each device also needs five sightings. Presence frequency is sightings divided by comparable scans; port and IP frequencies are conditional on device sightings. Missing hosts are observations, not proof of disconnection. MAC identity uses Guardian's existing fallback to IP, with its limitations.

The baseline reader can exclude a candidate observation by ID. Future scoring should evaluate against the prior baseline before adding the candidate, so the full 30 prior observations remain available. This phase records observations and exposes an internal Python reader only; no UI, scoring, alerts, feedback or sensitivity controls yet. Retention is count-based for now, not 90-day expiry. No packet capture or external services.

Run python -m unittest discover -s tests -v.
