# Update or roll back NetWatch Dashboard

Run these steps in the directory where you already run NetWatch Docker Compose.
Keep the existing service name, settings, and data mount. The standard Compose
file uses the `netwatch` service and stores settings and SQLite history under
`./data`. If you use a different data location, adapt the backup commands
before running them. Do not delete the data directory when updating.

## Choose an image

- **Follow stable releases:** Leave `NETWATCH_IMAGE` unset to keep using `latest`.
- **Pin a version:** Set `NETWATCH_IMAGE=ghcr.io/atomnft/netwatch-dashboard:1.1.4`
  in your local `.env`, replacing `1.1.4` with a version listed on the
  [Releases page](https://github.com/ATOMNFT/NetWatch-Dashboard/releases).
- **Pin an exact build:** Set `NETWATCH_IMAGE=ghcr.io/atomnft/netwatch-dashboard@sha256:...`
  using the complete image reference in the release notes, when available.

If your existing Compose file has a literal `image:` line, either edit that
line directly or change only that line to use the optional variable:

```yaml
image: ${NETWATCH_IMAGE:-ghcr.io/atomnft/netwatch-dashboard:latest}
```

Do not replace your whole Compose file just to update the image.

## Update

First record the image actually running, including its ID and any registry
digest. Keep the old image locally until you are happy with the update.

```bash
previous_id="$(docker inspect --format '{{.Image}}' "$(docker compose ps -q netwatch)")"
docker image inspect "$previous_id" --format '{{.Id}} {{json .RepoDigests}}'
```

Check your selected image, pull it before stopping the service, and make a
backup while NetWatch is stopped so the SQLite files are consistent.

```bash
docker compose config --images
docker compose pull netwatch
docker compose stop netwatch
backup="netwatch-data-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
sudo tar -czf "$backup" data/ && sudo tar -tzf "$backup" >/dev/null
```

Stop here if the pull or backup fails. If you stopped NetWatch and did not
recreate it, `docker compose start netwatch` starts the previous container.
After a successful backup, recreate NetWatch and verify it:

```bash
docker compose up -d --no-deps netwatch
docker compose ps netwatch
curl -fsS http://127.0.0.1:4998/healthz
```

Use your configured port if it is not 4998. Open the dashboard and check that
settings and Network Guardian history are still present. For v1.1.4, verify Pulse opens and begins learning from new comparable scans; legacy Guardian scans are not imported into Pulse. If it does not come
up, inspect `docker compose logs --tail=100 netwatch` before rolling back.

## Roll back

Set the image to the prior version or exact registry digest you recorded.
If the prior build is only available locally, tag its saved image ID with a
local name (for example, `docker image tag "$previous_id" netwatch-rollback:local`)
and set `NETWATCH_IMAGE=netwatch-rollback:local` instead. Use
`docker compose up -d --no-deps --pull never netwatch` for that local image.

For a prior version or digest still in the registry:

```bash
docker compose config --images
docker compose pull netwatch
docker compose up -d --no-deps netwatch
docker compose ps netwatch
```

If the release notes call for restoring the old database, or the old image
cannot read the updated data, stop NetWatch **before** restoring. Move the
current data directory aside rather than deleting it, then extract the
backup from before the upgrade. This discards post-upgrade data from the
running installation but preserves it in the renamed directory.

```bash
docker compose stop netwatch
sudo mv data "data.after-upgrade-$(date -u +%Y%m%dT%H%M%SZ)"
sudo tar -xzf netwatch-data-YYYYMMDDTHHMMSSZ.tar.gz
docker compose up -d --no-deps netwatch
```

Replace the archive filename with your actual backup and repeat the health
and history checks.

## For maintainers

After the release changes and any optional `docs/releases/vX.Y.Z.md` notes
are merged to `main`, create and push one new stable tag, such as `vX.Y.Z` (replace with the next unused stable version).
A merge to `main` does not publish an image. The workflow runs tests, checks
dependencies, and publishes the numbered Docker image before creating the
GitHub Release. Release notes include the exact image digest. Only the highest
stable tag on `main` can promote the Docker `latest` alias.

Do not move or reuse a release tag. For a failed run, check the Actions log
and rerun that same job if appropriate. It will reuse an existing versioned
image only if its source commit matches. If GHCR denies access, check that this
repository's Actions workflow has write access to the existing package; keep
the package public so users can still pull without an account. Publish one
release at a time and wait for the run to finish before pushing another tag.
