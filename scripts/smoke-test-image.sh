#!/usr/bin/env bash
# Test the actual image without publishing it.
set -euo pipefail
image="${1:?Usage: smoke-test-image.sh IMAGE}"
expected_version="${2:-}"
container=""
cleanup() {
  if [[ -n "$container" ]]; then
    docker rm -f "$container" >/dev/null || true
  fi
}
trap cleanup EXIT
diagnostics() {
  docker inspect --format '{{json .State}}' "$container" >&2 || true
  docker logs "$container" >&2 || true
}
container="$(docker run -d -p 127.0.0.1::4998 "$image")"
endpoint="$(docker port "$container" 4998/tcp)"
sleep 2
deadline=$((SECONDS + 58))
while (( SECONDS < deadline )); do
  if [[ "$(docker inspect --format '{{.State.Running}}' "$container")" != true ]]; then
    echo "Container exited before becoming ready" >&2
    diagnostics
    exit 1
  fi
  remaining=$((deadline - SECONDS))
  if (( remaining <= 0 )); then break; fi
  if (( remaining > 5 )); then remaining=5; fi
  if curl --fail --silent --show-error --connect-timeout 2 --max-time "$remaining" "http://$endpoint/healthz"; then
    echo
    if [[ -n "$expected_version" ]]; then
      if ! page="$(curl --fail --silent --show-error --max-time 5 "http://$endpoint/")" ||
        ! grep -Fq "<p class=\"eyebrow\">$expected_version · Network Guardian</p>" <<< "$page"; then
        echo "Dashboard version check failed: expected $expected_version" >&2
        diagnostics
        exit 1
      fi
      echo "Dashboard version verified: $expected_version"
    fi
    echo "Container smoke test passed"
    exit 0
  fi
  sleep 1
done
echo "Container health check timed out" >&2
diagnostics
exit 1
