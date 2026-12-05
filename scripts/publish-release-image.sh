#!/usr/bin/env bash
# Publish a version once. A retry can reuse the already-published image only
# when its OCI source revision matches the release commit.
set -euo pipefail
: "${IMAGE:?}" "${VERSION:?}" "${RELEASE_COMMIT:?}" "${GITHUB_REPOSITORY:?}" "${GITHUB_OUTPUT:?}"

version_ref="$IMAGE:$VERSION"
error_file="$(mktemp)"
smoke_container=""
cleanup() {
  if [[ -n "$smoke_container" ]]; then
    docker rm -f "$smoke_container" >/dev/null || true
  fi
  rm -f "$error_file"
}
trap cleanup EXIT

# The digest is on the unindented top-level line (not any child manifest).
image_digest() {
  local metadata digest
  metadata="$(docker buildx imagetools inspect "$1")" || return 1
  digest="$(awk '/^Digest:/ { print $2 }' <<< "$metadata")"
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || return 2
  printf '%s\n' "$digest"
}

if digest="$(image_digest "$version_ref" 2>"$error_file")"; then
  echo "Version already exists; verifying its source instead of overwriting it."
else
  status=$?
  # Do not treat authentication or registry/network failures as a missing tag.
  if [[ "$status" != 1 ]] ||
    ! grep -Eiq '(manifest unknown|no such manifest|: not found)$' "$error_file"; then
    cat "$error_file" >&2
    echo "::error::Could not safely determine whether $version_ref exists."
    exit 1
  fi
  docker build \
    --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
    --label "org.opencontainers.image.revision=$RELEASE_COMMIT" \
    --label "org.opencontainers.image.version=$VERSION" \
    --tag "$version_ref" .
  smoke_container="$(docker run -d -p 127.0.0.1::4998 "$version_ref")"
  endpoint="$(docker port "$smoke_container" 4998/tcp)"
  if ! curl --fail --silent --show-error --retry 10 --retry-connrefused \
    --retry-delay 1 --max-time 5 "http://$endpoint/healthz"; then
    docker logs "$smoke_container"
    exit 1
  fi
  docker push "$version_ref"
  digest="$(image_digest "$version_ref")"
fi

exact_ref="$IMAGE@$digest"
docker pull "$exact_ref"
revision="$(docker image inspect \
  --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$exact_ref")"
if [[ "$revision" != "$RELEASE_COMMIT" ]]; then
  echo "::error::$version_ref did not come from $RELEASE_COMMIT. Refusing to overwrite it or promote it."
  exit 1
fi

printf 'digest=%s\n' "$digest" >> "$GITHUB_OUTPUT"
