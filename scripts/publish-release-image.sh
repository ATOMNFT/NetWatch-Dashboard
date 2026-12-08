#!/usr/bin/env bash
# Publish a version once. A retry can reuse the already-published image only
# when its OCI source revision matches the release commit.
set -euo pipefail
: "${IMAGE:?}" "${VERSION:?}" "${RELEASE_COMMIT:?}" "${GITHUB_REPOSITORY:?}" "${GITHUB_OUTPUT:?}"

version_ref="$IMAGE:$VERSION"
error_file="$(mktemp)"
cleanup() {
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
    --build-arg "APP_VERSION=v$VERSION" \
    --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
    --label "org.opencontainers.image.revision=$RELEASE_COMMIT" \
    --label "org.opencontainers.image.version=$VERSION" \
    --tag "$version_ref" .
  bash scripts/smoke-test-image.sh "$version_ref" "v$VERSION"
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
