#!/bin/bash
# Run the end-to-end tests in a container for every supported release (needs Docker).
#   tests/matrix.sh                    all releases
#   tests/matrix.sh ubuntu:24.04       just one
#   DOCKER_ARGS="--network host" tests/matrix.sh   when container DNS is broken
set -u
cd "$(dirname "$0")/.." || exit 2
IMAGES=${*:-ubuntu:20.04 ubuntu:22.04 ubuntu:24.04 ubuntu:26.04 debian:12 debian:13}
fail=0
for img in $IMAGES; do
  echo "######## $img"
  # shellcheck disable=SC2086  # DOCKER_ARGS is a list, e.g. DOCKER_ARGS="--network host"
  if docker run --rm ${DOCKER_ARGS:-} -v "$PWD:/src:ro" "$img" bash /src/tests/run-tests.sh > "/tmp/sak-test-${img/:/-}.log" 2>&1; then
    tail -n 1 "/tmp/sak-test-${img/:/-}.log"
  else
    fail=1; grep -E 'FAIL|failed' "/tmp/sak-test-${img/:/-}.log" | tail -n 30
  fi
done
exit $fail
