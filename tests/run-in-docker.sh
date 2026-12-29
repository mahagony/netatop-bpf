#!/bin/sh
# Build netatop-bpf in a Debian 13 container and run tests/live_test.py
# against it on the host kernel.
#
#   tests/run-in-docker.sh [live_test.py options]   (default: --heavy)
#
# The container is --privileged with the host's PID namespace, so the BPF
# program is loaded into the running kernel (and removed when the test
# daemon stops) and the daemon sees real host PIDs. Needs a rootful docker
# (docker group membership is enough, no sudo). The repository is mounted
# read-only and built in a copy inside the container.
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=netatop-bpf-test:trixie

docker build -q -t "$IMAGE" - <<'EOF' >/dev/null
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      make clang llvm gcc libc6-dev libelf-dev zlib1g-dev pkg-config \
      python3 atop procps util-linux && \
    rm -rf /var/lib/apt/lists/*
EOF

[ $# -eq 0 ] && set -- --heavy

exec docker run --rm --privileged --pid=host --network=host \
    -v "$REPO":/repo:ro "$IMAGE" sh -euc '
        mountpoint -q /sys/kernel/tracing || mount -t tracefs nodev /sys/kernel/tracing
        mkdir /build
        (cd /repo && tar --exclude=./.output --exclude=./netatop --exclude=./build -cf - .) |
            tar -xf - -C /build
        cd /build
        echo "building..."
        make -j"$(nproc)" >/tmp/build.log 2>&1 || { tail -30 /tmp/build.log; exit 1; }
        exec python3 tests/live_test.py --start ./netatop "$@"
    ' sh "$@"
