# Local build support only: this image is not published to a registry.
# See docs/DEPLOYMENT.md for the full Docker deployment workflow and
# packaging/README.md for current packaging/distribution status.

# Optional named context containing only the pinned compressed Zig archive.
# A normal standalone build uses this nonempty placeholder stage instead.
FROM scratch AS zig-seed
COPY scripts/zig-checksums.txt /zig-checksums.txt

# debian:bookworm-slim, pinned by digest for reproducible builds.
FROM debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl xz-utils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# Pin to the same Zig version CI builds/tests against (.github/workflows/ci.yml).
ARG ZIG_DOWNLOAD_MIRRORS=""
ARG ZIG_OFFLINE=0
RUN --mount=type=bind,from=zig-seed,target=/zig-seed \
    set -eu; \
    archive="$(sh ./scripts/install-zig.sh --print-cache-path 0.16.0 /opt/zig)"; \
    seed="/zig-seed/$(basename "$archive")"; \
    if [ -f "$seed" ]; then \
        mkdir -p "$(dirname "$archive")"; \
        cp "$seed" "$archive"; \
    fi; \
    zig_dir="$(sh ./scripts/install-zig.sh 0.16.0 /opt/zig)"; \
    ln -s "$zig_dir/zig" /usr/local/bin/zig

# Default "general" TLS profile: pure-Zig native (#649) — no OpenSSL/libcrypto
# build dependency for Tardigrade itself (see docs/TLS_DEPENDENCY_POLICY.md).
# -Dcpu=baseline: this is a native build (BuildKit runs it on whatever host
# arch matches the image target), and Zig's default native build embeds the
# exact CPU features of that build host. A published image has to run on
# whatever host a user's container runtime lands on, not just the builder's
# microarchitecture, so pin the portable baseline explicitly.
RUN zig build -Doptimize=ReleaseFast -Dcpu=baseline

# ── Runtime ───────────────────────────────────────────────────────────────────
FROM debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c AS runtime

# Fixed, documented numeric identity: compose.yaml and scripts/test-docker-image.sh
# pin their tmpfs/ownership checks to these exact values. `useradd --system`
# without an explicit --uid lets the distro allocate whatever's next free,
# which happens to be 999 on the currently pinned base but isn't a contract —
# a future base image refresh could silently break tmpfs ownership.
ARG TARDIGRADE_UID=10001
ARG TARDIGRADE_GID=10001

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid "$TARDIGRADE_GID" tardigrade \
    && useradd --system --uid "$TARDIGRADE_UID" --gid "$TARDIGRADE_GID" \
        --no-create-home --shell /usr/sbin/nologin tardigrade

COPY --from=build /src/zig-out/bin/tardi /usr/local/bin/tardi

RUN mkdir -p /etc/tardigrade /var/lib/tardigrade /run/tardigrade /var/log/tardigrade \
    && chown -R tardigrade:tardigrade /var/lib/tardigrade /run/tardigrade /var/log/tardigrade

USER tardigrade
WORKDIR /var/lib/tardigrade

ENV TARDIGRADE_PID_FILE=/run/tardigrade/tardigrade.pid

EXPOSE 8069/tcp

# Exec form so `tardi` runs as PID 1 and receives SIGTERM/SIGHUP directly from
# `docker stop` / `docker kill -s HUP`, rather than a shell intermediary.
ENTRYPOINT ["/usr/local/bin/tardi"]
CMD ["run", "-c", "/etc/tardigrade/tardigrade.conf"]
