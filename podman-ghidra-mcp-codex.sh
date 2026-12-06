
#!/usr/bin/env bash
# podman-ghidra-mcp.sh — run GhidraMCP headless in rootless Podman
# and register it with OpenAI Codex CLI.
#
# Layout:
#   pod "ghidra-mcp" --network none
#     ghidra-mcp-server: headless Ghidra, HTTP on 127.0.0.1:8089
#     Codex launches a temporary bridge container over MCP stdio.
#
# Host directories:
#   ./binaries        -> /binaries (read-only)
#   ./ghidra-projects -> /projects (read-write)
#
# Usage:
#   ./podman-ghidra-mcp.sh build
#   ./podman-ghidra-mcp.sh up
#   ./podman-ghidra-mcp.sh register
#   ./podman-ghidra-mcp.sh install
#   ./podman-ghidra-mcp.sh status|logs|down
#
# Options:
#   --dry-run  Print commands without executing them.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${REPO_DIR:-$SCRIPT_DIR/ghidra-mcp}"
BINARIES_DIR="${BINARIES_DIR:-$SCRIPT_DIR/binaries}"
PROJECTS_DIR="${PROJECTS_DIR:-$SCRIPT_DIR/ghidra-projects}"

POD="ghidra-mcp"
SERVER="ghidra-mcp-server"
SERVER_IMAGE="localhost/ghidra-mcp-headless:latest"
BRIDGE_IMAGE="localhost/ghidra-mcp-bridge:latest"
MCP_NAME="ghidra"
PORT=8089
MEMORY="6g"
JAVA_OPTS="-Xmx4g -XX:+UseG1GC"

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
    DRY_RUN=1
    shift
fi
CMD="${1:-}"

log()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33mWARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

run() {
    printf '  $'
    printf ' %q' "$@"
    printf '\n'
    [[ $DRY_RUN -eq 1 ]] || "$@"
}

command -v podman >/dev/null || die "podman is not installed"

# ---------------------------------------------------------------------------
cmd_build() {
    [[ -f "$REPO_DIR/docker/Dockerfile" ]] ||
        die "ghidra-mcp repo not found at $REPO_DIR"

    log "Pulling base images"
    run podman pull docker.io/library/eclipse-temurin:21-jdk
    run podman pull docker.io/library/python:3.12-slim

    log "Building Ghidra server image"
    run podman build --format docker \
        -f "$REPO_DIR/docker/Dockerfile" \
        -t "$SERVER_IMAGE" "$REPO_DIR"

    log "Building MCP bridge image"
    run podman build --format docker \
        -f "$REPO_DIR/docker/Dockerfile.bridge" \
        -t "$BRIDGE_IMAGE" "$REPO_DIR"
}

# ---------------------------------------------------------------------------
cmd_up() {
    if [[ $DRY_RUN -eq 0 ]]; then
        podman image exists "$SERVER_IMAGE" ||
            die "server image missing; run '$0 build' first"
    fi

    run mkdir -p "$BINARIES_DIR" "$PROJECTS_DIR"

    if [[ $DRY_RUN -eq 1 ]]; then
        log "Dry run: would create/start pod and server as needed"
        run podman pod create --name "$POD" \
            --network none --userns keep-id
        run podman run -d --name "$SERVER" --pod "$POD" \
            --memory "$MEMORY" \
            --cap-drop ALL --security-opt no-new-privileges \
            -e GHIDRA_MCP_BIND_ADDRESS=127.0.0.1 \
            -e GHIDRA_MCP_PORT="$PORT" \
            -e JAVA_OPTS="$JAVA_OPTS" \
            -v "$BINARIES_DIR:/binaries:ro" \
            -v "$PROJECTS_DIR:/projects" \
            "$SERVER_IMAGE"
        return
    fi

    if podman pod exists "$POD"; then
        echo "Pod '$POD' already exists"
    else
        log "Creating isolated pod '$POD'"
        [[ "$(id -u)" == 1000 ]] ||
            warn "Your UID is $(id -u), not 1000; check project-directory permissions"

        run podman pod create --name "$POD" \
            --network none --userns keep-id
    fi

    if podman container exists "$SERVER"; then
        log "Starting existing server container"
        run podman start "$SERVER"
    else
        log "Starting headless Ghidra server"
        run podman run -d --name "$SERVER" --pod "$POD" \
            --memory "$MEMORY" \
            --cap-drop ALL --security-opt no-new-privileges \
            -e GHIDRA_MCP_BIND_ADDRESS=127.0.0.1 \
            -e GHIDRA_MCP_PORT="$PORT" \
            -e JAVA_OPTS="$JAVA_OPTS" \
            -v "$BINARIES_DIR:/binaries:ro" \
            -v "$PROJECTS_DIR:/projects" \
            "$SERVER_IMAGE"
    fi

    log "Waiting for Ghidra health check (up to 3 minutes)"
    for _ in $(seq 1 90); do
        if podman exec "$SERVER" \
            curl -sf "http://127.0.0.1:$PORT/mcp/health" \
            >/dev/null 2>&1; then
            echo "Ghidra server is healthy."
            return
        fi
        sleep 2
    done

    die "Server did not become healthy; check '$0 logs'"
}

# ---------------------------------------------------------------------------
cmd_register() {
    command -v codex >/dev/null ||
        die "Codex CLI not found on PATH; install Codex CLI first"

    log "Registering MCP server '$MCP_NAME' with Codex CLI (user-wide)"

    if [[ $DRY_RUN -eq 1 ]]; then
        run codex mcp remove "$MCP_NAME"
        run codex mcp add "$MCP_NAME" -- \
            podman run --rm -i --pod "$POD" \
                --cap-drop ALL --security-opt no-new-privileges \
                -e "GHIDRA_MCP_URL=http://127.0.0.1:$PORT" \
                "$BRIDGE_IMAGE" --transport stdio
        return
    fi

    # Remove the previous entry if it exists. Ignore only the "not found"
    # case so unexpected Codex errors are not silently hidden.
    if codex mcp get "$MCP_NAME" >/dev/null 2>&1; then
        warn "MCP server '$MCP_NAME' already exists; replacing it"
        run codex mcp remove "$MCP_NAME"
    fi

    run codex mcp add "$MCP_NAME" -- \
        podman run --rm -i --pod "$POD" \
            --cap-drop ALL --security-opt no-new-privileges \
            -e "GHIDRA_MCP_URL=http://127.0.0.1:$PORT" \
            "$BRIDGE_IMAGE" --transport stdio

    log "Registered MCP server. Current Codex MCP configuration:"
    codex mcp get "$MCP_NAME"
}

# ---------------------------------------------------------------------------
cmd_status() {
    podman pod ps --filter "name=^${POD}$"
    podman ps -a --pod --filter "pod=$POD"

    if podman container exists "$SERVER" &&
        podman exec "$SERVER" \
            curl -sf "http://127.0.0.1:$PORT/mcp/health"; then
        echo
        echo "Ghidra server is healthy."
    else
        echo "Ghidra server is not healthy."
    fi

    if command -v codex >/dev/null; then
        echo
        codex mcp list
    fi
}

# ---------------------------------------------------------------------------
cmd_down() {
    log "Stopping and removing pod '$POD' (images and projects are kept)"
    run podman pod rm -f "$POD"
}

case "$CMD" in
    build)    cmd_build ;;
    up)       cmd_up ;;
    register) cmd_register ;;
    install)  cmd_build; cmd_up; cmd_register ;;
    status)   cmd_status ;;
    logs)     podman logs -f "$SERVER" ;;
    down)     cmd_down ;;
    *)
        sed -n '2,25p' "$0"
        exit 2
        ;;
esac

if [[ "$CMD" == install || "$CMD" == up ]]; then
    cat <<EOF

Next steps:
  - Put binaries to analyze in: $BINARIES_DIR
  - Projects persist in: $PROJECTS_DIR
  - Start Codex and run /mcp to inspect the configured MCP servers.
  - Ask Codex to import /binaries/<name> into a Ghidra project under /projects.
  - The pod does not restart on reboot; run '$0 up' again.
EOF
fi
