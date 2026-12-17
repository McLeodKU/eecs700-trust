# EECS 700 project: binary analysis with Ghidra MCP

This repo reverse-engineers binaries with headless Ghidra driven through
Claude Code or Codex, using [GhidraMCP](https://github.com/bethington/ghidra-mcp)
running in rootless Podman.

## Contents

| Path | What it is |
|---|---|
| `podman-ghidra-mcp.sh` | Builds and runs the Ghidra MCP containers and registers them with Claude Code |
| `podman-ghidra-mcp-codex.sh` | Same, but registers the MCP server with the Codex CLI |
| `ghidra-mcp/` | Upstream GhidraMCP source (git submodule), used to build the images |
| `prompts/` | Prompts given to Claude Code and Codex for each experiment |
| `binaries/juliet-study/` | Juliet test-suite binaries, reconstructions and results |
| `binaries/apache2-study/` | Debian Apache httpd 2.4.x binaries, reconstructions and results |
| `binaries/php-study/` | Apache images paired with same-era PHP, scanned with nuclei |
| `binaries/mariadb-study/` | Apache images paired with same-era MariaDB, scanned with nuclei |
| `binaries/collect_lamp_metrics.py` | Collects per-run metrics for the Apache and PHP experiments into one CSV |
| `binaries/lamp_q2_exec.py`, `binaries/lamp-q2-analyze.sh` | Builds and runs the Apache/PHP Q2 Rust ports (inside the Juliet container) |

Ghidra project databases (`ghidra-projects/`) and bulk downloads that the
study scripts re-create (e.g. `binaries/apache2-study/build/`) are not tracked.
The study folders under `binaries/` are tracked.

## Setup

Requirements: Podman (rootless), the `claude` or `codex` CLI, and network access during the build.

```sh
git clone --recurse-submodules <this repo>
cd eecs700-project
./podman-ghidra-mcp.sh install         # build images, start the pod, register with Claude Code
./podman-ghidra-mcp-codex.sh install   # or: register with Codex instead
```

If you cloned without `--recurse-submodules`, `ghidra-mcp/` will be empty and
the build fails with "ghidra-mcp repo not found". Fetch it first:

```sh
git submodule update --init
```

You can also run the steps one at a time: `build`, `up`, `register`. Other
commands: `status`, `logs`, `down`. Add `--dry-run` before a command to print
what it would run without running it.

The pod has no network access (loopback only), so it is safe for untrusted
binaries. It does not start on its own after a reboot; run
`./podman-ghidra-mcp.sh up` again.

## Analyzing a binary - Claude code

1. Copy the file into `binaries/`. (Denote if obfuscation was applied or not)
2. Start Claude Code from this directory and check that `ghidra` shows as connected in `/mcp`.
3. Import the file by its **container** path, `/binaries/<name>`, not by the host path.

| Host | Container |
|---|---|
| `./binaries` | `/binaries` (read-only) |
| `./ghidra-projects` | `/projects` (read-write) |

## Prompts

The prompts used for each experiment are in [`prompts/`](prompts/), one per
agent, target and question:

| Agent | Prompts |
|---|---|
| Claude Code | [`prompts/claude_prompt_*.txt`](prompts/) (Juliet, Juliet Rust, Apache, PHP, MariaDB) |
| Codex | [`prompts/codex_prompt_*.txt`](prompts/) (Juliet, Juliet Rust) |

## Dataset of vulnerable programs

- **Juliet** (NIST SARD test suite): see [`binaries/juliet-study/`](binaries/juliet-study/README.md)
- **Apache httpd** (Debian-built 2.4.x binaries with known CVEs): see [`binaries/apache2-study/`](binaries/apache2-study/README.md)
