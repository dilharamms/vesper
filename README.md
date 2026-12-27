# Vesper — Dual-Engine Anti-Detect Browser Control Plane

Deterministic, hexagonal **Rust + Python** control plane for managing browser profiles, constraint-solved personas, AES-256-GCM encrypted secrets, fail-closed networking, atomic SHA-256 snapshots, and dual-engine adapters (Chromium-lineage & Firefox/Gecko-lineage).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full architectural blueprint and milestone roadmap.

## Workspace Layout

- `schemas/` — Spec-first contracts ([persona_v1.json](schemas/jsonschema/persona_v1.json), [control.yaml](schemas/openapi/v1/control.yaml), [engine_ipc.proto](schemas/proto/v1/engine_ipc.proto))
- `crates/domain` — Pure Rust FSM, deterministic DAG/CSP persona solver, hard compatibility matrix, drift hashing (`#![deny(unsafe_code)]`)
- `crates/storage` — SQLite WAL metadata store (`PRAGMA foreign_keys=ON`), AES-256-GCM vault, sandboxed profile isolation, atomic SHA-256 snapshots, redacting tracing (`#![deny(unsafe_code)]`)
- `crates/cli` — `vesper` operator & AI agent CLI for Profile, Vault, and Snapshot CRUD
- `crates/netguard`, `crates/engine-chromium`, `crates/engine-gecko`, `crates/daemon` — Hexagonal ports & adapters for M2–M4
- `python/browser_sdk` — Typed `asyncio` + `pydantic` v2 automation & audit SDK
- `tests/` — Contract, Hypothesis property, and CLI E2E tests

## Quickstart (Milestone 1)

```powershell
# Rust checks & property tests
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# CLI CRUD walkthrough
cargo run -p vesper-cli -- init
cargo run -p vesper-cli -- profile create --name alpha --engine chromium --os windows --seed 42 --country US --timezone America/New_York --locale en-US
cargo run -p vesper-cli -- profile validate alpha
cargo run -p vesper-cli -- profile transition alpha --to validating_proxy --reason "preflight"
cargo run -p vesper-cli -- secret set --name proxy-us --value "socks5://user:pass@127.0.0.1:1080" --profile alpha
cargo run -p vesper-cli -- secret get --name proxy-us
cargo run -p vesper-cli -- snapshot create alpha --mode persist

# Python SDK lints, type checks, and tests
uv sync --extra dev
uv run ruff check python tests
uv run ruff format --check python tests
uv run mypy python
uv run pytest -v
```
