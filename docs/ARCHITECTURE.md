# Feature & Architecture Specification: Dual-Engine Anti-Detect Browser Control Plane (Rust + Python)

- **Document Version:** 1.0.0
- **Target Audience:** AI Coding Agents, Systems Engineers, Automation Architects
- **Architecture Style:** Hexagonal / Clean Architecture + Event-Sourced Control Plane + Adapter-Backed Dual Engines
- **Engines Supported:** Chromium-lineage (e.g., Patchright/CDP-patched Chrome or future Chromium fork) and Firefox-lineage (e.g., Camoufox / Camoucat C++-patched Gecko)

---

## 1. System Objectives & Non-Goals

### 1.1 Objectives
1. Provide a deterministic, auditable **Rust control plane** that manages browser profiles, encrypted secrets, proxy enforcement, process lifecycles, and machine-verified persona consistency.
2. Provide a **Python automation & orchestration layer** (`asyncio`, `pydantic`, typed IPC/gRPC/HTTP clients) for workflows, cookie warming, audits, and agent tool calls.
3. Enforce **fail-closed networking** so no profile can launch or emit traffic without matching proxy/DNS/locale invariants.
4. Separate **engine adapters** behind strict traits/protocols so swapping Chromium/Patchright or Firefox/Camoufox does not leak engine specifics into domain logic.

### 1.2 Non-Goals
- Rewriting Blink or Gecko from scratch in Rust.
- Bypassing authentication, MFA, or terms-of-service controls on behalf of users.
- Storing plaintext credentials, cookies, or proxy auth tokens in logs or stdout.

---

## 2. Architectural Blueprint ("Machine Methods")

Use **Ports & Adapters (Hexagonal Architecture)** paired with **State Machines**, **Deterministic Constraint Solvers**, and **Property/Invariant Verification**:

```text
+-------------------------------------------------------------------+
|                        AI Agent / CLI / UI                        |
+---------------------------------+---------------------------------+
                                  | OpenAPI / gRPC / MCP
                                  v
+-------------------------------------------------------------------+
|                 RUST CONTROL PLANE (core-daemon)                  |
|  +--------------------+  +-------------------+  +--------------+  |
|  | Persona Constraint |  | Profile State     |  | Secret Vault |  |
|  | Solver (CSP/SAT)   |  | Machine (FSM)     |  | (AES-256-GCM)|  |
|  +---------+----------+  +---------+---------+  +-------+------+  |
|            |                       |                    |         |
|            +-----------+-----------+--------------------+         |
|                        |                                          |
|            +-----------v-----------+  +-----------------------+   |
|            | EngineAdapter Trait   |  | Fail-Closed Net Guard |   |
|            | (Chromium / Gecko)    |  | (Proxy/DNS/Geo Gate)  |   |
|            +----+-------------+----+  +-----------+-----------+   |
|                 |             |                   |               |
+-----------------|-------------|-------------------|---------------+
                  |             |                   |
         +--------v---+   +-----v--------+   +------v-------+
         | Patchright / |   | Camoufox /   |   | Local Proxy  |
         | Chromium   |   | Gecko Binary |   | Sidecar      |
         +------------+   +--------------+   +--------------+
                                  ^
                                  | Typed RPC / WS
+---------------------------------+---------------------------------+
|                PYTHON WORKER LAYER (automation-sdk)               |
|  Async Task Runner | Behavior Models | Fingerprint Audit Harness   |
+-------------------------------------------------------------------+
```

### 2.1 Machine Methods Mandated in Code
- **Finite State Machines (FSM):** Every profile, session, and proxy lease MUST transition through explicit states (`Created -> ValidatingProxy -> ProvisioningStorage -> Ready -> Running -> Draining -> Snapshotting -> Stopped | Faulted`). Invalid transitions MUST be compile-time or runtime rejected.
- **Constraint Satisfaction / Persona Graph:** Fingerprint attributes MUST be generated from a DAG/CSP validator—never independent random rolls—so `(OS, Kernel, GPU, WebGL, Fonts, Viewport, Locale, Timezone, TLS/JA4)` have zero contradictions.
- **Content-Addressed & Transactional Storage:** SQLite (WAL mode, `PRAGMA foreign_keys=ON`) for metadata + atomic snapshot manifests (SHA-256 hashes) for profile directories.
- **Lease-Based Resource Concurrency:** Semaphores/leases for browser launches, proxy concurrency caps, and GPU/VRAM budgets.
- **Differential & Metamorphic Testing:** Automated invariants comparing Main Thread vs. WebWorker/SharedWorker/ServiceWorker values and Pre-Snapshot vs. Post-Restore storage hashes.

---

## 3. Phased Delivery Milestones

| Milestone | Scope | Exit Criteria |
| --- | --- | --- |
| **M1: Core & Vault** | `domain` FSM + CSP, `storage` SQLite + vault, CLI CRUD | Invalid personas rejected; encrypted round-trip & redaction tests pass. |
| **M2: NetGuard & Single Engine** | Proxy pre-flight, fail-closed lease, 1 engine adapter + Python SDK | Zero IP/geo mismatch launches; crash/TTL cleanup verified. |
| **M3: Dual-Engine Parity** | 2nd engine adapter, atomic snapshots, audit harness | Main/Worker parity suite green across both engines. |
| **M4: Hardening & Agent API** | Idempotency, metrics, MCP/gRPC bridge, CI rebase checks | Soak test (24h+) with zero leaked child processes or DB locks. |
