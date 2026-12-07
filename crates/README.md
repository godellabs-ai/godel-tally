# Crates

The Rust libraries behind the programs in [`apps/`](../apps/README.md).

| Crate | What it does |
| --- | --- |
| [`tally-core`](tally-core) | Stable domain contracts. |
| [`tally-api`](tally-api) | The versioned HTTP API. |
| [`tally-config`](tally-config) | Typed process configuration; secret values redact themselves from `Debug` output. |
| [`tally-connectors`](tally-connectors) | The connector SDK, deterministic admission batches and privacy-safe file import. |
| [`tally-host-sensor`](tally-host-sensor) | Local-host AI discovery: finds AI used or installed on this computer. See [local host privacy](../docs/local-host-privacy.md). |
| [`tally-registry`](tally-registry) | Registry source, compiled bundle, overlay and matching contracts. |
| [`tally-detect`](tally-detect) | Deterministic observation-to-registry matching. |
| [`tally-resolve`](tally-resolve) | Deterministic, evidence-linked stable-identity resolution. |
| [`tally-risk`](tally-risk) | Versioned, deterministic policy-pack evaluation. |
| [`tally-provenance`](tally-provenance) | Canonical evidence digests. |
| [`tally-store-postgres`](tally-store-postgres) | PostgreSQL-backed durable state for the registry, findings, connectors and audit. |
| [`tally-observation-buffer`](tally-observation-buffer) | Observation storage: ClickHouse in production, an in-memory adapter for tests. |
| [`tally-testkit`](tally-testkit) | Deterministic fixtures shared by tests. |
