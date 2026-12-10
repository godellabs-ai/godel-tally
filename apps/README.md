# Apps

Programs you run. Libraries they share live in [`crates/`](../crates/README.md).

| Folder | What it is |
| --- | --- |
| [`tallyd`](tallyd) | The server: API, authentication, connector worker, registry and upgrade runtime, with the web console embedded. Started as `tally` (the installer's link), the same binary is the command line. |
| [`tally-terminal`](tally-terminal) | The `tally` command line and terminal console. It uses the same authenticated HTTP APIs as the web console. |
| [`web`](web) | The Next.js web console. It is built into `tallyd` for production. |
| [`tally-collector`](tally-collector) | The reusable connector runtime. |
| [`tally-registry`](tally-registry) | Builds and lints the AI registry and generates the schemas in [`specs/`](../specs/README.md). |
| [`tally-upgrade`](tally-upgrade) | Host-local Tally-to-Gödel Gate upgrade execution and reviewed maintenance actions. |

To build and run from source, see the [development setup](https://godel-labs.ai/docs/tally/development).
