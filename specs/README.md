# Specs

Machine-readable contracts.

- `openapi.json`: the HTTP API.
- `*.schema.json`: connector and registry contributions, observations, the local host snapshot and
  integration contracts.
- `connector-capabilities.json`, `runtime-capabilities.json`: what connectors and the runtime support.

`make schemas` regenerates the files derived from the code and `make schema-check` fails when they are
out of date, so change the code and regenerate instead of editing them by hand.
