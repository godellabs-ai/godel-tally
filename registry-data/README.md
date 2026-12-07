# Registry data

What Tally matches observations against.

- [`source/`](source): the registry source, starting with `00-catalog.yaml`.
- `software-signatures.json`, `extension-signatures.json`, `oauth-signatures.json`, `mcp-catalog.json`:
  signatures and catalogs for installed software, browser extensions, OAuth apps and MCP servers.
- [`dist/`](dist): compiled, versioned bundles.

`make registry-lint` checks the source and `make registry-build` writes a new bundle to `dist/`.
