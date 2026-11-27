// How a host application that embeds Tally (the Gödel Gate Console) authenticates Tally's API
// requests. The host registers a reader for the bearer token it holds in memory; Tally never
// reads the host's browser storage. The standalone app registers nothing and uses its own
// cookie session.

let readHostToken: (() => string | null) | null = null;

/** Register (or, with `null`, remove) the host's bearer-token reader. */
export function setHostBearerToken(read: (() => string | null) | null) {
  readHostToken = read;
}

/** The host's current bearer token, if a host registered one. */
export function hostBearerToken(): string | null {
  return readHostToken?.() ?? null;
}

/** A host that supplies the bearer token also handles its own session expiry. */
export function hostSuppliesBearerToken() {
  return readHostToken !== null;
}
