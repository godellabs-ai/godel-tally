import assert from "node:assert/strict";
import { test } from "node:test";
import { sourceModule } from "./source-module.mjs";

const { safeReturnPath, authFetch } = sourceModule("lib/session.ts");
const { setHostBearerToken } = sourceModule("lib/host-auth.ts");
const { tallyFetch } = sourceModule("lib/tally.ts");
const origin = "https://tally.example.test";

test("return paths normalize browser URLs before rejecting external navigation", () => {
  for (const next of [null, "https://other.example", "javascript:alert(1)", "//other.example", "/\\other.example", "/\t/other.example", "/\n/other.example", "/\r/other.example", "/signin?next=/users", "/users/../signin", "/%2e%2e/signin", "/.//other.example", "//[invalid"]) {
    assert.equal(safeReturnPath(next, origin), "/", JSON.stringify(next));
  }
  assert.equal(safeReturnPath("/users?filter=active#invites", origin), "/users?filter=active#invites");
  assert.equal(safeReturnPath("/registry/../users", origin), "/users");
});

test("account expiry preserves the full return view and respects host authentication", async () => {
  const originalFetch = globalThis.fetch, originalWindow = globalThis.window;
  const redirects = [];
  // Browser storage is never consulted: a host's token comes only from the registered reader.
  globalThis.window = { location: { origin, pathname: "/users", search: "?filter=active", hash: "#invites", assign: url => redirects.push(url) }, localStorage: { getItem: () => { throw new Error("localStorage read"); } } };
  try {
    globalThis.fetch = async () => Response.json({ error: "Session expired" }, { status: 401 });
    assert.equal((await authFetch("invitations", { method: "POST" })).status, 401);
    assert.deepEqual(redirects, [`${origin}/signin?next=%2Fusers%3Ffilter%3Dactive%23invites`]);
    setHostBearerToken(() => "host-token");
    await authFetch("me");
    assert.equal(redirects.length, 1);
    setHostBearerToken(null);
    globalThis.fetch = async () => Response.json({ error: "Current password is incorrect" }, { status: 400 });
    await authFetch("me/password", { method: "POST" });
    assert.equal(redirects.length, 1);
  } finally { setHostBearerToken(null); globalThis.fetch = originalFetch; globalThis.window = originalWindow; }
});

test("Tally API requests carry the host's in-memory bearer token, and the host handles expiry", async () => {
  const originalFetch = globalThis.fetch, originalWindow = globalThis.window;
  const redirects = [], sent = [];
  globalThis.window = { location: { origin, pathname: "/inventory", search: "", hash: "", assign: url => redirects.push(url) }, localStorage: { getItem: () => { throw new Error("localStorage read"); } } };
  globalThis.fetch = async (url, init) => { sent.push({ url, authorization: new Headers(init.headers).get("authorization") }); return Response.json({}, { status: 401 }); };
  try {
    // Standalone: no host token, and an ended cookie session returns to Tally's sign-in.
    await tallyFetch("/findings");
    assert.deepEqual(sent.at(-1), { url: "/api/v1/tally/findings", authorization: null });
    assert.equal(redirects.length, 1);
    // Embedded: the host's current token is read on every request; the host owns sign-in.
    let current = "first-token";
    setHostBearerToken(() => current);
    await tallyFetch("/findings");
    current = "renewed-token";
    await tallyFetch("/findings", { headers: { authorization: "Bearer explicit" } });
    await tallyFetch("/scans");
    assert.deepEqual(sent.slice(1).map(request => request.authorization), ["Bearer first-token", "Bearer explicit", "Bearer renewed-token"]);
    current = null;
    await tallyFetch("/scans");
    assert.equal(sent.at(-1).authorization, null);
    assert.equal(redirects.length, 1, "a host's 401 does not navigate to Tally's sign-in");
  } finally { setHostBearerToken(null); globalThis.fetch = originalFetch; globalThis.window = originalWindow; }
});
