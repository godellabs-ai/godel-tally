import assert from "node:assert/strict";
import { test } from "node:test";
import { sourceModule } from "./source-module.mjs";

const { runLocalHostSelfScan } = sourceModule("lib/tally.ts");

test("an error from tallyd's own checks is shown as its sentence, not as raw JSON", async () => {
  const originalFetch = globalThis.fetch;
  const message = "Invalid request origin. Open Tally at https://localhost:2357 (this page is at https://127.0.0.1:2357), or set TALLY_URL to the address you use.";
  try {
    globalThis.fetch = async () => Response.json({ error: message }, { status: 403 });
    assert.deepEqual(await runLocalHostSelfScan(), { ok: false, error: message });
  } finally {
    globalThis.fetch = originalFetch;
  }
});
