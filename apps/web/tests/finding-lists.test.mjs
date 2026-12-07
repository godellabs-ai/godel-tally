import assert from "node:assert/strict";
import { test } from "node:test";
import { sourceModule } from "./source-module.mjs";

const { findingListsTruncated, findingEndpointCount, findingUserCount } = sourceModule("lib/finding-lists.ts");
const base = { endpoints: [1, 2], users: [1], destinations: [], connectors: [], workloads: [], clients: [] };

test("a finding page is truncated only when a total exceeds the list it carries", () => {
  assert.equal(findingListsTruncated(base), false);
  assert.equal(findingListsTruncated({ ...base, endpoints_total: 2, users_total: 1 }), false);
  assert.equal(findingListsTruncated({ ...base, endpoints_total: 60 }), true);
  assert.equal(findingListsTruncated({ ...base, clients_total: 3 }), true);
});

test("counts come from the totals and fall back to the list for older servers", () => {
  assert.equal(findingEndpointCount({ ...base, endpoints_total: 60 }), 60);
  assert.equal(findingEndpointCount(base), 2);
  assert.equal(findingUserCount({ ...base, users_total: 9 }), 9);
});

test("a queued finding says which decision is missing (BUG-08)", () => {
  const { missingDecision } = sourceModule("lib/finding-lists.ts");
  const provider = (sanctioned) => ({ name: "Anthropic", sanctioned });
  const model = (sanctioned) => ({ name: "Claude Opus", sanctioned });
  assert.equal(missingDecision({ provider: provider(true), model: model(null) }), "Anthropic is decided. Claude Opus has no decision yet.");
  assert.equal(missingDecision({ provider: provider(null), model: model(true) }), "Anthropic has no decision yet.");
  assert.equal(missingDecision({ provider: provider(null), model: model(null) }), "Neither Anthropic nor Claude Opus has a decision yet.");
  assert.equal(missingDecision({ provider: provider(null), model: null }), "Anthropic has no decision yet.");
  assert.equal(missingDecision({ provider: provider(true), model: model(true) }), null);
});
