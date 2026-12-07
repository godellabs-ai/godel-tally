import assert from "node:assert/strict";
import { test } from "node:test";
import { sourceModule } from "./source-module.mjs";

const { normalizeCode, askedAgo, refusalMessage } = sourceModule("lib/terminal-login.ts");

test("a typed or pasted code is accepted in any form and nothing else is", () => {
  for (const typed of ["wdjb-mjht", "WDJBMJHT", " wdjb mjht ", "Wdjb-Mjht"]) assert.equal(normalizeCode(typed), "WDJB-MJHT", typed);
  for (const bad of ["", null, undefined, "WDJB", "WDJB-MJH", "WDJB-MJHTT", "AEIO-UAEI", "1234-5678", "WDJB-MJH!", "<script>"]) assert.equal(normalizeCode(bad), null, String(bad));
});

test("how long ago a terminal asked is said in plain words", () => {
  const at = Date.parse("2026-12-05T10:00:00Z");
  assert.equal(askedAgo("2026-12-05T10:00:00Z", at + 5_000), "just now");
  assert.equal(askedAgo("2026-12-05T10:00:00Z", at + 60_000), "1 minute ago");
  assert.equal(askedAgo("2026-12-05T10:00:00Z", at + 180_000), "3 minutes ago");
  // A clock a little behind the server never shows a negative age.
  assert.equal(askedAgo("2026-12-05T10:00:10Z", at), "just now");
  assert.equal(askedAgo("not a date", at), "just now");
});

test("a refusal reads as a next step, never as a status code", () => {
  assert.match(refusalMessage(404), /tally login/);
  assert.match(refusalMessage(429), /Wait a minute/);
  assert.equal(refusalMessage(500, "Server said no"), "Server said no");
  assert.doesNotMatch(refusalMessage(500), /\b500\b/);
});
