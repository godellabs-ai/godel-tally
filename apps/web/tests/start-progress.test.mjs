import assert from "node:assert/strict";
import { test } from "node:test";
import { sourceModule } from "./source-module.mjs";

const { startSteps } = sourceModule("lib/start-progress.ts");
const facts = (over = {}) => ({ admin: true, connectors: [], inventoryTotal: 0, decided: 0, ...over });
const done = (steps) => Object.fromEntries(steps.map((s) => [s.id, s.done]));

test("progress comes from what exists, not from clicks (BUG-054)", () => {
  assert.deepEqual(done(startSteps(facts())), { connect: false, scan: false, review: false, decide: false });
  const connected = [{ connector_type: "okta_v1" }, { connector_type: "demo", sample: true }];
  assert.equal(done(startSteps(facts({ connectors: connected })))["connect"], true);
  assert.equal(done(startSteps(facts({ connectors: [{ connector_type: "demo", sample: true }] })))["connect"], false, "sample data is not a connected source");
  assert.equal(done(startSteps(facts({ connectors: [{ connector_type: "local_host_v1" }] })))["connect"], false, "a scanned computer is the scan step, not a discovery source");
  assert.equal(done(startSteps(facts({ connectors: [{ connector_type: "local_host_v1" }] })))["scan"], true);
  assert.equal(done(startSteps(facts({ inventoryTotal: 3 })))["review"], true);
  assert.equal(done(startSteps(facts({ decided: 1 })))["decide"], true);
});

test("members only see steps they can act on, and the scan comes first on the Start page", () => {
  assert.deepEqual(startSteps(facts({ admin: false })).map((s) => s.id), ["review"]);
  assert.deepEqual(startSteps(facts()).map((s) => s.id), ["scan", "connect", "review", "decide"]);
  assert.equal(startSteps(facts()).find((s) => s.id === "scan").href, "/start#scan-this-computer");
});

test("unknown state is not reported as done", () => {
  const unknown = startSteps({ admin: true, connectors: null, inventoryTotal: null, decided: null });
  assert.ok(unknown.every((s) => s.done === false));
});

test("evaluation data does not tick review or decide (BUG-05)", () => {
  const sample = [{ connector_type: "demo", sample: true }];
  const evaluating = done(startSteps(facts({ connectors: sample, inventoryTotal: 258, decided: 124 })));
  assert.deepEqual(evaluating, { connect: false, scan: false, review: false, decide: false });
  const withScan = done(startSteps(facts({ connectors: [...sample, { connector_type: "local_host_v1" }], inventoryTotal: 258, decided: 124 })));
  assert.equal(withScan["review"], true, "a real scan makes the totals count");
  assert.equal(withScan["decide"], true);
  const withSource = done(startSteps(facts({ connectors: [...sample, { connector_type: "okta_v1" }], inventoryTotal: 258, decided: 124 })));
  assert.equal(withSource["review"], true);
});
