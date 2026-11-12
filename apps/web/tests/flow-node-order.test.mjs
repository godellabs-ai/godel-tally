import assert from "node:assert/strict";
import { test } from "node:test";
import { sourceModule } from "./source-module.mjs";

const { compareFlowNodes } = sourceModule("lib/flow-node-order.ts");
const node = (name, value, paths, bottom = false) => ({ name, value, pathIds: new Set(paths), bottom });
const sort = (nodes, preferred = []) => [...nodes].sort((a, b) => compareFlowNodes(a, b, new Set(preferred), n => n.bottom));

test("preferred paths surface quieter users and their connected nodes without altering counts", () => {
  const nodes = [node("busy", 100, [0]), node("preferred", 2, [1]), node("shared", 5, [0, 1])];
  assert.deepEqual(sort(nodes, [1]).map(n => [n.name, n.value]), [["shared", 5], ["preferred", 2], ["busy", 100]]);
  assert.deepEqual(nodes.map(n => n.name), ["busy", "preferred", "shared"]);
});

test("default count ordering and absent-value placement are preserved", () => {
  const nodes = [node("quiet", 1, [0]), node("busy", 100, [1]), node("absent", 1000, [0], true)];
  assert.deepEqual(sort(nodes).map(n => n.name), ["busy", "quiet", "absent"]);
  assert.deepEqual(sort(nodes, [0]).map(n => n.name), ["quiet", "busy", "absent"]);
});
