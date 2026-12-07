import assert from "node:assert/strict";
import { test } from "node:test";
import { sourceModule } from "./source-module.mjs";

const { csvCell, toCsv, buildExport, exportFileName, describeFilters } = sourceModule("lib/export.ts");

test("cells with commas, quotes or line breaks are quoted", () => {
  assert.equal(csvCell("plain"), "plain");
  assert.equal(csvCell("a,b"), '"a,b"');
  assert.equal(csvCell('say "hi"'), '"say ""hi"""');
  assert.equal(csvCell("two\nlines"), '"two\nlines"');
  assert.equal(csvCell(null), "");
  assert.equal(csvCell(undefined), "");
  assert.equal(csvCell(42), "42");
  assert.equal(csvCell(-3), "-3");
  assert.equal(csvCell({ a: 1 }), '"{""a"":1}"');
});

test("text a spreadsheet would run as a formula gets a leading quote", () => {
  for (const text of ["=1+1", "+cmd", "-2+3", "@SUM(A1)", "\tx", "\rx"]) assert.ok(csvCell(text).replace(/^"/, "").startsWith("'"), text);
  assert.equal(csvCell("a=b"), "a=b");
});

test("a CSV has a header, CRLF rows and a byte-order mark", () => {
  const csv = toCsv(["name", "n"], [{ name: "Claude", n: 2 }, { name: "x,y", n: 0 }]);
  assert.equal(csv, "﻿name,n\r\nClaude,2\r\n\"x,y\",0\r\n");
  assert.equal(toCsv(["a"], []), "﻿a\r\n");
});

test("only the listed columns are written, and a missing value is empty", () => {
  assert.equal(toCsv(["a", "b"], [{ a: 1, c: 9 }]), "﻿a,b\r\n1,\r\n");
});

test("JSON keeps nested values that a CSV has to flatten", () => {
  const out = buildExport("json", ["a"], [{ a: 1, detail: { k: "v" } }]);
  assert.equal(out.mime, "application/json");
  assert.deepEqual(JSON.parse(out.text), [{ a: 1, detail: { k: "v" } }]);
  assert.equal(buildExport("csv", ["a"], []).mime, "text/csv;charset=utf-8");
});

test("file names carry the dataset, a UTC time and the format", () => {
  assert.equal(exportFileName("events", "csv", new Date("2026-12-03T10:15:00Z")), "tally-events-2026-12-03T10-15-00Z.csv");
  assert.equal(exportFileName("audit", "json", new Date("2026-01-02T03:04:05.678Z")), "tally-audit-2026-01-02T03-04-05Z.json");
});

test("filters are described in plain text", () => {
  assert.equal(describeFilters([]), "No filters");
  assert.equal(describeFilters(["Last 7 days", false, null, 'search "okta"']), 'Last 7 days · search "okta"');
});
