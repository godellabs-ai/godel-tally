// Regenerate connector-schemas.json from the web console's connector setup dialog, so the TUI
// asks for exactly the same fields. Run from the repository root:
//
//     node apps/tally-terminal/assets/extract_connector_schemas.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "../../..");
const source = readFileSync(join(root, "apps/web/components/connector-config-modal.tsx"), "utf8");
const start = source.indexOf("export const CONNECTOR_SCHEMAS");
const open = source.indexOf("= {", start) + 2;
// The object literal ends at the first top-level "};" after it.
let depth = 0, end = open, quote = null;
for (let i = open; i < source.length; i++) {
  const c = source[i];
  if (quote) { if (c === "\\") { i++; continue; } if (c === quote) quote = null; continue; }
  if (c === '"' || c === "'" || c === "`") { quote = c; continue; }
  if (c === "{") depth++;
  if (c === "}" && --depth === 0) { end = i + 1; break; }
}
const literal = source.slice(open, end);
const catalog = JSON.parse(readFileSync(join(here, "connector-catalog.json"), "utf8"));
const definitions = Object.fromEntries(catalog.items.map(item => [item.schema_id, { schemaId: item.schema_id }]));
const schemas = vm.runInNewContext(`(${literal})`, {
  getConnectorDefinitionBySchemaId: id => definitions[id] ?? { schemaId: id },
});
const out = {};
for (const [id, schema] of Object.entries(schemas)) {
  out[id] = {
    source_kind: schema.source_kind,
    adapter: schema.adapter ?? null,
    upload_adapter: schema.uploadAdapter ?? null,
    permissions: schema.permissions ?? [],
    authentication: schema.authentication ?? null,
    fields: (schema.fields ?? []).map(f => ({
      name: f.name, label: f.label, type: f.type, options: f.options ?? [],
      default: f.defaultValue ?? null, help: f.help ?? null, placeholder: f.placeholder ?? null,
      optional: Boolean(f.optional), hidden: Boolean(f.hidden), section: f.section ?? null,
      min: f.min ?? null, max: f.max ?? null, max_bytes: f.maxBytes ?? null,
    })),
  };
}
writeFileSync(join(here, "connector-schemas.json"), JSON.stringify(out, null, 1) + "\n");
console.log(`${Object.keys(out).length} connector schemas`);
