import assert from 'node:assert/strict';
import test from 'node:test';
import { sourceModule } from './source-module.mjs';
const { connectorRecordSummary } = sourceModule('lib/connector-records.ts');

test('re-read records are not presented as new records', () => {
  // F-018: 6 Bedrock calls re-read on 12 polls showed as "72 records".
  const bedrock = connectorRecordSummary({ records_read_total: 72, accepted_total: 6, deduplicated_total: 66 });
  assert.equal(bedrock.text, '72 records read · 6 new');
  assert.match(bedrock.title, /66 were already seen/);
});

test('a source without re-reads keeps the plain count', () => {
  assert.deepEqual(connectorRecordSummary({ records_read_total: 800, accepted_total: 800, deduplicated_total: 0 }), { text: '800 records' });
  assert.deepEqual(connectorRecordSummary({ records_read_total: 0, accepted_total: 0, deduplicated_total: 0 }), { text: '0 records' });
});
