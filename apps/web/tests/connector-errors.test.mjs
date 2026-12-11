import assert from 'node:assert/strict';
import test from 'node:test';
import { sourceModule } from './source-module.mjs';
const { connectorErrorReason } = sourceModule('lib/connector-errors.ts');

test('classified pull failures read as an action a person can take', () => {
  assert.match(connectorErrorReason('source_credentials_rejected').message, /rejected the credentials/);
  assert.match(connectorErrorReason('source_permission_denied').message, /permission/);
  assert.match(connectorErrorReason('source_resource_not_found').message, /not found/);
  assert.equal(connectorErrorReason('source_access_denied').severity, 'error');
  assert.equal(connectorErrorReason('source_partial_access_denied').severity, 'warning');
});

test('Falcon failures say which Falcon setting to change', () => {
  assert.match(connectorErrorReason('crowdstrike_credentials_rejected').message, /API client ID and secret/);
  assert.match(connectorErrorReason('crowdstrike_search_permission_denied').message, /NGSIEM Read and NGSIEM Write/);
  assert.match(connectorErrorReason('crowdstrike_search_unavailable').message, /Insight XDR or Next-Gen SIEM/);
  assert.match(connectorErrorReason('crowdstrike_cloud_is_us_gov_1').message, /belongs to the us-gov-1 cloud/);
  assert.match(connectorErrorReason('crowdstrike_cloud_is_eu_1').message, /choose eu-1/);
  // An unknown cloud is named as a code, never as a cloud to choose.
  assert.match(connectorErrorReason('crowdstrike_cloud_is_mars_9').message, /last poll failed/);
});

test('no code means no reason line, and an unknown code is still named', () => {
  assert.equal(connectorErrorReason(null), null);
  assert.equal(connectorErrorReason(''), null);
  const legacy = connectorErrorReason('cloud_network_pull_failed');
  assert.equal(legacy.severity, 'error');
  assert.match(legacy.message, /cloud network pull failed/);
});

const { connectorQuietHint } = sourceModule('lib/connector-errors.ts');
const defender = (records, attempts, health = 'healthy', schedule = 300) => [
  { connector_type: 'microsoft_defender_edr_api_v1', health, records_read_total: records },
  { attempt_count: attempts, schedule_seconds: schedule },
];

test('Defender that has polled for an hour and read nothing says why that may be', () => {
  // F-013: 78 healthy polls with 0 records in a Defender for Business tenant, and no hint.
  const hint = connectorQuietHint(...defender(0, 78));
  assert.equal(hint.severity, 'warning');
  assert.match(hint.message, /Defender for Endpoint Plan 2/);
  assert.match(hint.message, /Defender for Business/);
});

test('a quiet Falcon connector points at event search', () => {
  const hint = connectorQuietHint(
    { connector_type: 'crowdstrike_edr_ngsiem_api_v1', health: 'healthy', records_read_total: 0 },
    { attempt_count: 12, schedule_seconds: 300 },
  );
  assert.equal(hint.severity, 'warning');
  assert.match(hint.message, /Advanced Event Search/);
});

test('no quiet hint while data flows, before an hour of polling, on errors, or for other sources', () => {
  assert.equal(connectorQuietHint(...defender(5610, 1202)), null);
  assert.equal(connectorQuietHint(...defender(0, 11)), null);
  assert.equal(connectorQuietHint(...defender(0, 78, 'error')), null);
  assert.equal(connectorQuietHint(...defender(0, 78, 'paused')), null);
  assert.equal(connectorQuietHint(...defender(0, 3, 'healthy', 3600)), null);
  assert.equal(connectorQuietHint({ connector_type: 'vertex_agent_inventory_v1', health: 'healthy', records_read_total: 0 }, { attempt_count: 500, schedule_seconds: 300 }), null);
  assert.equal(connectorQuietHint(defender(0, 78)[0], undefined), null);
});

const { connectorSourceNote } = sourceModule('lib/connector-errors.ts');

test('flow-log sources say they cannot name AI services on their own', () => {
  // F-024: 1.08 M VPC flow records, healthy, no AI and no explanation.
  for (const type of ['aws_vpc_flow_api_v1', 'gcp_vpc_flow_api_v1', 'azure_vnet_flow_api_v1', 'aws_vpc_flow_fixture_v1']) {
    const note = connectorSourceNote(type);
    assert.equal(note.severity, 'info', type);
    assert.match(note.message, /only IP addresses/);
    assert.match(note.message, /DNS or proxy/);
  }
  assert.equal(connectorSourceNote('generic_dns_logs_v1'), null);
  assert.equal(connectorSourceNote('aws_managed_ai_inventory_api_v1'), null);
});
