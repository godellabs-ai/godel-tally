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

test('no code means no reason line, and an unknown code is still named', () => {
  assert.equal(connectorErrorReason(null), null);
  assert.equal(connectorErrorReason(''), null);
  const legacy = connectorErrorReason('cloud_network_pull_failed');
  assert.equal(legacy.severity, 'error');
  assert.match(legacy.message, /cloud network pull failed/);
});
