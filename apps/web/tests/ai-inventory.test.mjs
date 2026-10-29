import assert from 'node:assert/strict';
import test from 'node:test';
import { sourceModule } from './source-module.mjs';
const { readOverviewParams, overviewSearch, inventoryQuery, activeFilterCount, reviewLabel, defaultFilters } = sourceModule('lib/ai-inventory.ts');

test('earlier overview links keep their meaning', () => {
 const sanctioned=readOverviewParams(new URLSearchParams('view=sanctioned'));
 assert.equal(sanctioned.filters.review,'sanctioned'); assert.equal(sanctioned.view,'list'); assert.equal(sanctioned.status,'sanctioned');
 assert.equal(readOverviewParams(new URLSearchParams('view=authorization')).view,'events');
 assert.equal(readOverviewParams(new URLSearchParams('view=authorization')).status,'authorization_queue');
 const findings=readOverviewParams(new URLSearchParams('view=unsanctioned'),'#findings');
 assert.equal(findings.view,'events'); assert.equal(findings.status,'unsanctioned'); assert.equal(findings.filters.review,'');
 assert.equal(readOverviewParams(new URLSearchParams('q=alice')).filters.q,'alice');
});

test('filters round-trip through the URL and invalid values fall back to defaults', () => {
 const filters={q:'cursor',surface:['device_app','network'],evidence:['installed'],review:'unreviewed',window:7};
 const parsed=readOverviewParams(new URLSearchParams(overviewSearch(filters,'map','abc').slice(1)));
 assert.deepEqual(parsed.filters,filters); assert.equal(parsed.view,'map'); assert.equal(parsed.item,'abc');
 assert.equal(overviewSearch(defaultFilters,'list'),'');
 const bad=readOverviewParams(new URLSearchParams('review=maybe&window=12'));
 assert.equal(bad.filters.review,''); assert.equal(bad.filters.window,30);
 assert.equal(readOverviewParams(new URLSearchParams(`q=${'x'.repeat(400)}`)).filters.q.length,256);
});

test('API queries carry the window and only selected filters', () => {
 assert.equal(inventoryQuery(defaultFilters),'window_days=30');
 assert.equal(inventoryQuery({...defaultFilters,q:'  claude ',surface:['mcp']},{cursor:'1~a',limit:'50'}),'window_days=30&q=claude&surface=mcp&cursor=1%7Ea&limit=50');
 assert.equal(activeFilterCount({...defaultFilters,surface:['mcp','network'],window:90}),3);
});

test('unknown review status is never shown as unsanctioned', () => {
 assert.equal(reviewLabel({sanctioned:null,flagged:false}),'Not reviewed');
 assert.equal(reviewLabel({sanctioned:false,flagged:false}),'Unsanctioned');
});
