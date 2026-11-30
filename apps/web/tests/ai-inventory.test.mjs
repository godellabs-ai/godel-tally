import assert from 'node:assert/strict';
import test from 'node:test';
import { sourceModule } from './source-module.mjs';
const { readOverviewParams, overviewSearch, inventoryQuery, activeFilterCount, reviewLabel, defaultFilters } = sourceModule('lib/ai-inventory.ts');

test('earlier overview links keep their meaning', () => {
 const sanctioned=readOverviewParams(new URLSearchParams('view=sanctioned'));
 assert.equal(sanctioned.filters.review,'sanctioned'); assert.equal(sanctioned.view,'map'); assert.equal(sanctioned.status,'sanctioned');
 const queue=readOverviewParams(new URLSearchParams('view=authorization'));
 assert.equal(queue.view,'map'); assert.equal(queue.filters.review,'authorization_queue');
 const queueEvents=readOverviewParams(new URLSearchParams('view=authorization'),'#findings');
 assert.equal(queueEvents.view,'events'); assert.equal(queueEvents.status,'authorization_queue'); assert.equal(queueEvents.filters.review,'');
 assert.equal(readOverviewParams(new URLSearchParams('layout=map')).view,'map');
 assert.equal(readOverviewParams(new URLSearchParams('layout=list')).view,'list');
 const findings=readOverviewParams(new URLSearchParams('view=unsanctioned'),'#findings');
 assert.equal(findings.view,'events'); assert.equal(findings.status,'unsanctioned'); assert.equal(findings.filters.review,'');
 assert.equal(readOverviewParams(new URLSearchParams('q=alice')).filters.q,'alice');
});

test('filters round-trip through the URL and invalid values fall back to defaults', () => {
 const filters={q:'cursor',category:['device','browser'],surface:['device_app','network'],evidence:['installed'],review:'unreviewed',window:7};
 const parsed=readOverviewParams(new URLSearchParams(overviewSearch(filters,'list','abc').slice(1)));
 assert.deepEqual(parsed.filters,filters); assert.equal(parsed.view,'list'); assert.equal(parsed.item,'abc');
 assert.equal(overviewSearch(defaultFilters,'map'),'');
 assert.equal(overviewSearch({...defaultFilters,review:'authorization_queue'},'map'),'?review=authorization_queue');
 const bad=readOverviewParams(new URLSearchParams('review=maybe&window=12'));
 assert.equal(bad.filters.review,''); assert.equal(bad.filters.window,30);
 assert.equal(readOverviewParams(new URLSearchParams(`q=${'x'.repeat(400)}`)).filters.q.length,256);
});

test('API queries carry the window and only selected filters', () => {
 assert.equal(inventoryQuery(defaultFilters),'window_days=30');
 assert.equal(inventoryQuery({...defaultFilters,q:'  claude ',surface:['mcp']},{cursor:'1~a',limit:'50'}),'window_days=30&q=claude&surface=mcp&cursor=1%7Ea&limit=50');
 assert.equal(inventoryQuery({...defaultFilters,category:['cloud','network']}),'window_days=30&category=cloud%2Cnetwork');
 assert.equal(activeFilterCount({...defaultFilters,surface:['mcp','network'],window:90}),3);
 assert.equal(activeFilterCount({...defaultFilters,category:['device'],surface:['mcp']}),2);
});

test('unknown review status is never shown as unsanctioned', () => {
 assert.equal(reviewLabel({sanctioned:null,flagged:false}),'No decision applies');
 assert.equal(reviewLabel({sanctioned:null,status:'authorization_queue'}),'Awaiting decision');
 assert.equal(reviewLabel({sanctioned:false,flagged:false}),'Unsanctioned');
});

test('the items no decision applies to are counted so the status chips add up to All (BUG-053)', () => {
 const { inventoryOnlyCount } = sourceModule('lib/ai-inventory.ts');
 const facets = [{ value: '', label: 'All AI', count: 310 }, { value: 'sanctioned', label: 'Sanctioned', count: 110 }, { value: 'unsanctioned', label: 'Unsanctioned', count: 53 }, { value: 'authorization_queue', label: 'Authorization queue', count: 128 }, { value: 'flagged', label: 'Flagged', count: 1 }];
 assert.equal(inventoryOnlyCount(facets), 19);
 assert.equal(110 + 53 + 128 + inventoryOnlyCount(facets), 310);
 assert.equal(inventoryOnlyCount(undefined), 0);
 assert.equal(inventoryOnlyCount([{ value: '', label: 'All AI', count: 5 }, { value: 'sanctioned', label: 'Sanctioned', count: 5 }]), 0);
});
