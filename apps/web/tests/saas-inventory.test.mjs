import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sourceModule } from './source-module.mjs';
const { eventStatus, eventModels, eventPerson, eventActivity, eventHandoff } = sourceModule('lib/event-stream.ts');
const { estateReviewOptions, entityStatus } = sourceModule('lib/estate.ts');
const { agentPaths, isConfiguration } = sourceModule('lib/agent-estate.ts');
const payload={provider:'generic',tenant_id:'corp',dataset:'seats',scope_kind:'tenant',scope_id:'tenant',scope_key:'scope',entity_key:'seat-1',application_key:'copilot',evidence:{type:'record',value:{type:'seat_assignment',source_id:'seat-1',status:'assigned',application:{name:'GitHub Copilot'},subject:{kind:'user',source_id:'user1',identity:{email:'person@example.test'}}}}};
const event={observation_id:'seat-event',kind:'saas_inventory',observed_at:'2026-10-28T10:00:00Z',received_at:'2026-10-28T10:00:00Z',connector:{instance_id:'source',connector_type:'generic_saas_inventory_v1'},saas:{tenant_key:'corp',application_key:'copilot'},saas_inventory:payload};
test('SaaS seats retain associations without request actors, models or sanction overlays',()=>{
 const row={event,connector:'Inventory',findings:[{status:'unsanctioned',provider:{name:'GitHub'}}],saas_inventory:{state:'reported_present',collection_status:'complete'}};
 assert.equal(eventStatus(row),'saas_inventory');assert.deepEqual(eventModels(row),[]);assert.equal(eventPerson(event),undefined);assert.equal(eventActivity(row),'Seat assignment reported');assert.match(eventHandoff(row),/Associated subjects are not request actors/);
 const record={detail:{kind:'saas_seat',saas_inventory:payload},sanctioned:false,registry_id:'stale-overlay',saas_inventory_context:{state:'no_longer_reported'}};
 assert.equal(entityStatus(record),'No longer reported');assert.equal(estateReviewOptions(record).sanction,false);
 const paths=agentPaths({items:[event],findings:[],sources:[],saas_inventory_states:{'seat-event':row.saas_inventory}});assert.deepEqual(paths[0].nodes.map(n=>n.kind),['organisation','surface','saas_seat','identity']);assert.equal(paths[0].nodes.at(-1).associated,true);assert.equal(isConfiguration(paths[0]),true);
});
test('SaaS collection controls never create map runtimes',()=>{
 const items=['snapshot_page','collection_progress'].map(type=>({...event,observation_id:type,saas_inventory:{...payload,evidence:{type,value:{}}}}));assert.deepEqual(agentPaths({items,findings:[],sources:[]}),[]);
});
