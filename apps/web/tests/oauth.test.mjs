import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sourceModule } from './source-module.mjs';
const { eventStatus, eventModels, eventActivity, eventPerson, eventHandoff } = sourceModule('lib/event-stream.ts');
const { estateReviewOptions, entityStatus } = sourceModule('lib/estate.ts');
const { agentPaths } = sourceModule('lib/agent-estate.ts');
const oauth = { provider:'entra', tenant_id:'tenant', dataset:'delegated_grants', scope_key:'scope', entity_key:'grant', application_key:'client', application:{name:'ChatGPT',client_id:'client',signature_id:'openai',signature_version:'2026-10-28.1',match_basis:'application_name'}, evidence:{type:'grant',permissions:['User.Read'],principal:{kind:'user',source_id:'user',identity:{email:'person@example.test'}}} };
const event={observation_id:'grant',observed_at:'2026-10-28T10:00:00Z',received_at:'2026-10-28T10:00:00Z',kind:'oauth_inventory',connector:{instance_id:'source',connector_type:'entra_oauth_v1'},oauth};
test('consent never becomes a request actor, model, or sanction even with stale review overlays',()=>{
 const row={event,connector:'Entra',findings:[{status:'unsanctioned',provider:{name:'OpenAI'}}]};
 assert.equal(eventStatus(row),'oauth_configuration');assert.deepEqual(eventModels(row),[]);assert.equal(eventActivity(row),'OAuth consent reported');assert.equal(eventPerson(event),undefined);assert.match(eventHandoff(row),/Consent subject \(not request actor\): User · person@example.test/);
 const record={detail:{kind:'oauth_grant',oauth},sanctioned:false,registry_id:'stale-overlay',oauth_context:{state:'no_longer_reported'}};
 assert.equal(entityStatus(record),'No longer reported');assert.equal(estateReviewOptions(record).sanction,false);
 const paths=agentPaths({items:[event],findings:[],sources:[],oauth_states:{grant:{state:'reported_present'}}});
 assert.deepEqual(paths[0].nodes.map(n=>n.kind),['organisation','surface','oauth_application','oauth_grant']);assert.equal(paths[0].nodes.at(-1).associated,true);
});
test('authentication and collection status are explicit and snapshots do not create map runtimes',()=>{
 const signin={...event,kind:'oauth_sign_in',oauth:{...oauth,evidence:{type:'sign_in',succeeded:false,principal:oauth.evidence.principal}}};
 assert.equal(eventStatus({event:signin,findings:[]}),'authentication');assert.equal(eventActivity({event:signin,findings:[]}),'Sign-in failed');
 const snapshot={...event,oauth:{...oauth,application:null,evidence:{type:'snapshot',status:'access_denied'}}};
 assert.deepEqual(agentPaths({items:[snapshot],findings:[],sources:[]}),[]);
});
