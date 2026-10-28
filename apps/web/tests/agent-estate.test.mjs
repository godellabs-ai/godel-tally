import assert from 'node:assert/strict';
import test from 'node:test';
import { sourceModule } from './source-module.mjs';
const { agentPaths, agentStats, agentTree, flattenAgentTree, searchAgentPaths, layoutAgentTree, isConfiguration } = sourceModule('lib/agent-estate.ts');
const base = { observation_id:'event-1', kind:'http_metadata', observed_at:'2026-10-26T01:00:00Z', received_at:'2026-10-26T01:00:01Z', connector:{instance_id:'edr',connector_type:'defender'}, actor:{hostname:'macbook', source_ip:'10.0.0.2', device_key:'native-device', identity:{email:'alice@example.test'}}, inventory:{device_key_kind:'source_native',user_role:'process_account'}, agent:{name:'Claude Code',key:'claude-code'}, process:{executable:'claude'}, destination:{host:'api.anthropic.com'}, service:{ai_request:true} };
const context = { source_user_id:'canonical-user', device:{device_id:'canonical-device',hostname:'macbook',status:'correlated',reason:'Stable directory identity',evidence:['mdm-event'],rule:'v1'},related_users:[],request_actor_inferred:false };
const data = (items, identities = {}) => ({items, identities, findings:[], sources:[]});
test('software is installed evidence with a scoped device and an associated owner, never an agent or request', () => {
 const event={...base,kind:'software_inventory',actor:{hostname:'macbook',device_key:'native-device'},inventory:{device_key_kind:'source_native'},process:undefined,agent:undefined,destination:undefined,service:{},software:{key:'software-key',name:'Cursor',version:'1.0',source_id:'app-1',signature_id:'cursor',signature_version:'2026-10-28.1',match_basis:'application_name',reported_at:null}};
 const owner={user_id:'owner',role:'associated_user',identity:{email:'owner@example.test'},valid_from:base.observed_at,observation_id:'mdm',connector_instance_id:'intune'};
 const response={...data([event],{'event-1':{...context,related_users:[owner]}}),software_states:{'event-1':{state:'no_longer_reported',collection_status:'complete'}}};
 const paths=agentPaths(response), path=paths[0];
 assert.equal(path.deviceId,'canonical-device');
 assert.equal(path.nodes.find(n=>n.kind==='software').label,'Cursor');
 assert.match(path.nodes.find(n=>n.kind==='software').hint,/No longer reported/);
 assert.equal(path.nodes.find(n=>n.kind==='person').associated,true);
 assert.equal(path.row.event.actor.identity,undefined);
 assert.equal(agentStats(paths).agents,0);
 assert.equal(path.nodes.some(n=>['agent','process','unknown','mcp','destination'].includes(n.kind)),false);
});
test('cross-connector resource identity fills a missing Cloud or SaaS identity with labelled evidence', () => {
 const candidate={identity:{subject_key:'role-id',source_subject:'runtime-role',authority:'cloud_iam'},role:'cloud_principal',connector_instance_id:'inventory',observation_id:'other-page',connector:{instance_id:'inventory',connector_type:'aws'},observed_at:base.observed_at};
 const resource={status:'correlated',candidates:[candidate],request_actor_inferred:false};
 for(const extra of [{kind:'cloud_usage',cloud:{provider:'aws',account_key:'account',resource_key:'resource'}},{kind:'saas_capability',agent:{key:'native-agent',name:'Code review',platform:'servicenow'}}]) {
  const missing={...base,...extra,actor:{},inventory:{}};
  const paths=agentPaths(data([missing],{'event-1':{...context,resource}}));
  const node=paths[0].nodes.find(n=>n.kind==='identity');
  assert.equal(node.label,'runtime-role'); assert.equal(node.associated,true); assert.match(node.hint,/Correlated cloud principal · not request actor/);
  assert.equal(paths[0].row.event.actor.identity,undefined); assert.equal(agentStats(paths).events,1);
  assert.equal(searchAgentPaths(paths,'runtime-role').length,1);
  for(const status of ['ambiguous','unresolved']) {
   assert.equal(agentPaths(data([missing],{'event-1':{...context,resource:{...resource,status}}}))[0].nodes.some(n=>n.kind==='identity'),false);
  }
  const reported={...missing,actor:{identity:{email:'requester@example.test'}}};
  const own=agentPaths(data([reported],{'event-1':{...context,resource}}))[0];
  assert.equal(own.nodes.find(n=>n.kind==='identity').label,'requester@example.test');
  assert.equal(own.identity.resource.candidates[0].identity.source_subject,'runtime-role');
 }
});
test('paths retain exact observation relationships without multiplying finding users or models', () => {
 const second = {...base, observation_id:'event-2',actor:{...base.actor,identity:{email:'bob@example.test'}},agent:{name:'Codex'},destination:{host:'api.openai.com'}};
 const paths=agentPaths(data([base,second,base]));
 assert.equal(paths.length,2);
 assert.deepEqual(paths.map(p=>p.nodes.filter(n=>['person','agent','destination'].includes(n.kind)).map(n=>n.label)),[['alice@example.test','Claude Code','api.anthropic.com'],['bob@example.test','Codex','api.openai.com']]);
 assert.equal(agentStats(paths).events,2);
});
test('only canonical device identities fuse EDR and proxy device counts', () => {
 const other={...base,observation_id:'proxy-event',connector:{instance_id:'proxy',connector_type:'proxy'}};
 assert.equal(agentStats(agentPaths(data([base,other]))).devices,2);
 const joined=agentPaths(data([base,other],{'event-1':context,'proxy-event':context}));
 assert.equal(agentStats(joined).devices,1); assert.equal(agentStats(joined).people,1); assert.equal(agentStats(joined).agents,1);
});
test('hostname and public IP do not identify devices or join paths across sources', () => {
 const unknown={...base,actor:{hostname:'shared',source_ip:'203.0.113.7'},inventory:{}};
 const paths=agentPaths(data([unknown,{...unknown,observation_id:'other',connector:{instance_id:'other',connector_type:'dns'}}]));
 assert.equal(agentStats(paths).devices,0);
 const devices=flattenAgentTree(agentTree(paths)).filter(n=>n.kind==='device');
 assert.equal(devices.length,2); assert.ok(devices.every(n=>n.hint.includes('unresolved')));
});
test('ambiguous resolution cannot be silently replaced by a native ID', () => {
 const paths=agentPaths(data([base],{'event-1':{...context,device:{...context.device,status:'ambiguous',device_id:null}}}));
 assert.equal(agentStats(paths).devices,0);
});
test('MDM ownership is a labelled association and never becomes the request actor', () => {
 const related={user_id:'owner',role:'primary_user',status:'candidate',identity:{email:'owner@example.test'},valid_from:'2026-10-25T00:00:00Z',observation_id:'mdm',connector_instance_id:'intune'};
 const paths=agentPaths(data([{...base,actor:{...base.actor,identity:undefined}}],{'event-1':{...context,related_users:[related]}}));
 const person=paths[0].nodes.find(n=>n.kind==='person');
 assert.equal(person.label,'owner@example.test'); assert.equal(person.associated,true); assert.match(person.hint,/not request actor/);
 assert.equal(agentStats(paths).people,0); assert.equal(paths[0].row.event.actor.identity,undefined);
 assert.equal(searchAgentPaths(paths,'owner@').length,1);
});
test('conflicting owners remain unknown and preserve all evidence', () => {
 const owners=['alice','bob'].map(user_id=>({user_id,role:'primary_user',identity:{email:user_id},observation_id:user_id}));
 const paths=agentPaths(data([{...base,actor:{source_ip:'10.0.0.2'}}],{'event-1':{...context,related_users:owners}}));
 assert.equal(paths[0].nodes.find(n=>n.kind==='person').label,'Unknown person'); assert.equal(paths[0].identity.related_users.length,2);
});
test('domain-only evidence never invents an agent or model; process and client hints stay distinct', () => {
 for (const [extra,kind,label] of [[{},'unknown','Unknown agent'],[{process:{executable:'msedge'}},'process','msedge'],[{actor:{request_client:{name:'cursor'}}},'client','Cursor']]) {
  const paths=agentPaths(data([{...base,agent:undefined,process:undefined,service:{},...extra}]));
  assert.equal(paths[0].nodes[4].kind,kind); assert.equal(paths[0].nodes[4].label,label); assert.equal(agentStats(paths).agents,0);
  assert.equal(paths[0].nodes.at(-1).hint,'Observed destination');
 }
});
test('cloud and SaaS configuration remain scoped to account and application instances', () => {
 const cloud={...base,kind:'cloud_resource',cloud:{provider:'aws',account_key:'account-a',resource_key:'resource'},agent:{name:'Support assistant',state:'declared'}};
 const saas={...base,observation_id:'saas',kind:'saas_capability',saas:{application_key:'app',tenant_key:'tenant'},agent:{name:'IT assistant',platform:'servicenow'}};
 const paths=agentPaths(data([cloud,saas,{...cloud,observation_id:'cloud-b',cloud:{...cloud.cloud,account_key:'account-b'}}]));
 assert.deepEqual(paths.map(p=>p.nodes[1].label),['Cloud','SaaS','Cloud']);
 assert.equal(paths[0].nodes[4].hint,'Configured agent');
 // No device identity is supplied in real cloud discovery; account scope also isolates agent identity.
 const withoutDevices=agentPaths(data([cloud,{...cloud,observation_id:'cloud-b',cloud:{...cloud.cloud,account_key:'account-b'}}].map(e=>({...e,actor:{},inventory:{}}))));
 assert.equal(agentStats(withoutDevices).agents,2);
});
test('large branches are bounded with explicit hidden counts and can be revealed by search', () => {
 const paths=agentPaths(data(Array.from({length:30},(_,i)=>({...base,observation_id:`event-${i}`,actor:{...base.actor,identity:{email:`person-${i}@example.test`}}}))));
 const root=agentTree(paths), all=flattenAgentTree(root), layout=layoutAgentTree(root,new Set(all.map(n=>n.id)));
 assert.equal(layout.nodes.find(n=>n.node.label==='Corp IT').hidden,18);
 assert.equal(searchAgentPaths(paths,'person-29@').length,1);
 assert.equal(agentStats(paths).events,30);
});
test('platform groups combine connectors and accounts while keeping resource identities and evidence', () => {
 const cloud={...base,kind:'cloud_resource',actor:{},inventory:{},cloud:{provider:'aws',account_key:'account-a',resource_key:'shared-resource'},agent:{name:'Support assistant',key:'shared-agent',state:'declared'}};
 const items=[cloud,
  {...cloud,observation_id:'other-connector',connector:{instance_id:'aws-api',connector_type:'aws_api'},cloud:{...cloud.cloud,provider:'AWS'}},
  {...cloud,observation_id:'other-account',cloud:{...cloud.cloud,account_key:'account-b'}},
  {...cloud,observation_id:'azure',cloud:{...cloud.cloud,provider:'azure'}},
 ];
 const paths=agentPaths({...data(items),sources:[{connector_id:'edr',label:'AWS import'},{connector_id:'aws-api',label:'AWS native API'}]});
 const platforms=agentTree(paths).children.find(n=>n.label==='Cloud').children;
 assert.deepEqual(platforms.map(n=>n.label),['AWS','Azure']);
 const aws=platforms[0];
 assert.equal(aws.hint,'Cloud platform'); assert.equal(aws.children.length,3);
 assert.deepEqual(aws.paths.map(p=>p.row.event),items.slice(0,3));
 assert.deepEqual(aws.paths.map(p=>p.row.connector),['AWS import','AWS native API','AWS import']);
 assert.equal(agentStats(aws.paths).agents,3); assert.equal(agentStats(aws.paths).events,3);
 assert.equal(searchAgentPaths(paths,'AWS native API').length,1);
});
test('SaaS platforms merge across connectors and tenants with normalized names and isolated applications', () => {
 const saas={...base,kind:'saas_capability',actor:{},inventory:{},saas:{tenant_key:'tenant-a',application_key:'shared-app'},agent:{name:'Assistant',key:'shared-agent',platform:'Google AI'}};
 const items=[saas,
  {...saas,observation_id:'casb-api',connector:{instance_id:'casb-api',connector_type:'casb_api'},agent:{...saas.agent,platform:' google_ai '}},
  {...saas,observation_id:'other-tenant',saas:{...saas.saas,tenant_key:'tenant-b'}},
  {...saas,observation_id:'copilot',agent:{...saas.agent,platform:undefined},service:{vendor_application_id:'Microsoft 365 Copilot'}},
 ];
 const platforms=agentTree(agentPaths(data(items))).children.find(n=>n.label==='SaaS').children;
 assert.deepEqual(platforms.map(n=>n.label),['Google AI','Microsoft 365 Copilot']);
 assert.equal(platforms[0].hint,'SaaS platform'); assert.equal(platforms[0].children.length,3);
 assert.deepEqual(platforms[0].paths.map(p=>p.row.event),items.slice(0,3));
 assert.equal(agentStats(platforms[0].paths).events,3); assert.equal(agentStats(platforms[0].paths).agents,3);
});
test('MCP and subagent relationships preserve the source-reported parent', () => {
 const paths=agentPaths(data([{...base,agent:{key:'mcp-github',name:'GitHub MCP',kind:'mcp_server',parent_key:'claude-code',parent_name:'Claude Code'}}]));
 assert.deepEqual(paths[0].nodes.slice(4).map(n=>[n.kind,n.label]),[['agent','Claude Code'],['mcp','GitHub MCP'],['destination','api.anthropic.com']]);
 assert.equal(agentStats(paths).agents,1);
 const subagent=agentPaths(data([{...base,agent:{key:'child',name:'Researcher',parent_key:'claude-code',parent_name:'Claude Code'}}]));
 assert.equal(agentStats(subagent).agents,2);
});

test('MCP configuration is not labelled as runtime activity', () => {
 const paths=agentPaths(data([{...base,kind:'agent_activity',agent:{name:'GitHub MCP',kind:'mcp_config'}}]));
 assert.equal(isConfiguration(paths[0]),true);
 assert.equal(paths[0].nodes.find(n=>n.kind==='mcp').hint,'MCP configuration file · server not identified');
});

test('SCIM profiles enrich observed people and department search without manufacturing activity', () => {
 const directory={status:'matched',scope:'current_directory_profile',profile:{user_id:'scim-alice',connection_id:'entra',display_name:'Alice Example',department:'Engineering',groups:[{name:'Developers'}]}};
 const paths=agentPaths(data([base],{'event-1':{...context,directory}}));
 assert.equal(paths[0].nodes.find(n=>n.kind==='person').label,'Alice Example');
 assert.equal(searchAgentPaths(paths,'Engineering').length,1);
 assert.equal(searchAgentPaths(paths,'Developers').length,1);
 assert.equal(searchAgentPaths(paths,'alice@example.test').length,1);
 assert.equal(agentStats(paths).events,1);
 assert.deepEqual(agentPaths(data([],{'unused':{...context,directory}})),[]);
 const ambiguous=agentPaths(data([base],{'event-1':{...context,directory:{...directory,status:'ambiguous',profile:null}}}));
 assert.equal(searchAgentPaths(ambiguous,'Engineering').length,0);
 assert.equal(ambiguous[0].nodes.find(n=>n.kind==='person').label,'alice@example.test');
 const anonymous=agentPaths(data([{...base,actor:{hostname:'mac'}}],{'event-1':{...context,directory}}));
 assert.equal(anonymous[0].nodes.find(n=>n.kind==='person').label,'Unknown person');
 assert.equal(agentStats(anonymous).people,0);
});

test('cloud principals and SaaS creators precede their agents without becoming human usage', () => {
 const cloud={...base,kind:'cloud_usage',inventory:{},process:{},actor:{identity:{subject_key:'role',source_subject:'arn:aws:iam::123:role/reviewer',authority:'cloud_iam'}},cloud:{provider:'aws',account_key:'prod'},agent:{key:'review',name:'code-review-prod'}};
 const saas={...cloud,observation_id:'saas',kind:'saas_capability',cloud:undefined,saas:{tenant_key:'tenant'},actor:{identity:{email:'creator@example.test',subject_key:'creator'}},inventory:{user_role:'creator'},agent:{key:'review',name:'code-review-prod',platform:'Google AI'}};
 const [aws,google]=agentPaths(data([cloud,saas]));
 assert.deepEqual(aws.nodes.slice(1,5).map(n=>n.label),['Cloud','AWS','arn:aws:iam::123:role/reviewer','code-review-prod']);
 assert.deepEqual(google.nodes.slice(1,5).map(n=>n.label),['SaaS','Google AI','creator@example.test','code-review-prod']);
 assert.equal(aws.nodes[3].kind,'identity');assert.equal(aws.nodes[3].associated,false);assert.equal(aws.nodes[3].hint,'Cloud principal');
 assert.equal(google.nodes[3].associated,true);assert.match(google.nodes[3].hint,/Creator · configuration/);
 assert.equal(isConfiguration(google),true);assert.equal(searchAgentPaths([aws,google],'arn:aws:iam').length,1);
 const service=agentPaths(data([{...cloud,inventory:{user_role:'service_principal'}}]))[0];
 assert.equal(service.nodes[3].hint,'Service principal');assert.equal(service.nodes[3].associated,false);
 const emailed=agentPaths(data([{...cloud,actor:{identity:{...cloud.actor.identity,email:'runner@example.test'}}}]));
 assert.equal(emailed[0].nodes[3].label,'runner@example.test');assert.equal(searchAgentPaths(emailed,'arn:aws:iam').length,1);
 assert.deepEqual(google.row.event,saas);
});
test('cloud and SaaS identity nodes preserve directory, account and connector scope', () => {
 const cloud={...base,kind:'cloud_resource',inventory:{user_role:'creator'},actor:{identity:{source_subject:'admin',subject_key:'admin'}},cloud:{provider:'aws',account_key:'account-a',resource_kind:'agent',resource_key:'resource'},agent:{key:'agent',name:'code-review-prod'}};
 const events=[cloud,{...cloud,observation_id:'account-b',cloud:{...cloud.cloud,account_key:'account-b'}},{...cloud,observation_id:'connector-b',connector:{instance_id:'other',connector_type:'aws'}},{...cloud,observation_id:'directory-b',actor:{identity:{...cloud.actor.identity,directory_key:'another-directory'}}}];
 const aws=agentTree(agentPaths(data(events))).children[0].children[0];
 assert.equal(aws.label,'AWS');assert.equal(aws.children.length,4);assert.ok(aws.children.every(n=>n.kind==='identity'));
 assert.equal(new Set(aws.children.map(n=>n.id)).size,4);
 const directory={status:'matched',profile:{user_id:'alice',connection_id:'entra',display_name:'Alice Example',department:'Engineering',groups:[]}};
 const contexts=Object.fromEntries(events.slice(0,3).map(e=>[e.observation_id,{...context,directory}]));
 const matchedEvents=events.slice(0,3).map(e=>({...e,actor:{identity:{...e.actor.identity,email:'alice@example.test'}}}));
 const matched=agentTree(agentPaths(data(matchedEvents,contexts))).children[0].children[0];
 assert.equal(matched.children.length,1);assert.equal(matched.children[0].label,'Alice Example');assert.equal(matched.children[0].children.length,3);
 assert.equal(searchAgentPaths(matched.paths,'Engineering').length,3);
});
test('missing cloud and SaaS identities are not inferred from devices, directory profiles or other observations', () => {
 const cloud={...base,kind:'cloud_resource',actor:{hostname:'shared-host',source_ip:'10.0.0.1'},inventory:{},cloud:{provider:'aws',resource_kind:'agent'},agent:{name:'code-review-prod'}};
 const saas={...cloud,observation_id:'saas',cloud:undefined,kind:'saas_capability',saas:{tenant_key:'tenant'},agent:{...cloud.agent,platform:'Google AI'}};
 const unrelated={...context,related_users:[{user_id:'owner',role:'primary_user',identity:{email:'owner@example.test'}}],directory:{status:'matched',profile:{user_id:'unrelated',display_name:'Not this actor',groups:[]}}};
 const paths=agentPaths(data([cloud,saas],{'event-1':unrelated,saas:unrelated}));
 assert.ok(paths.every(p=>!p.nodes.some(n=>n.kind==='identity'||n.kind==='person')));assert.equal(agentStats(paths).people,0);
 assert.deepEqual(paths.map(p=>p.nodes.slice(1,4).map(n=>n.label)),[['Cloud','AWS','code-review-prod'],['SaaS','Google AI','code-review-prod']]);
 const anonymous=agentPaths(data([{...cloud,actor:{identity:{subject_key:'opaque-1'}}},{...cloud,observation_id:'opaque-2',actor:{identity:{subject_key:'opaque-2'}}}]));
 assert.equal(agentTree(anonymous).children[0].children[0].children.length,2);
 assert.ok(anonymous.every(p=>p.nodes[3].label==='Unresolved identity'));
});
test('reported workloads remain between the platform identity and agent', () => {
 const event={...base,kind:'cloud_resource',cloud:{provider:'aws',resource_kind:'workload'},actor:{identity:{email:'owner@example.test'},workload:{workload_name:'production-runner'}},inventory:{user_role:'assigned_owner'},agent:{name:'code-review-prod'}};
 const path=agentPaths(data([event]))[0];
 assert.deepEqual(path.nodes.slice(1,6).map(n=>n.label),['Cloud','AWS','owner@example.test','production-runner','code-review-prod']);
 assert.equal(path.nodes[3].associated,true);
});

test('process start candidates show in Corp IT with an associated process account', () => {
 const event={...base,kind:'process_start',saas:{application_key:'vendor-candidate'},agent:{...base.agent,state:'start_reported'},destination:undefined,service:{}};
 const paths=agentPaths(data([event],{'event-1':context}));
 assert.equal(paths[0].nodes[1].label,'Corp IT');
 assert.equal(paths[0].nodes.find(n=>n.kind==='person').associated,true);
 assert.match(paths[0].nodes.find(n=>n.kind==='agent').hint,/Process start/);
 assert.equal(agentStats(paths).people,0);
 assert.equal(paths[0].nodes.some(n=>n.kind==='destination'),false);
});
