# Cloud and SaaS identity correlation

Cloud/SaaS observations retain source-reported actors and configuration associations. The AWS
Bedrock collector retains the agent's configured IAM role from GetAgent; Vertex AI retains each
deployment's serviceAccount. ServiceNow managed-agent inventory retains the record creator.
Invocation sources retain their reported caller when available. A role, service account or creator
is not evidence that a particular human executed the agent.

Other connectors can fill a missing graph identity when they report the same installation-scoped
resource reference: cloud provider + account + native resource key, a platform + scoped agent key,
or an exact SaaS tenant + application key. Normalizers HMAC native identifiers with their source
account/origin scope. Vendor names, model names, display names, hostnames and shared IPs are never
used to join resources. Sources without a compatible stable reference remain unresolved.

The backend persists configuration snapshots in `resource_identity_facts` (migration 0017), including
snapshots that remove an identity. Correlation uses the latest active source snapshot at or before
the event, for at most seven days or its shorter explicit expiry. Retired resources and paused or
deleted connectors cannot supply identities. Conflicting principals remain ambiguous. Runtime
request actors are never copied to other requests merely because they use the same resource.

The graph inserts a dashed, labelled association only when the source actor is absent and the
resource match identifies one principal. Graph details and finding activity show supporting source
IDs, timestamps, roles and receipts, including ambiguous claims. Exact SCIM email/UPN matches can
enrich those associations with the current directory name and department. Source observations are
unchanged; correlation does not manufacture activity or overwrite the request actor.

Existing installations collect this evidence on subsequent connector polls/imports after upgrading.
The lookup searches persisted evidence across connectors, independently of the graph's loaded page.
Older finding activity without resource identifiers remains unresolved until new source evidence
is ingested. No inventory page or inventory API is required.
