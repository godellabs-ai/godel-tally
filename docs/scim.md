# Directory provisioning with SCIM

Tally can receive employee profiles, departments and groups through SCIM 2.0. Your identity
provider pushes changes to Tally. This connection is independent of SSO: provisioning does not
create console login accounts, passwords, sessions or roles. Existing Tally login remains unchanged.

## Set up a directory

1. Sign in as a Tally administrator and open **Settings → Directory provisioning (SCIM)**.
2. Enter a directory name and select **Add directory**.
3. Copy the **SCIM tenant URL** and the newly issued provisioning token. The token is shown once.
4. In your identity provider's SCIM provisioning application, use the externally reachable HTTPS
   URL ending in `/api/v1/tally/scim/v2` and paste the token into its Secret Token/API Token field.
   It is sent as `Authorization: Bearer <token>`. SSO configuration is not required by Tally.
5. Map `userName`, `name.givenName`, `name.familyName`, `displayName`, `emails` and `active`.
   Map the directory's department field to
   `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department`.
6. Assign the intended users and groups to provisioning. Provision users before sending their
   group memberships. Test provisioning, then refresh the Tally directory status to see counts.

Use the **department** enterprise attribute for departments. Group names are independent labels;
Tally does not assume that every group is a department. Profile fields follow the
[SCIM enterprise user schema](https://www.rfc-editor.org/rfc/rfc7643.html#section-4.3).
Provider licensing and available provisioning controls depend on your identity provider.

## What appears in Tally

Source-reported email addresses or email-shaped usernames/UPNs are matched exactly, ignoring case,
against active users' current usernames and email aliases. A single matching directory profile
adds its name, department, organization and group memberships to graph evidence and linked finding
activity. Graph search includes matched departments and groups. Multiple matching directory users
are explicitly ambiguous; names, departments, hostnames and IPs are never identity join keys.

The original observation is preserved. MDM owners remain associated users, not inferred request
actors. A directory profile describes the current directory state, not the person's department at
an old event's timestamp. Provisioning an employee alone does not add AI activity or a graph path.
No employee inventory page or inventory browsing API is introduced.

Cloud and SaaS graph paths also show source-reported identities between the platform and agent
or workload. A matched SCIM profile adds the name and department there too. IAM principals remain
identities, and creators/owners remain labelled configuration associations. When the source reports
no identity, the graph omits that level; it does not assign an employee from a shared IP, device
owner, or another event. Real workload and application boundaries remain in the path.

AWS Bedrock inventory retains the configured agent IAM role from the existing GetAgent response;
Vertex AI inventory retains the deployment's configured service account. Both are configured runtime
identity evidence, independent of SCIM. They become available after the next connector poll
or a new import. Invocation principals and ServiceNow creators retain their original roles.
CASB integration snapshots without user identity remain unattributed.

Inactive and deleted users stop contributing enrichment. User renames replace the old aliases;
changing the department updates subsequent profile reads. Disconnect revokes the token and excludes
that connection's profiles from enrichment while retaining provisioned records. Reconnect issues a
new token and re-enables the retained connection. Rotate token revokes the old token immediately.

## Supported provisioning operations

- Discovery: `GET /ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`.
- Users and Groups: list, create, get, replace with PUT, PATCH and DELETE.
- User fields: username, external ID, display/name fields, emails, active, title, locale,
  preferred language, timezone; enterprise department, organization, division, cost center,
  employee number and manager metadata.
- Groups: display name, external ID, direct user memberships. Nested groups are rejected.
- PATCH: add/replace/remove supported attributes, pathless objects, enterprise attribute paths,
  filtered email paths such as `emails[type eq "work"].value`, and membership paths such as
  `members[value eq "<user-id>"]`. A failed operation rolls back the whole PATCH.
- Equality filters: `userName` on Users, `displayName` on Groups, `externalId` and `id` on both.
  Pagination uses `startIndex` (one-based) and `count` (up to 200; zero returns the count only).
- Deletion hides the resource from SCIM reads and removes its memberships/active match aliases.
- Bulk operations, nested groups, complex filter expressions, sorting, ETags and password changes
  are not supported. Unknown resource attributes such as passwords/console roles are not stored.

Responses use `application/scim+json`, and resources and group membership writes are isolated by
installation and directory connection. Provisioning tokens cannot access the administration API.
Administrative actions and resource mutations are audited without logging bearer tokens.

## API and hosting

Administrator session routes:

- `GET/POST /api/v1/tally/directory/connections`
- `POST /api/v1/tally/directory/connections/{id}/token` — rotate or reconnect
- `DELETE /api/v1/tally/directory/connections/{id}` — disconnect

The independent SCIM router is mounted by standalone tallyd and forwarded by the Next.js development
proxy. Embedded hosts explicitly opt into `tally_api::scim::router` and mount
`scim::admin_routes` behind their own administrator authorization. The general embedded Tally router
does not silently introduce a second provisioning service or directory-administration permissions.

Migration `0016_scim_directory.sql` owns Tally directory data. Tokens contain 256 random bits; only
a SHA-256 digest and a display prefix are stored. Provisioned resources are separate from console
account tables and retained AI events.
