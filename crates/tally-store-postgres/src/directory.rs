//! Current SCIM profile enrichment. This never creates a request actor or changes source facts.
use crate::{PostgresStore, PostgresStoreError};
use serde_json::{Value, json};
use tally_core::IdentityObservation;
use uuid::Uuid;

/// An embedding host's authoritative directory. Return current active profiles only for exact
/// normalized email/UPN aliases in this installation, with the standalone SCIM profile shape.
/// Return up to two distinct users so ambiguity is explicit. Never create actors or grant roles.
pub trait DirectoryProfileLookup: std::fmt::Debug + Send + Sync {
    fn find_profiles(&self, installation: Uuid, aliases: Vec<String>) -> DirectoryLookupFuture<'_>;
}

pub type DirectoryLookupFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Vec<Value>, PostgresStoreError>> + Send + 'a>,
>;

impl PostgresStore {
    /// Use the host's current directory instead of standalone SCIM storage. Clones preserve it.
    #[must_use]
    pub fn with_directory_lookup(
        mut self,
        lookup: std::sync::Arc<dyn DirectoryProfileLookup>,
    ) -> Self {
        self.directory_lookup = Some(lookup);
        self
    }
    pub(crate) async fn enrich_directory_profiles(
        &self,
        installation: Uuid,
        actor: Option<&IdentityObservation>,
        context: &mut Value,
    ) -> Result<(), PostgresStoreError> {
        context["directory"] = self.directory_profile(installation, actor).await?;
        if let Some(users) = context["related_users"].as_array_mut() {
            for user in users {
                let identity =
                    serde_json::from_value::<IdentityObservation>(user["identity"].clone()).ok();
                user["directory"] = self
                    .directory_profile(installation, identity.as_ref())
                    .await?;
            }
        }
        Ok(())
    }

    /// Returns a directory profile only for one unambiguous exact email/UPN match.
    /// Department describes the current directory profile, not historical event-time membership.
    ///
    /// # Errors
    /// Returns an error when the installation-scoped directory lookup fails.
    pub async fn directory_profile(
        &self,
        installation: Uuid,
        identity: Option<&IdentityObservation>,
    ) -> Result<Value, PostgresStoreError> {
        let Some(identity) = identity else {
            return Ok(Value::Null);
        };
        let mut aliases = Vec::new();
        for value in [
            identity.email.as_deref(),
            identity.source_subject.as_deref().filter(|_| {
                identity.source_subject_kind == Some(tally_core::IdentitySubjectKind::UserName)
            }),
        ]
        .into_iter()
        .flatten()
        {
            let value = value.trim().to_lowercase();
            if value.contains('@')
                && !value.chars().any(char::is_whitespace)
                && !aliases.contains(&value)
            {
                aliases.push(value);
            }
        }
        if aliases.is_empty() {
            return Ok(Value::Null);
        }
        let matches = if let Some(lookup) = &self.directory_lookup {
            lookup.find_profiles(installation, aliases).await?
        } else {
            let rows:Vec<(Value,)>=sqlx::query_as("SELECT jsonb_build_object('user_id',r.id,'connection_id',r.connection_id,'directory',c.name,'user_name',r.name,'display_name',r.document->>'displayName','department',r.document#>>'{urn:ietf:params:scim:schemas:extension:enterprise:2.0:User,department}','organization',r.document#>>'{urn:ietf:params:scim:schemas:extension:enterprise:2.0:User,organization}','updated_at',r.updated_at,'groups',COALESCE((SELECT jsonb_agg(jsonb_build_object('id',g.id,'name',g.name) ORDER BY g.name,g.id) FROM tally_directory_memberships m JOIN tally_directory_resources g ON g.installation_id=m.installation_id AND g.connection_id=m.connection_id AND g.id=m.group_id WHERE m.installation_id=r.installation_id AND m.connection_id=r.connection_id AND m.user_id=r.id AND g.deleted_at IS NULL),'[]'::jsonb)) FROM tally_directory_resources r JOIN tally_directory_connections c ON c.installation_id=r.installation_id AND c.id=r.connection_id WHERE r.installation_id=$1 AND r.kind='User' AND r.deleted_at IS NULL AND c.enabled AND r.document->>'active'='true' AND EXISTS(SELECT 1 FROM tally_directory_user_aliases a WHERE a.installation_id=r.installation_id AND a.connection_id=r.connection_id AND a.user_id=r.id AND a.alias=ANY($2)) ORDER BY r.connection_id,r.id LIMIT 2")
            .bind(installation).bind(aliases).fetch_all(&self.pool).await?;
            rows.into_iter().map(|row| row.0).collect()
        };
        match matches.len() {
            0 => Ok(Value::Null),
            1 => Ok(
                json!({"status":"matched","basis":"exact_email_or_upn","scope":"current_directory_profile","profile":matches[0],"request_actor_inferred":false}),
            ),
            _ => Ok(
                json!({"status":"ambiguous","basis":"multiple_directory_users","scope":"current_directory_profile","profile":null,"request_actor_inferred":false}),
            ),
        }
    }
}
