//! Stable domain contracts for Gödel Tally.
//!
//! This crate deliberately contains no database, HTTP, or connector implementation. Most
//! importantly, the observation contract has no place to put prompt, response, document, message,
//! source-code, clipboard, or request-body content.

mod activity;
pub use activity::{
    ActivityAttribution, AddressObservation, AddressRole, AttributionBasis, DeviceIdentifierKind,
    FieldEvidence, IdentityRole, InventoryIdentifier, InventoryObservation, ProcessObservation,
};
mod attribution;
mod claim;
mod entity;
mod integration;
mod local_host;
pub use local_host::{
    BrowserFamily, ExtensionHost, LOCAL_HOST_ACTIVE_WINDOW_DAYS, LOCAL_HOST_BROWSER_LOOKBACK_DAYS,
    LOCAL_HOST_CONTRACT_VERSION, LOCAL_HOST_MAX_COLLECTORS, LOCAL_HOST_MAX_MODELS_PER_SERVER,
    LOCAL_HOST_MAX_RECORDS, LocalHostAccount, LocalHostAccountKind, LocalHostApplicationSignature,
    LocalHostBrowserProduct, LocalHostCollector, LocalHostCollectorKind, LocalHostContractError,
    LocalHostDevice, LocalHostExtensionSignature, LocalHostHostMatcher, LocalHostModelProbe,
    LocalHostModelServerSignature, LocalHostOs, LocalHostProcessSignature, LocalHostRecord,
    LocalHostScanMode, LocalHostSignatureVersions, LocalHostSignatures, LocalHostSnapshot,
    McpClient, McpTransport, ModelStore, local_host_source_id,
};
mod mcp;
mod oauth;
mod oauth_paging;
pub use oauth_paging::{
    OAuthCollectionProgress, OAuthScopeRole, OAuthScopeTraversal, OAuthSnapshotPage,
};
mod observation;
pub use oauth::{
    ApplicationProtocol, OAuthApplication, OAuthDataset, OAuthEvidence, OAuthGrant,
    OAuthMembershipRef, OAuthObservation, OAuthPrincipal, OAuthPrincipalKind, OAuthProvider,
    OAuthReportedStatus, OAuthSignIn, OAuthTokenMetadata,
};
mod saas_inventory;
pub use saas_inventory::{
    ManagedAgentKind, SaasCollectionProgress, SaasInventoryApplication, SaasInventoryDataset,
    SaasInventoryEvidence, SaasInventoryObservation, SaasInventoryProvider, SaasInventoryRecord,
    SaasInventoryScopeKind, SaasInventorySubject, SaasResourceStatus, SaasScopeTraversal,
    SaasSnapshotPage, SaasSubjectKind,
};
mod software;
pub use mcp::{McpEvidence, McpMethod, McpObservation, valid_mcp_identifier};
pub use software::{SoftwareObservation, SoftwareSnapshot};
mod snapshots;
pub use snapshots::{
    SNAPSHOT_MAX_RUN_STEPS, SNAPSHOT_MAX_SCOPE_PAGES, SNAPSHOT_PAGE_SIZE, SnapshotCollectionStatus,
    SnapshotManifest, SnapshotRunStatus, snapshot_digest, valid_snapshot_chain,
    valid_snapshot_digest,
};

pub use attribution::{
    AttributionConflict, AttributionConflictStatus, AttributionConflictType,
    AttributionContractError, AttributionReplayCheckpoint, EntityKey, EntityKeyAuthority,
    EntityKeyStatus, EntityRelationship, RelationshipEvidence, RelationshipPredicate,
    RelationshipStatus, RelationshipSupportRole,
};
pub use claim::{
    BasisPoints, BasisPointsError, Claim, ClaimClass, ClaimPredicate, ClaimStatus, RiskFinding,
    RiskSeverity, RuleRef,
};
pub use entity::{
    AiSystemView, AuthorizationStatus, Entity, EntityKind, EntityRef, EvidenceQuality, Lifecycle,
    Surface,
};
pub use integration::{
    ConnectorContribution, ConnectorHealth, ConnectorManagementCapability, ConnectorSourceFamily,
    ContributionProducer, EvidenceAvailability, EvidenceLinkContribution, FindingContribution,
    FindingContributionStatus, HOST_CONTEXT_AUDIENCE, HOST_CONTEXT_ISSUER, HostContextSignature,
    HostRequestContext, HostSignatureAlgorithm, INTEGRATION_SCHEMA_VERSION,
    IntegrationContractBundle, IntegrationContractError, InventoryContribution,
    InventoryRelationshipSummary, ReportMetricContribution, ReportSectionContribution,
    SignedHostRequestContext, TallyCapability,
};
pub use observation::{
    ActorObservation, AgentObservation, CloudLifecycleState, CloudObservation, CloudProvider,
    CloudProviderService, CloudResourceKind, CloudUsageKind, ConnectorRef, DestinationObservation,
    DigestAlgorithm, EvidenceReceipt, FlowDirection, Hostname, IdentityAuthority,
    IdentityObservation, IdentitySubjectKind, IpAddress, NetworkObservation, Observation,
    ObservationKind, OutcomeObservation, RequestClientKind, RequestClientObservation,
    SaasCapabilityState, SaasObservation, SaasSanctionStatus, ServiceObservation, WorkloadKind,
    WorkloadObservation,
};

/// Current wire schema for canonical observations.
pub const OBSERVATION_SCHEMA_VERSION: &str = "1.0.0-alpha.13";
