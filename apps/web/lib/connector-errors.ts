/**
 * Turns a connector's stored error code into a sentence a person can act on.
 *
 * The collector stores a short, classified code (never a provider message, a secret or a key ID),
 * so the card can say why a source failed without exposing anything sensitive.
 */
export interface ConnectorErrorReason {
  /** One sentence for the connector card. */
  message: string;
  /** "error" when nothing could be read; "warning" when some data is missing; "info" for a note. */
  severity: "error" | "warning" | "info";
}

const REASONS: Record<string, ConnectorErrorReason> = {
  organization_discovery_failed: {
    message: "Organization discovery was incomplete. Check the worker identity, the deployment permissions and the individual source histories. Successfully collected scopes retain their results.",
    severity: "error",
  },
  source_credentials_rejected: {
    message:
      "The source rejected the credentials. Check that the key ID and secret (or client secret, or service-account key) belong together and are not expired or deleted.",
    severity: "error",
  },
  source_permission_denied: {
    message:
      "The source accepted the credentials but denied a permission this connector needs. Check the required permissions.",
    severity: "error",
  },
  source_resource_not_found: {
    message:
      "A configured resource was not found, for example a project, log group, workspace or flow log. Check the connector settings.",
    severity: "error",
  },
  source_rate_limited: {
    message: "The source is throttling requests. Tally will try again on the next poll.",
    severity: "error",
  },
  source_unreachable: {
    message: "Tally could not reach the source (network, DNS or timeout).",
    severity: "error",
  },
  source_access_denied: {
    message:
      "The source refused access to everything this connector reads. Check the credentials and permissions.",
    severity: "error",
  },
  source_partial_access_denied: {
    message:
      "The source refused part of what this connector reads, so some data is missing. Check the coverage details and permissions.",
    severity: "warning",
  },
};

/** The reason for a stored error code, or a generic sentence that still names the code. */
export function connectorErrorReason(code: string | null | undefined): ConnectorErrorReason | null {
  if (!code) return null;
  return (
    REASONS[code] ?? {
      message: `The last poll failed (${code.replaceAll("_", " ")}).`,
      severity: "error",
    }
  );
}

/** A source that has polled for at least this long without one record gets a hint. */
const QUIET_AFTER_SECONDS = 3600;

const QUIET_HINTS: Record<string, string> = {
  // Advanced hunting (the Device* tables) is a Defender for Endpoint Plan 2 feature. A tenant in
  // Defender for Business mode (also when Plan 2 is assigned alongside it) accepts hunting
  // queries but returns no device rows. See learn.microsoft.com/defender-business/mdb-overview.
  microsoft_defender_edr_api_v1:
    "Defender has returned no records yet. Check that devices are onboarded and that the tenant runs Defender for Endpoint Plan 2: advanced hunting returns no device data under Defender for Business or Plan 1.",
};

/**
 * A hint for a healthy source that has polled for a long time without reading a record, where an
 * empty answer usually means the source sends no data rather than that there is no AI activity.
 */
export function connectorQuietHint(
  connector: { connector_type: string; health: string; records_read_total: number },
  job: { attempt_count: number; schedule_seconds: number | null } | undefined,
): ConnectorErrorReason | null {
  const message = QUIET_HINTS[connector.connector_type];
  if (!message || !job || connector.health !== "healthy" || connector.records_read_total > 0) return null;
  const polledSeconds = job.attempt_count * (job.schedule_seconds ?? 0);
  return polledSeconds >= QUIET_AFTER_SECONDS && job.attempt_count >= 12 ? { message, severity: "warning" } : null;
}

const FLOW_LOG_NOTE =
  "Flow logs carry only IP addresses, so they cannot name AI services on their own. Add a DNS or proxy source so Tally can name the destinations these flows reach.";

/** A standing note about what a source can and cannot show, independent of its health. */
export function connectorSourceNote(connectorType: string): ConnectorErrorReason | null {
  return /^(aws_vpc|gcp_vpc|azure_vnet)_flow_(api|fixture)_v1$/.test(connectorType)
    ? { message: FLOW_LOG_NOTE, severity: "info" }
    : null;
}
