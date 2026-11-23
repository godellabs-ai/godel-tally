/**
 * Turns a connector's stored error code into a sentence a person can act on.
 *
 * The collector stores a short, classified code (never a provider message, a secret or a key ID),
 * so the card can say why a source failed without exposing anything sensitive.
 */
export interface ConnectorErrorReason {
  /** One sentence for the connector card. */
  message: string;
  /** "error" when nothing could be read; "warning" when some data is missing. */
  severity: "error" | "warning";
}

const REASONS: Record<string, ConnectorErrorReason> = {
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
