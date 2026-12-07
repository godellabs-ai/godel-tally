import type { GovernanceFinding } from "./tally";

// A findings page carries at most the first 25 rows of each evidence list plus the full counts
// (`*_total`); the detail view loads the complete finding from `/findings/{id}`.
const LISTS = ["endpoints", "destinations", "users", "connectors", "workloads", "clients"] as const;

/** True when the finding holds more rows of some list than it carries. */
export function findingListsTruncated(finding: Partial<GovernanceFinding>): boolean {
  return LISTS.some((name) => {
    const total = finding[`${name}_total` as keyof GovernanceFinding] as number | undefined;
    return typeof total === "number" && total > (finding[name]?.length ?? 0);
  });
}

export const findingEndpointCount = (finding: Pick<GovernanceFinding, "endpoints" | "endpoints_total">) => finding.endpoints_total ?? finding.endpoints.length;
export const findingUserCount = (finding: Pick<GovernanceFinding, "users" | "users_total">) => finding.users_total ?? finding.users.length;

/**
 * Why a finding is waiting in the Authorization Queue. A decision exists at two levels, the
 * provider and the model, and the finding waits until both have one. A sanctioned provider with
 * an undecided model is still waiting, which is easy to mistake for a mistake.
 */
export function missingDecision(finding: Pick<GovernanceFinding, "provider" | "model">): string | null {
  const provider = finding.provider.sanctioned === null;
  const model = finding.model !== null && finding.model.sanctioned === null;
  const providerName = finding.provider.name;
  const modelName = finding.model?.name ?? "this model";
  if (provider && model) return `Neither ${providerName} nor ${modelName} has a decision yet.`;
  if (provider) return `${providerName} has no decision yet.`;
  if (model) return `${providerName} is decided. ${modelName} has no decision yet.`;
  return null;
}
