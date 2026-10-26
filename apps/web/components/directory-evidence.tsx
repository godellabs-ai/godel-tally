import type { DirectoryContext } from "../lib/event-stream";
import { formatDateTime } from "../lib/datetime";
export function DirectoryEvidence({ directory }: { directory?: DirectoryContext | null }) {
  if (!directory) return null;
  if (directory.status === "ambiguous") return <p className="text-xs text-muted-foreground">Multiple SCIM users match this identity. No directory profile or department was selected.</p>;
  const profile = directory.profile;
  if (!profile) return null;
  return <div className="space-y-1 rounded-lg border border-border/70 p-3 text-xs"><p className="font-semibold">Directory profile · {profile.directory}</p><p>{profile.display_name || profile.user_name}</p>{profile.department ? <p>Department: {profile.department}</p> : null}{profile.organization ? <p>Organization: {profile.organization}</p> : null}{profile.groups.length ? <p>Groups: {profile.groups.map(group => group.name).join(", ")}</p> : null}<p className="text-muted-foreground">Current profile · updated {formatDateTime(profile.updated_at)}. Matched by email or UPN; this does not establish who made a request.</p></div>;
}
