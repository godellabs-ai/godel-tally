/** The terminal-sign-in codes people read from `tally login` and type or paste here. */

/** The letters a code is made of (no vowels, so it never spells a word). */
const alphabet = "BCDFGHJKLMNPQRSTVWXZ";

/** A code as typed (any case, with or without the dash or spaces) in its canonical form
 * `XXXX-XXXX`, or `null` when it cannot be a code. */
export function normalizeCode(input: string | null | undefined): string | null {
  const letters = (input ?? "").replace(/[^a-z0-9]/gi, "").toUpperCase();
  if (letters.length !== 8 || [...letters].some(letter => !alphabet.includes(letter))) return null;
  return `${letters.slice(0, 4)}-${letters.slice(4)}`;
}

/** "just now", "2 minutes ago" — how long ago the terminal asked. */
export function askedAgo(createdAt: string, now: number = Date.now()): string {
  const seconds = Math.max(0, Math.round((now - Date.parse(createdAt)) / 1000));
  if (!Number.isFinite(seconds) || seconds < 45) return "just now";
  const minutes = Math.round(seconds / 60);
  return minutes === 1 ? "1 minute ago" : `${minutes} minutes ago`;
}

/** What the page can show for a request, from the server's answer. */
export type DeviceRequest = {
  user_code: string; label: string; client_ip: string; created_at: string; expires_at: string;
  status: "pending" | "approved" | "denied" | "used" | "expired"; signed_in_as: string;
};

/** The words for a server refusal, so nobody sees a status code. */
export function refusalMessage(status: number, fallback?: string): string {
  if (status === 404) return "This code is not valid any more. Run `tally login` again to get a new one.";
  if (status === 429) return "Too many attempts. Wait a minute, then try again.";
  return fallback || "Something went wrong. Run `tally login` again.";
}
