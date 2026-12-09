// The Start page's setup steps. Each step is done when the thing it asks for exists, so the
// state is the same in every browser and for every user; nothing is remembered locally.
import { LOCAL_HOST_CONNECTOR_TYPE } from "./tally";

export interface StartFacts {
  admin: boolean;
  /** `null` while unknown or when the request failed. */
  connectors: Array<{ connector_type: string; sample?: boolean }> | null;
  inventoryTotal: number | null;
  /** Providers and models with a sanctioned or unsanctioned decision. */
  decided: number | null;
}
export interface StartStep { id: "connect" | "scan" | "review" | "decide"; title: string; text: string; href: string; done: boolean }

const DEFINITIONS: Array<Omit<StartStep, "done"> & { admin: boolean }> = [
  // Scanning needs no source or credentials, so it comes first and stands on its own.
  { id: "scan", admin: true, title: "Scan this computer", text: "Find installed AI apps, local models and MCP configuration on this computer. To scan another computer, run `tally scan` on it.", href: "/start#scan-this-computer" },
  { id: "connect", admin: true, title: "Connect a discovery source", text: "Okta, Microsoft, Google, your network or an MDM.", href: "/connectors" },
  { id: "review", admin: false, title: "Review findings", text: "The map, list and events for your AI estate.", href: "/" },
  { id: "decide", admin: true, title: "Decide what is sanctioned", text: "Approve providers and models. Flag the rest.", href: "/registry" },
];

/** The steps this user can act on, with done-ness taken from the server's state. */
export function startSteps(facts: StartFacts): StartStep[] {
  const real = facts.connectors?.filter((item) => !item.sample) ?? [];
  const scanned = real.some((item) => item.connector_type === LOCAL_HOST_CONNECTOR_TYPE);
  const sources = real.some((item) => item.connector_type !== LOCAL_HOST_CONNECTOR_TYPE);
  // The totals behind "review" and "decide" include evaluation data. While evaluation data is
  // installed they only count once a real source or scan exists, so loading the demo does not
  // tick steps the person has not done.
  const evaluating = facts.connectors?.some((item) => item.sample) ?? false;
  const countsReal = !evaluating || scanned || sources;
  const doneBy = {
    connect: sources,
    scan: scanned,
    review: countsReal && (facts.inventoryTotal ?? 0) > 0,
    decide: countsReal && (facts.decided ?? 0) > 0,
  };
  return DEFINITIONS.filter((step) => !step.admin || facts.admin).map((step) => ({
    id: step.id, title: step.title, text: step.text, href: step.href, done: doneBy[step.id],
  }));
}
