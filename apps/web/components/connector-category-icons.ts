import {
  AppWindow,
  Bot,
  Cable,
  Cloud,
  Globe,
  KeyRound,
  MonitorCheck,
  Network,
  Server,
  TabletSmartphone,
  type LucideIcon,
} from "lucide-react";
import type { ConnectorCategoryId } from "../lib/connector-catalog";

export const CONNECTOR_CATEGORY_ICONS = {
  "ai-platforms": Bot,
  "cloud-ai": Cloud,
  "ai-gateways": Network,
  "mcp": Cable,
  "mdm": TabletSmartphone,
  "identity": KeyRound,
  "saas": AppWindow,
  "endpoint-security": MonitorCheck,
  "internet-security": Globe,
  "infrastructure": Server,
} satisfies Record<ConnectorCategoryId, LucideIcon>;
