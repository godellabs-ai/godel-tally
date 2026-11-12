# Third-party brand assets

These assets identify third-party services and remain trademarks of their respective owners.
Connector views and the agent map share this directory. The shared `vendor-icon.tsx`
statically imports logos so Tally and embedded hosts bundle the same files. The map and
its details panel use the explicit product aliases in `lib/service-logos.ts`.

Use lowercase, kebab-case filenames named for the brand or product, not the UI
feature that displays them. Keep one canonical asset per mark; prefer an existing
SVG over a duplicate raster export. Distinct product logos (for example, AWS and
Amazon Bedrock) remain separate. ServiceNow has a symbol (`servicenow.svg`) for
square tiles and an explicitly named `servicenow-wordmark.png` for wider layouts.
File extensions must match their actual format.

Tally's own branding stays in the parent `public` directory alongside the app's
wordmarks and favicons. Do not add feature-specific logo directories.

## Sources

- Iru: official 96 px favicon from https://www.iru.com/hubfs/assets/favicons/favicon-96x96.png.
- Addigy: official MDM app icon from https://addigy.com/wp-content/uploads/2025/11/addigy-mdm-app-icon-color.svg; added a viewBox for scaling.
- Microsoft Intune: official product icon from https://enablement.microsoft.com/wp-content/uploads/2025/04/icon-intune.svg.
- Jamf: symbol extracted without changing its paths or color from the official website's [brand logo](https://images.contentstack.io/v3/assets/blt623c91e46bf779e6/bltba833f16bdf04030/6a7105d96e62354303338c55/brand_logo.svg).
- n8n, Dify, Anthropic, Meta and Ollama: Simple Icons 16.26 (CC0-1.0), rendered to PNG.
- ServiceNow wordmark: https://commons.wikimedia.org/wiki/File:ServiceNow_logo.svg (public domain text logo; trademark rights retained), rendered to PNG.
- Microsoft Copilot and LangGraph: existing curated product assets, rendered to PNG.
- OpenAI, GitHub Copilot and DeepSeek: existing curated SVG assets from the Gate console.
  OpenAI now uses the SVG instead of the duplicate PNG. GitHub Copilot and Microsoft
  Copilot use their distinct product marks.
- CrowdStrike: existing curated SVG; the duplicate PNG export has been removed.
- Microsoft: the four-color Microsoft mark.

- Rapid7: official favicon from https://www.rapid7.com/favicon.ico, converted to PNG.
- Netskope: official favicon from https://www.netskope.com/wp-content/uploads/2019/04/cropped-favicon-192x192.png, stored in its delivered WebP format.
- AWS Bedrock, Azure Foundry, Cloudflare, Google Vertex, LiteLLM, NextDNS,
  Palo Alto and Zscaler: existing connector artwork formerly under `public/icons`.
- AWS, Azure, Google Cloud, Google Drive, GitHub, Jira, Kubernetes, Salesforce,
  Slack, the ServiceNow symbol, and the ChatGPT, Claude, Codex, Comet, Cursor and
  Notion marks: assets supplied with the AI estate map design. Copilot reuses the
  existing shared asset instead of the design's duplicate export.
- Gemini, Confluence, Zendesk, Snowflake, Oracle, PagerDuty and Gmail: SVG assets
  supplied with the AI estate map design.

Use known product/platform aliases or an explicitly reported platform for a custom
agent/workload. Known destination domains can display their service mark without
identifying the calling agent. Unknown entities keep their generic type icon;
do not brand them by matching arbitrary substrings in their names.
