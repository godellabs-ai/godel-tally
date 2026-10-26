// One shared asset directory, with explicit aliases for source-reported products and platforms.
// Avoid substring matching: a custom agent name mentioning a vendor is not brand evidence.
const marks: Array<[string, string[]]> = [
  ["claude.png", ["claude", "claude code", "claude desktop", "claude managed agents"]],
  ["anthropic.png", ["anthropic", "provider.anthropic"]],
  ["openai.svg", ["openai", "open ai", "openai agents", "provider.openai"]],
  ["chatgpt.png", ["chatgpt", "chatgpt desktop"]],
  ["gemini.svg", ["gemini", "google gemini", "google ai", "google ai studio", "gemini ai studio", "provider.google"]],
  ["copilot.png", ["copilot", "copilot studio", "microsoft copilot", "microsoft copilot studio", "microsoft 365 copilot", "m365 copilot", "provider.microsoft-copilot"]],
  ["github-copilot.svg", ["github copilot"]],
  ["codex.png", ["codex", "openai codex"]],
  ["cursor.png", ["cursor"]], ["comet.png", ["comet", "perplexity comet"]],
  ["aws.svg", ["aws", "amazon web services", "amazon"]],
  ["aws-bedrock.png", ["bedrock", "aws bedrock", "awsbedrock", "amazon bedrock", "provider.amazon-bedrock"]],
  ["aws.svg", ["sagemaker", "aws sagemaker", "awssagemaker", "amazon sagemaker", "s3", "rds"]],
  ["azure.svg", ["azure", "microsoft azure", "azure blob storage"]],
  ["azure-foundry.png", ["azure ai foundry", "azure foundry", "azureaifoundry", "azure openai", "azureopenai", "microsoft foundry", "provider.azure-openai"]],
  ["google-cloud.svg", ["gcp", "google cloud", "google cloud platform", "bigquery"]],
  ["google-vertex.png", ["vertex ai", "google vertex ai", "google vertex", "gcp vertex ai", "gcpvertexai", "provider.google-vertex-ai"]],
  ["servicenow.svg", ["servicenow", "service now", "now assist", "servicenow now assist", "provider.servicenow"]],
  ["salesforce.svg", ["salesforce", "agentforce", "salesforce agentforce"]],
  ["n8n.png", ["n8n", "n8n ai workflows"]],
  ["langgraph.png", ["langgraph", "langsmith", "langsmith / langgraph"]],
  ["dify.png", ["dify"]], ["ollama.png", ["ollama"]], ["deepseek.svg", ["deepseek", "provider.deepseek"]],
  ["meta.png", ["meta", "meta ai", "provider.meta"]],
  ["microsoft.png", ["microsoft"]], ["cloudflare.png", ["cloudflare", "cloudflare workers ai", "workers ai"]],
  ["litellm.png", ["litellm", "litellm proxy"]],
  ["kubernetes.svg", ["kubernetes", "k8s", "kubectl"]],
  ["github.svg", ["github"]], ["slack.svg", ["slack"]], ["jira.svg", ["jira", "atlassian jira"]],
  ["google-drive.svg", ["google drive"]], ["gmail.svg", ["gmail"]],
  ["notion.png", ["notion", "notion ai"]], ["confluence.svg", ["confluence", "atlassian confluence"]],
  ["zendesk.svg", ["zendesk"]], ["snowflake.svg", ["snowflake"]],
  ["oracle.svg", ["oracle", "netsuite", "oracle netsuite"]], ["pagerduty.svg", ["pagerduty"]],
];
const normalize = (name: string) => name.trim().toLowerCase().replace(/[_-]+/g, " ").replace(/\s+/g, " ");
const aliases = new Map(marks.flatMap(([file, names]) => names.map(name => [normalize(name), `/logos/${file}`] as const)));
export function serviceLogo(name?: string | null): string | undefined {
  if (!name) return undefined;
  const normalized = normalize(name);
  return aliases.get(normalized) ?? aliases.get(normalized.replace(/ mcp(?: server)?$/, ""));
}

// Domain branding applies only to the destination, never to the identity of the calling agent.
const domains: Array<[string, string]> = [
  ["openai.com", "openai"], ["chatgpt.com", "chatgpt"], ["anthropic.com", "anthropic"], ["claude.ai", "claude"],
  ["generativelanguage.googleapis.com", "gemini"], ["gemini.google.com", "gemini"], ["aistudio.google.com", "gemini"],
  ["aiplatform.googleapis.com", "vertex ai"], ["openai.azure.com", "azure openai"], ["services.ai.azure.com", "azure ai foundry"],
  ["amazonaws.com", "aws"], ["amazonaws.com.cn", "aws"], ["copilot.microsoft.com", "microsoft copilot"],
  ["deepseek.com", "deepseek"], ["github.com", "github"], ["githubcopilot.com", "github copilot"],
  ["slack.com", "slack"], ["drive.google.com", "google drive"], ["mail.google.com", "gmail"],
  ["notion.so", "notion"], ["notion.com", "notion"], ["service-now.com", "servicenow"],
  ["salesforce.com", "salesforce"], ["zendesk.com", "zendesk"], ["snowflakecomputing.com", "snowflake"],
  ["pagerduty.com", "pagerduty"],
];
export function destinationLogo(host: string): string | undefined {
  const normalized = host.trim().toLowerCase().replace(/\.$/, "");
  const entry = domains.find(([domain]) => normalized === domain || normalized.endsWith(`.${domain}`));
  return entry ? serviceLogo(entry[1]) : undefined;
}
