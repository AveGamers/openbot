import { createHmac } from "node:crypto";
import type { McpKeyValue, McpServerConfig } from "@openbot/contracts/ipc";
import { registerSecretValue } from "@openbot/logging";
import { mcpOAuthProxyAgentKey } from "./mcp-oauth-proxy";

const PLACEHOLDER_START = "{{openbot.agent_";
const AGENT_ID = "{{openbot.agent_id}}";
const AGENT_TOKEN = /\{\{openbot\.agent_token:([A-Za-z0-9_-]{32,256})\}\}/gu;

export const NO_AGENT_ID = "openbot";

export function agentIdentityToken(secret: string, agentId: string): string {
  return `${agentId}.${createHmac("sha256", secret).update(agentId).digest("base64url")}`;
}

export function hasAgentIdentity(config: McpServerConfig): boolean {
  return [...config.headers, ...config.env].some((pair) => pair.value.includes(PLACEHOLDER_START));
}

export function agentIdentitySecrets(config: McpServerConfig): string[] {
  return [...config.headers, ...config.env].flatMap((pair) =>
    [...pair.value.matchAll(AGENT_TOKEN)].flatMap((match) => (match[1] ? [match[1]] : [])),
  );
}

export function withAgentIdentity(config: McpServerConfig, agentId: string | null): McpServerConfig {
  if (!hasAgentIdentity(config)) return config;
  const id = agentId ?? NO_AGENT_ID;
  const fill = (pairs: readonly McpKeyValue[]) => pairs.map((pair) => ({ ...pair, value: filled(pair.value, id) }));
  return { ...config, headers: fill(config.headers), env: fill(config.env) };
}

export function proxiedAgentHeaders(
  config: McpServerConfig,
  agentKey: string | null,
  agentIds: readonly string[],
): readonly McpKeyValue[] | null {
  if (!hasAgentIdentity(config)) return config.headers;
  if (agentKey === null) return withAgentIdentity(config, null).headers;
  const agentId = agentIds.find((id) => mcpOAuthProxyAgentKey(id) === agentKey);
  return agentId === undefined ? null : withAgentIdentity(config, agentId).headers;
}

function filled(value: string, agentId: string): string {
  if (!value.includes(PLACEHOLDER_START)) return value;
  const result = value.replaceAll(AGENT_ID, agentId).replace(AGENT_TOKEN, (_, secret: string) => {
    const token = agentIdentityToken(secret, agentId);
    registerSecretValue(token);
    return token;
  });
  return result.includes(PLACEHOLDER_START) ? "" : result;
}
