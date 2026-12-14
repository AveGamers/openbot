import { createHmac } from "node:crypto";
import {
  hasMcpAgentPlaceholder,
  type McpKeyValue,
  type McpServerConfig,
  mcpAgentPlaceholderError,
} from "@openbot/contracts/ipc";

import { createOpenBotLogger, registerSecretValue } from "@openbot/logging";
import { mcpOAuthProxyAgentKey } from "./mcp-oauth-proxy";

const logger = createOpenBotLogger("mcp-agent-identity");
const AGENT_ID = "{{openbot.agent_id}}";
const AGENT_TOKEN = /\{\{openbot\.agent_token:([A-Za-z0-9_-]{32,256})\}\}/gu;
const TOKEN_VERSION = "v1";
const issued = new Set<string>();

export const MCP_TEST_AGENT_ID = "openbot:test";

export function agentIdentityToken(secret: string, agentId: string): string {
  const payload = `${TOKEN_VERSION}.${agentId}`;
  return `${payload}.${createHmac("sha256", secret).update(payload).digest("base64url")}`;
}

export function agentIdentitySecrets(config: McpServerConfig): string[] {
  const outside = [
    config.url,
    config.command,
    config.workingDirectory,
    ...config.args,
    ...config.env.map((pair) => pair.key),
  ];
  const values = [...outside, ...pairsOf(config).map((pair) => pair.value)].filter(hasMcpAgentPlaceholder);
  return values.flatMap((value) => [
    ...(hasMcpAgentPlaceholder(withoutPlaceholders(value)) ? [value] : []),
    ...[...value.matchAll(AGENT_TOKEN)].flatMap((match) => (match[1] ? [match[1]] : [])),
  ]);
}

export function isAgentIdentityValue(value: string): boolean {
  const bare = value.trim().replace(/^Bearer\s+/iu, "");
  if (issued.has(bare)) return true;
  return hasMcpAgentPlaceholder(bare) && withoutPlaceholders(bare).trim() === "";
}

export function withAgentIdentity(config: McpServerConfig, agentId: string | null): McpServerConfig {
  if (!hasAgentIdentity(config)) return config;
  const fill = (pairs: readonly McpKeyValue[]) =>
    pairs.map((pair) => ({ ...pair, value: filled(pair.value, agentId) }));
  return { ...config, headers: fill(config.headers), env: fill(config.env) };
}

export function proxiedAgentHeaders(
  config: McpServerConfig,
  agentKey: string | null,
  agentIds: readonly string[],
  allows: (agentId: string) => boolean,
): readonly McpKeyValue[] | null {
  const agentId = agentKey === null ? null : agentIds.find((id) => mcpOAuthProxyAgentKey(id) === agentKey);
  const refused = (agentId === undefined && hasAgentIdentity(config)) || (agentId && !allows(agentId));
  if (refused || mcpAgentPlaceholderError(config) !== null) {
    logger.warn("The MCP sign-in proxy refused a call.", { server: config.name });
    return null;
  }
  return withAgentIdentity(config, agentId ?? null).headers;
}

function withoutPlaceholders(value: string): string {
  return value.replace(AGENT_TOKEN, "").replaceAll(AGENT_ID, "");
}

function pairsOf(config: McpServerConfig): McpKeyValue[] {
  return [...config.headers, ...config.env];
}

function hasAgentIdentity(config: McpServerConfig): boolean {
  return pairsOf(config).some((pair) => hasMcpAgentPlaceholder(pair.value));
}

function filled(value: string, agentId: string | null): string {
  if (!hasMcpAgentPlaceholder(value)) return value;
  if (agentId === null) return "";
  return value
    .replaceAll(AGENT_ID, () => agentId)
    .replace(AGENT_TOKEN, (_, secret: string) => {
      const token = agentIdentityToken(secret, agentId);
      registerSecretValue(token);
      issued.add(token);
      return token;
    });
}
