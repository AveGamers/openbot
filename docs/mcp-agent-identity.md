# MCP agent identity

This page describes how an MCP server learns which OpenBot agent made a call.

## Problem

One MCP server entry is shared by all agents. The server gets the same headers and environment
for every agent, so it cannot tell which agent calls it. Today, users make one entry per agent.

Agent identity fixes this. OpenBot fills a per-agent value into one entry for each call.

## Placeholders

Two placeholders work in HTTP header values and in stdio `env` values.

| Placeholder | Value sent | Proof? |
| --- | --- | --- |
| `{{openbot.agent_id}}` | The plain agent id. | No. Use it for logs and local stdio servers. |
| `{{openbot.agent_token:<secret>}}` | `<agentId>.<base64url HMAC-SHA256(secret, agentId)>` | Yes, when the server keeps the same secret. |

The secret must have 32 to 256 characters. Use only `A-Z`, `a-z`, `0-9`, `_` and `-`.

The server keeps the same secret and verifies each token. The agent gets only its own token,
never the secret. A token for one agent does not work for another agent.

```
Authorization: Bearer {{openbot.agent_token:Q3x9mP2vL7nR4tK8wY1zB6cH0sJ5dF3g}}
X-OpenBot-Agent: {{openbot.agent_id}}
```

## Without an agent

The server test in Marketplace has no agent. The id is then `openbot`.

## Broken placeholders

If a value still has a placeholder after filling, OpenBot sends an empty string for that value.
The secret never leaves OpenBot.

## Where it applies

- Every provider: Claude, Codex, ACP agents, Pi and Muse. Each provider gets the filled values.
- The server test (Marketplace).
- Direct tool calls (`callTool`).
- The sign-in proxy, for OAuth servers.

### Signed-in (OAuth) servers

For a signed-in server, the call goes through the sign-in proxy. The proxy replaces the
`Authorization` header with the OAuth token. So the agent token must use another header, for
example `X-OpenBot-Agent-Token`:

```
X-OpenBot-Agent-Token: {{openbot.agent_token:Q3x9mP2vL7nR4tK8wY1zB6cH0sJ5dF3g}}
```

The proxy finds the agent from the signed route key of each agent. An unknown agent key gets
no target, so the call is not sent.

## Access

The placeholder does not give access. Access for each agent stays in Marketplace › Apps.
An agent must still be allowed to use the server.

## Redaction

OpenBot registers the shared secret and each derived token as secret values. Logs, diagnostics
and error text show them masked. Do not print a token in a server log.

## Server-side check

This example verifies a token with `node:crypto`. It splits at the last dot, because the agent
id can contain dots. The equal-length check is needed, because `timingSafeEqual` throws on
values of different lengths.

```ts
import { createHmac, timingSafeEqual } from "node:crypto";

const SECRET = process.env.OPENBOT_MCP_SECRET ?? "";

export function verifiedAgent(token: string): string | null {
  const dot = token.lastIndexOf(".");
  if (dot <= 0) return null;
  const agentId = token.slice(0, dot);
  const expected = Buffer.from(createHmac("sha256", SECRET).update(agentId).digest("base64url"));
  const given = Buffer.from(token.slice(dot + 1));
  return expected.length === given.length && timingSafeEqual(expected, given) ? agentId : null;
}
```

## Security notes

- A token does not expire. It is valid until you change the secret.
- To revoke all tokens, rotate the secret. Then set the new secret in the server and in the
  OpenBot entry.
- Treat a token like a bearer token. Anyone who has it can act as the agent.
- Use HTTPS for every server that receives a token. Do not send a token over plain HTTP.

## How to check

Run the end-to-end check from the repository root:

```
bun scripts/mcp-agent-identity-e2e.ts
```

The script writes a report to `.openbot-build/mcp-agent-identity-e2e/report.json`. Each check
has a name and a result. The script exits with a non-zero code when a check fails.
