# MCP agent identity

This page describes how an MCP server learns which OpenBot agent made a call.

## Problem

One MCP server entry is shared by all agents. OpenBot sends the same headers and environment
values for every agent. The server cannot tell which agent makes the call.

OpenBot fills a per-agent value into the shared entry for each call. The server reads that value.

## Placeholders

Two placeholders work in header values of http servers and in environment values of stdio servers.

| Placeholder | Value sent | Proof? |
| --- | --- | --- |
| `{{openbot.agent_id}}` | The agent id, such as `agent-<uuid>`. | No. Use it for logs and local servers. |
| `{{openbot.agent_token:<secret>}}` | `v1.<agentId>.<signature>` | Yes. The server checks it with the same secret. |

The signature is `base64url(HMAC-SHA256(secret, "v1.<agentId>"))`.

The agent id is an opaque string. The server must not parse it.

Each agent gets only its own token. A token for one agent does not work for another agent. The
agent never gets the secret.

## Secret rules

- Use 32 to 256 characters.
- Use only `A-Z`, `a-z`, `0-9`, `-` and `_`.
- Use one secret for each server.

Make a secret:

```
openssl rand -hex 32
```

This page uses the sample secret `example-secret-do-not-use-0000000000`. Do not use it.

The secret is a normal value in the server config. OpenBot does not store it in a separate secret
store. A separate store is a possible later improvement.

## Enter the values

1. Open Marketplace › Apps.
2. Add or edit a custom MCP server.
3. For an http server, add the values in the Headers rows. For a stdio server, add them in the
   Environment rows.

Headers of an http server:

```
Authorization: Bearer {{openbot.agent_token:example-secret-do-not-use-0000000000}}
X-OpenBot-Agent: {{openbot.agent_id}}
```

Environment of a stdio server:

```
MAIL_TOKEN={{openbot.agent_token:example-secret-do-not-use-0000000000}}
OPENBOT_AGENT_ID={{openbot.agent_id}}
```

Placeholders work only in these values. Do not put a placeholder in the address, the command, the
arguments or the working directory.

## Checks

OpenBot refuses to save the server in these cases. A server that was saved before these checks
does not start, and OpenBot shows the same error.

- A placeholder is in the address, the command, the arguments or the working directory. This
  includes a percent-encoded placeholder, such as `%7B%7Bopenbot`.
- A placeholder is misspelled. Any `{{openbot` text that is not one of the two exact forms is
  misspelled. This includes text with spaces, such as `{{ openbot.` or `{{openbot .`.
- A secret does not match the secret rules.
- An http server has an agent token and its address is not https. Plain http works only for
  `localhost`, `127.0.0.1` and `::1`.

## No agent

When no agent uses the server, placeholders become empty. Some background paths do this. The
server must refuse an empty agent id.

## Test identity

When you test a server in the form, and when OpenBot reads the tool list, OpenBot uses the agent id
`openbot:test`.

- The server must accept `openbot:test` for `initialize` and `tools/list`.
- The tool list must not depend on the agent identity.
- Do not give `openbot:test` access to real data.

## Signed-in (OAuth) servers

For a signed-in server, calls go through the OpenBot sign-in proxy. The proxy replaces the
`Authorization` header with the OAuth token. So put the agent token in another header:

```
X-OpenBot-Agent-Token: {{openbot.agent_token:example-secret-do-not-use-0000000000}}
X-OpenBot-Agent: {{openbot.agent_id}}
```

For each proxy route, OpenBot adds the agent headers for the agent of that route. OpenBot refuses
the request on every signed-in server when that agent no longer has access to the server. On a
server with an agent placeholder, OpenBot also refuses the request when OpenBot does not know the
agent, for example after the agent was deleted. Access stays in Marketplace › Apps.

An agent token in a header other than `Authorization`, with or without `Bearer `, does not count
as a static key. So OpenBot still offers the sign-in when the server asks for it.

## Server check

This example verifies a token with `node:crypto`. The server fails closed. It refuses every
request when the secret is missing or shorter than 32 characters.

```ts
import { createHmac, timingSafeEqual } from "node:crypto";

const SECRET = process.env.OPENBOT_MCP_SECRET ?? "";

export function verifiedAgent(authorization: string | undefined): string | null {
  if (SECRET.length < 32 || !authorization) return null;
  const token = authorization.replace(/^Bearer\s+/iu, "");
  const dot = token.lastIndexOf(".");
  if (dot <= 0) return null;
  const payload = token.slice(0, dot);
  if (!payload.startsWith("v1.")) return null;
  const expected = Buffer.from(createHmac("sha256", SECRET).update(payload).digest("base64url"));
  const given = Buffer.from(token.slice(dot + 1));
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) return null;
  const agentId = payload.slice(3);
  return agentId === "" ? null : agentId;
}
```

The split at the last dot is required. The agent id can contain dots. The length check is
required. `timingSafeEqual` throws when the lengths differ.

## Redaction

OpenBot registers the shared secret and each agent token as secret values. Logs, diagnostics and
error text show them masked. Do not print a token or the secret in a server log.

## Security notes

- A token does not expire. It stays valid until you change the secret.
- To revoke all tokens, change the secret. Then set the new secret in the server and in the
  OpenBot entry.
- A token works like a bearer token. Anyone who has it can act as the agent.
- Use https for every server that gets a token.

## Development check

Run this command from the repository root:

```
bun scripts/mcp-agent-identity-e2e.ts
```

The script writes `.openbot-build/mcp-agent-identity-e2e/report.json`. Each check has a name and a
result. The script exits with a non-zero code when a check fails.
