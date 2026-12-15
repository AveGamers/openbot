import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHmac, timingSafeEqual } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { createServer, type IncomingMessage } from "node:http";
import { dirname, join, resolve } from "node:path";
import { type McpServerConfig, mcpConfigErrors } from "@openbot/contracts/ipc";
import { sourceText } from "@openbot/i18n/source";
import { Effect } from "effect";
import { proxiedAgentHeaders, withAgentIdentity } from "../src/backend/mcp-agent-identity";
import { McpOAuthProxy, mcpOAuthProxyAgentKey, mcpOAuthProxyRoute } from "../src/backend/mcp-oauth-proxy";
import { hasCredentialHeader } from "../src/backend/mcp-probe";
import {
  acpMcpServers,
  claudeMcpServers,
  codexMcpServers,
  NO_MCP_TOOL_RUNTIMES,
  usableMcpServers,
} from "../src/backend/mcp-provider-shapes";
import { getRecord, getString } from "../src/backend/protocol";

const OUT = resolve(import.meta.dirname, "../.openbot-build/mcp-agent-identity-e2e");
const SECRET = "e2e-shared-secret-0123456789-abcdefghij";
const AGENTS = ["agent-alpha", "agent-beta"];
const AGENT_PROBE = `process.stdout.write(JSON.stringify({ id: process.env.OPENBOT_AGENT_ID, token: process.env.MAIL_TOKEN }))`;

interface Check {
  name: string;
  passed: boolean;
  detail?: string;
}

const checks: Check[] = [];

function check(name: string, run: () => void): void {
  try {
    run();
    checks.push({ name, passed: true });
  } catch (error) {
    checks.push({ name, passed: false, detail: error instanceof Error ? error.message : String(error) });
  }
}

function verifiedAgent(token: string | undefined): string | null {
  if (!token) return null;
  const dot = token.lastIndexOf(".");
  if (dot <= 0) return null;
  const payload = token.slice(0, dot);
  if (!payload.startsWith("v1.")) return null;
  const expected = Buffer.from(createHmac("sha256", SECRET).update(payload).digest("base64url"));
  const given = Buffer.from(token.slice(dot + 1));
  return expected.length === given.length && timingSafeEqual(expected, given) ? payload.slice(3) : null;
}

function header(request: IncomingMessage, name: string): string | undefined {
  const value = request.headers[name];
  return typeof value === "string" ? value : undefined;
}

const upstream = createServer((request, response) => {
  const bearer = header(request, "authorization")?.replace(/^Bearer /u, "");
  const agentToken = header(request, "x-openbot-agent-token");
  const body = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    result: {
      bearerAgent: verifiedAgent(bearer),
      tokenAgent: verifiedAgent(agentToken),
      plainAgent: header(request, "x-openbot-agent") ?? null,
      authorization: header(request, "authorization") ?? null,
    },
  });
  request.resume();
  request.on("end", () => {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(body);
  });
});
await new Promise<void>((done) => upstream.listen(0, "127.0.0.1", done));
const listening = upstream.address();
assert.ok(listening !== null && typeof listening === "object", "The test MCP server listens on a port.");
const upstreamUrl = `http://127.0.0.1:${listening.port}/mcp`;

const direct: McpServerConfig = {
  id: "shared-mail",
  name: "shared-mail",
  transport: "http",
  enabled: true,
  command: "",
  args: [],
  env: [],
  envPassthrough: [],
  workingDirectory: "",
  url: upstreamUrl,
  headers: [
    { key: "Authorization", value: `Bearer {{openbot.agent_token:${SECRET}}}` },
    { key: "X-OpenBot-Agent", value: "{{openbot.agent_id}}" },
  ],
};

const local: McpServerConfig = {
  ...direct,
  id: "shared-local",
  name: "shared-local",
  transport: "stdio",
  command: process.execPath,
  args: ["-e", AGENT_PROBE],
  url: "",
  headers: [],
  env: [
    { key: "PATH", value: dirname(process.execPath) },
    { key: "OPENBOT_AGENT_ID", value: "{{openbot.agent_id}}" },
    { key: "MAIL_TOKEN", value: `{{openbot.agent_token:${SECRET}}}` },
  ],
};

const brokenHeaders = [
  { key: "Authorization", value: `Bearer {{openbot.agent_token:${SECRET}}` },
  { key: "X-Typo", value: `{{openbot .agent_token:${SECRET}}}` },
];
const encodedToken = encodeURIComponent(`{{openbot.agent_token:${SECRET}}}`);

const invalid: McpServerConfig[] = [
  { ...direct, id: "broken", name: "broken", headers: brokenHeaders },
  { ...direct, id: "plain-http", name: "plain-http", url: "http://mail.example.test/mcp" },
  { ...direct, id: "old-address", name: "old-address", url: `${upstreamUrl}?token={{openbot.agent_id}}` },
  { ...direct, id: "old-encoded", name: "old-encoded", url: `${upstreamUrl}?token=${encodedToken}` },
  { ...local, id: "old-argument", name: "old-argument", args: [`{{openbot.agent_token:${SECRET}}}`] },
];

async function post(
  url: string,
  headers: Record<string, string>,
): Promise<{ status: number; result: ReturnType<typeof getRecord>; error: string | null }> {
  const answer = await fetch(url, {
    method: "POST",
    headers: { ...headers, "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  const text = await answer.text();
  try {
    const body = JSON.parse(text);
    return {
      status: answer.status,
      result: getRecord(body, "result"),
      error: getString(getRecord(body, "error"), "message"),
    };
  } catch {
    return { status: answer.status, result: null, error: null };
  }
}

const agentTokens: string[] = [];

for (const agentId of [...AGENTS, null]) {
  const label = agentId ?? "no-agent";
  const usable = await Effect.runPromise(
    usableMcpServers([direct, local, ...invalid], NO_MCP_TOOL_RUNTIMES, undefined, agentId),
  );
  const claude = claudeMcpServers(usable).servers;
  const acp = acpMcpServers(usable).servers;
  const codex = codexMcpServers(usable).servers;
  const serialized = JSON.stringify({ claude, acp, codex });
  const expectedId = agentId;

  check(`${label}: no handoff holds the shared secret or a placeholder`, () => {
    assert.ok(!serialized.includes(SECRET), "The shared secret reached a provider handoff.");
    assert.ok(!serialized.includes("{{openbot."), "A placeholder reached a provider handoff.");
  });

  const claudeHttp = claude["shared-mail"];
  assert.ok(claudeHttp && "headers" in claudeHttp);
  if (agentId !== null) agentTokens.push(claudeHttp.headers.Authorization ?? "");
  const answer = await post(claudeHttp.url, claudeHttp.headers);
  check(`${label}: Claude HTTP handoff proves the agent to the server`, () => {
    assert.equal(answer.status, 200);
    assert.equal(getString(answer.result, "bearerAgent"), expectedId);
    assert.equal(getString(answer.result, "plainAgent"), agentId ?? "");
  });

  const acpHttp = acp.find((entry) => entry.name === "shared-mail");
  check(`${label}: ACP HTTP handoff carries the same agent token`, () => {
    assert.ok(acpHttp && "headers" in acpHttp);
    const authorization = acpHttp.headers.find((pair) => pair.name === "Authorization")?.value;
    assert.equal(verifiedAgent(authorization?.replace(/^Bearer /u, "")), expectedId);
  });

  const codexHttp = Object.values(codex).find((entry) => "url" in entry && entry.url === upstreamUrl);
  check(`${label}: Codex HTTP handoff carries the same agent token`, () => {
    assert.ok(codexHttp && "http_headers" in codexHttp);
    assert.equal(verifiedAgent(codexHttp.http_headers.Authorization?.replace(/^Bearer /u, "")), expectedId);
  });

  for (const [provider, server] of [
    ["Claude", claude["shared-local"]],
    ["Codex", Object.values(codex).find((entry) => "command" in entry)],
  ] as const) {
    check(`${label}: ${provider} stdio server starts with the agent identity`, () => {
      assert.ok(server && "command" in server);
      const run = spawnSync(server.command, server.args, { env: server.env, encoding: "utf8" });
      assert.equal(run.status, 0, run.stderr);
      const seen = JSON.parse(run.stdout);
      assert.equal(getString(seen, "id") ?? "", agentId ?? "");
      assert.equal(verifiedAgent(getString(seen, "token") ?? undefined), expectedId);
    });
  }

  check(`${label}: ACP stdio handoff carries the agent identity`, () => {
    const entry = acp.find((candidate) => candidate.name === "shared-local");
    assert.ok(entry && "env" in entry);
    const env = Object.fromEntries(entry.env.map((pair) => [pair.name, pair.value]));
    assert.equal(env.OPENBOT_AGENT_ID, agentId ?? "");
    assert.equal(verifiedAgent(env.MAIL_TOKEN), expectedId);
  });

  check(`${label}: a server with an invalid placeholder is not handed off`, () => {
    for (const config of invalid) {
      assert.equal(claude[config.name], undefined, config.name);
      assert.ok(!acp.some((entry) => entry.name === config.name), config.name);
    }
  });
}

const placeholderCases: [string, Partial<McpServerConfig>, keyof ReturnType<typeof mcpConfigErrors> | null][] = [
  ["a valid shared server", {}, null],
  ["a placeholder in the address", { url: `${upstreamUrl}?agent={{openbot.agent_id}}` }, "url"],
  ["a token for a plain http server", { url: "http://mail.example.test/mcp" }, "url"],
  ["a broken token placeholder", { headers: brokenHeaders.slice(0, 1) }, "headers"],
  ["a placeholder with a space before the dot", { headers: brokenHeaders.slice(1) }, "headers"],
  ["an encoded placeholder in the address", { url: `${upstreamUrl}?token=${encodedToken}` }, "url"],
  [
    "an encoded placeholder next to a stray percent sign",
    { url: `${upstreamUrl}?a=100%&token=${encodedToken}` },
    "url",
  ],
  ["a placeholder in an environment name", { ...local, env: [{ key: "{{openbot.agent_id}}", value: "x" }] }, "env"],
  [
    "a broken placeholder in an environment value",
    { ...local, env: [{ key: "T", value: "{{openbot.agent_token:short}}" }] },
    "env",
  ],
  [
    "a misspelled placeholder",
    { headers: [{ key: "Authorization", value: `Bearer {{ openbot.agent_token:${SECRET}}}` }] },
    "headers",
  ],
  ["a short secret", { headers: [{ key: "Authorization", value: "Bearer {{openbot.agent_token:short}}" }] }, "headers"],
  ["a placeholder in a stdio argument", { ...local, args: ["{{openbot.agent_id}}"] }, "command"],
  ["a valid stdio server", { ...local }, null],
];
for (const [name, change, field] of placeholderCases) {
  check(`saving checks ${name}`, () => {
    const errors = mcpConfigErrors({ ...direct, ...change });
    if (field === null) assert.deepEqual(errors, {});
    else assert.ok(errors[field], `No error for ${field}: ${JSON.stringify(errors)}`);
  });
}

check("agents get different tokens", () => {
  assert.equal(new Set(agentTokens).size, AGENTS.length);
});

const signedIn: McpServerConfig = {
  ...direct,
  id: "signed-in",
  name: "signed-in",
  headers: [
    { key: "Authorization", value: "Bearer ignored" },
    { key: "X-OpenBot-Agent-Token", value: `{{openbot.agent_token:${SECRET}}}` },
  ],
};
check("an agent token header does not count as a static key for sign-in", () => {
  assert.equal(hasCredentialHeader(signedIn), true);
  const identityOnly = { ...signedIn, headers: signedIn.headers.slice(1) };
  assert.equal(hasCredentialHeader(identityOnly), false);
  assert.equal(hasCredentialHeader(withAgentIdentity(identityOnly, "agent-alpha")), false);
  assert.equal(hasCredentialHeader(withAgentIdentity(direct, "agent-alpha")), true);
  assert.equal(hasCredentialHeader({ ...direct, headers: [{ key: "X-Api-Key", value: "static" }] }), true);
  const bearerIdentity = [{ key: "X-OpenBot-Agent-Token", value: `Bearer {{openbot.agent_token:${SECRET}}}` }];
  assert.equal(hasCredentialHeader(withAgentIdentity({ ...direct, headers: bearerIdentity }, "agent-alpha")), false);
});

const granted = new Set(AGENTS);
const proxy = new McpOAuthProxy({
  settings: null,
  target: (_route, agentKey) => {
    const headers = proxiedAgentHeaders(signedIn, agentKey, [...AGENTS, "agent-gamma"], (agentId) =>
      granted.has(agentId),
    );
    return Effect.succeed(headers === null ? "refused" : { url: upstreamUrl, headers, token: "upstream-oauth-token" });
  },
  refresh: () => Effect.succeed(null),
  scopeRefused: () => Effect.void,
  signInEnded: () => false,
});
const route = mcpOAuthProxyRoute(signedIn.id, signedIn.url);

for (const agentId of AGENTS) {
  const opened = await Effect.runPromise(proxy.route(route, mcpOAuthProxyAgentKey(agentId)));
  const answer = await post(opened.url, { Authorization: `Bearer ${opened.bearer}` });
  check(`${agentId}: the sign-in proxy sends this agent's token upstream`, () => {
    assert.equal(answer.status, 200);
    assert.equal(getString(answer.result, "tokenAgent"), agentId);
    assert.equal(getString(answer.result, "authorization"), "Bearer upstream-oauth-token");
  });
}

const alpha = await Effect.runPromise(proxy.route(route, mcpOAuthProxyAgentKey("agent-alpha")));
const beta = await Effect.runPromise(proxy.route(route, mcpOAuthProxyAgentKey("agent-beta")));
const forged = await post(beta.url, { Authorization: `Bearer ${alpha.bearer}` });
check("an agent cannot use its proxy bearer on another agent's route", () => {
  assert.equal(forged.status, 403);
});

const stranger = await Effect.runPromise(proxy.route(route, mcpOAuthProxyAgentKey("agent-unknown")));
const refused = await post(stranger.url, { Authorization: `Bearer ${stranger.bearer}` });
check("the sign-in proxy sends no identity for an agent it does not know", () => {
  assert.equal(getString(refused.result, "tokenAgent"), null);
  assert.equal(getString(refused.result, "bearerAgent"), null);
});

granted.delete("agent-beta");
const revoked = await post(beta.url, { Authorization: `Bearer ${beta.bearer}` });
check("the sign-in proxy refuses an agent whose access was removed", () => {
  assert.equal(revoked.result, null);
});

const outsider = await Effect.runPromise(proxy.route(route, mcpOAuthProxyAgentKey("agent-gamma")));
const outsiderAnswer = await post(outsider.url, { Authorization: `Bearer ${outsider.bearer}` });
check("the sign-in proxy refuses a known agent without access", () => {
  assert.equal(outsiderAnswer.result, null);
  assert.equal(outsiderAnswer.error, sourceText("error.backend.mcpAgentAccessRefused"));
});

check("the sign-in proxy refuses a stored server with an invalid placeholder", () => {
  const stored = {
    ...signedIn,
    headers: [{ key: "X-OpenBot-Agent-Token", value: `{{openbot .agent_token:${SECRET}}}` }],
  };
  assert.equal(
    proxiedAgentHeaders(stored, mcpOAuthProxyAgentKey("agent-alpha"), AGENTS, () => true),
    null,
  );
});

check("the sign-in proxy refuses an agent key when the server has no agents", () => {
  assert.equal(
    proxiedAgentHeaders(signedIn, mcpOAuthProxyAgentKey("agent-alpha"), [], () => true),
    null,
  );
});

await Effect.runPromise(proxy.close());
await new Promise<void>((done) => upstream.close(() => done()));

const passed = checks.every((item) => item.passed);
await mkdir(OUT, { recursive: true });
await writeFile(join(OUT, "report.json"), `${JSON.stringify({ passed, checks }, null, 2)}\n`);
const lines = checks.map(
  (item) => `${item.passed ? "ok  " : "FAIL"} ${item.name}${item.detail ? `: ${item.detail}` : ""}`,
);
lines.push(
  `${checks.filter((item) => item.passed).length}/${checks.length} checks passed. Report: ${join(OUT, "report.json")}`,
);
process.stdout.write(`${lines.join("\n")}\n`);
process.exit(passed ? 0 : 1);
