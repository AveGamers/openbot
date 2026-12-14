### Added

- One MCP server entry can now serve many agents and still know which agent calls it. Put
  `{{openbot.agent_id}}` or `{{openbot.agent_token:<secret>}}` in a header or an environment value,
  and OpenBot fills in the calling agent's id or a signed token that the server can check. The agent
  never sees the secret.
