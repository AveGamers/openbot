### Added

- One MCP server can now serve many agents and still know which agent calls it. In a header of an
  http server or an environment value of a stdio server, use `{{openbot.agent_id}}` for the agent
  id, or `{{openbot.agent_token:<secret>}}` for a signed token that the server can check. Each agent
  gets its own value, and no agent sees the secret.

### Changed

- The sign-in proxy of a signed-in MCP server now refuses a call from an agent that no longer has
  access to that server.
