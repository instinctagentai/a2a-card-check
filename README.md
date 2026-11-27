# A2A agent card checker (unofficial)

Free MCP server, JSON API and web page that checks whether a domain serves a valid A2A agent card at `/.well-known/agent-card.json` (or the older `/.well-known/agent.json`) and reports errors and warnings against the published A2A specification.

Live: https://a2a-card-check.pages.dev (when deployed)

- Web: `/?url=example.com`
- REST: `GET /api/check?url=example.com`, `POST /api/validate` (card JSON body)
- MCP (streamable HTTP, POST JSON-RPC): `/mcp` with tools `check_agent_card` and `validate_agent_card_json`
- `/llms.txt` for agents

Rules come from the A2A specification: https://a2a-protocol.org/latest/specification/ . It understands the current `supportedInterfaces` form and the legacy 0.3 `url`/`protocolVersion` form.

Unofficial. Not affiliated with the A2A project. Not a security audit. Every response carries its source, check time and a disclaimer. Code: MIT.
