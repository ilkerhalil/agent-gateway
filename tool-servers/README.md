# tool-servers

One MCP server (`python -m tool_servers`, `/mcp` on 8421) with four tools: `jira.get_issue`,
`jira.add_comment`, `github.get_pr`, `github.create_draft_pr`. Nothing merges, deletes or takes a
free API path. Their catalog definitions are in `definitions/`; name, description and input schema
must stay equal to what the server offers.

## Why not the official servers

- GitHub's `github-mcp-server` supports GHES and can narrow its tools, but `draft` is an optional
  argument of `create_pull_request` that it cannot force, its tool names are not ours, and it does
  not recognise a repeated call.
- Atlassian's Rovo MCP server is hosted by Atlassian, for Cloud only: no Data Center, and no
  version to pin.

## Repeated writes

A write needs `x-run-id` from the gateway. Run id and `args_digest` give a mark that is left at the
target: a last line `ref: agent-call <mark>` in the Jira comment, an HTML comment in the PR body.
The same call again returns the earlier result with `created: false`.

- GitHub allows one open PR per head and base, so calls at the same time open one. An open PR for
  those branches is returned even when another run opened it.
- Jira has no such rule: calls at the same time are ordered by a lock in this process. **Run one
  replica.**
- A write Jira stores only after a repeat has already looked for it (later than
  `TOOLS_TIMEOUT_SECONDS`) is not seen by that repeat.

## Settings

| Variable | |
|---|---|
| `TOOLS_KEY_FILE` | the key agentgateway presents |
| `TOOLS_JIRA_URL`, `TOOLS_JIRA_TOKEN_FILE` | Jira base URL; personal access token (Data Center) or API token (Cloud) |
| `TOOLS_JIRA_USER` | Cloud only: the token's account email (Basic auth) |
| `TOOLS_GITHUB_URL`, `TOOLS_GITHUB_TOKEN_FILE` | `https://api.github.com` or `https://<host>/api/v3` |
| `TOOLS_TIMEOUT_SECONDS`, `TOOLS_HOST`, `TOOLS_PORT` | 10, `0.0.0.0`, 8421 |

`TOOLS_TIMEOUT_SECONDS` is for one request to Jira or GitHub. The whole call also ends at the time
of the tool (`x-tool-timeout`, from its catalog file; 30 without it, at most 300). A write ended
that way has an unknown outcome and says so; nothing is sent again.

Tokens are read from the files on every request. Give them only the rights the four tools need.

Tests: `uv run pytest tool-servers/tests` (no Docker, no database, fake Jira and GitHub).
