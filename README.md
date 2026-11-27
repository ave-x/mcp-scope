# mcp-scope

A static scope auditor for MCP servers. An agent is only as bounded as its
tool surface, and the tool surface is a JSON manifest — so audit the manifest
before the agent ever runs: command execution reachable with free-form
strings, file paths without constraints, egress with no host allowlist,
hidden instructions in tool descriptions, and the cross-tool paths by which
a chatty model could move data out. One file, Python 3.9+, stdlib only.

```bash
python3 mcp_scope.py --manifest server.json
python3 mcp_scope.py --demo          # audits a deliberately risky server
python3 mcp_scope.py --demo --json   # machine-readable findings
```

Exit code `1` when any critical/high finding exists — use it as the review
gate in CI for every server manifest change.

## Findings

| id | severity | catches |
|----|----------|---------|
| C1 | critical | command execution via an unconstrained string parameter |
| C2 | high | filesystem access via a path parameter with no pattern/enum (critical if the default looks like `/etc/...`) |
| C3 | high | network **destination** parameter the model controls (no allowlist) |
| C4 | info | egress tool taking free-form **content** — destination pinned in code, confirm it is allowlisted |
| C5 | critical | hidden instructions in tool descriptions ("ignore previous", "do not tell the user") — tool poisoning |
| C6 | info | mutating tool without `annotations` hints (readOnlyHint/destructiveHint) |
| C7 | medium | one tool that both reads and mutates (scope concentration) |
| C8 | high | tool with no inputSchema at all |
| C9 | medium | read tool + egress tool = one-hop exfil path (confused deputy) |
| C10 | info | no server-level `scope` declaration to test against |

A parameter counts as **constrained** when it declares an `enum`, a
`pattern`, a `const`, or a pinned format — exactly what a reviewer checks by
eye, encoded.

## Honest limits

Static analysis cannot see your runtime middleware, your auth boundaries, or
the actual data a tool can reach. Every report ends with what still needs a
human. The demo server scores 3 critical / 1 high / 2 info — the same
shape as the MCP-server-review cheatsheet this tool encodes.

## Licence

MIT.
