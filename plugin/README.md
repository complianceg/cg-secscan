# cg-secscan Claude Code plugin

Adds the `/cg-secscan` skill and the `cg-secscan-triager` agent.

```
claude plugin marketplace add complianceg/cg-secscan
claude plugin install cg-secscan@complianceg
```

The skill runs the CLI from `CG_SECSCAN_HOME` when that variable points at a checkout of this
repo, otherwise via `npx --yes github:complianceg/cg-secscan`. Set `CG_SECSCAN_TOOLS_DIR` to choose
where pinned scanner binaries are cached (default `~/.cg-secscan/bin`).

Without the plugin system, copy `skills/cg-secscan` into `~/.claude/skills/` and
`agents/cg-secscan-triager.md` into `~/.claude/agents/`.
