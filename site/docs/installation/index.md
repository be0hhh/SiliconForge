# How do I install SiliconForge?

[SiliconForge · v1.0.4](https://siliconforge.tech/docs/installation/)

Install SiliconForge with the Skills CLI on the Windows PC you want to check. Select the agent you use, then start a new session and ask it to locate `silicon-forge`. The website itself cannot inspect your hardware.

## Choose the right installation

Use a local agent with access to the PC, such as Codex, Claude Code, Antigravity or Cursor. Check that Node.js and `npx` are available in your terminal. The diagnostic scripts use Python 3 and PowerShell 5.1 or 7+.

Run the following command in your terminal. Select the agent and installation scope when prompted.

`npx skills add decoded-brain/SiliconForge`

The command follows the repository’s default branch. The instructions on this page describe v1.0.4.

## Verify what the agent loaded

Ask for the path to `SKILL.md` and its `metadata.version`. The same folder should contain `scripts` and `references`. If two copies turn up, establish which one the current session uses before updating either.

A project installation may only be available when that project is open. If the skill is missing, check the selected project, reopen the agent and check its skill list.

## Keep a specific version

For a reproducible installation, use the complete `skills/silicon-forge` folder from the release tag. Keep its subdirectories together. To review updates before installing them, set `SILICONFORGE_AUTO_UPDATE` to `check` in the environment that starts your agent.

## Ask your AI agent

> Find the silicon-forge skill and tell me which version and folder you found. Explain what you would check first on this PC. Do not change settings or install tools.

## Keep in mind

Inspect the source before granting local access. Some operations require elevation. Ask the agent to explain the need for each tool and permission.

## Source code and documentation

- [SKILL.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/SKILL.md)
- [openai.yaml](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/agents/openai.yaml)
- [Claude Code · plugin.json](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/.claude-plugin/plugin.json)
- [Antigravity · plugin.json](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/plugin.json)
- [Skills CLI · vercel-labs](https://github.com/vercel-labs/skills/blob/main/docs/commands.md)

## Related reading

- [How can I use an AI agent to optimize my Windows PC?](https://siliconforge.tech/guides/ai-pc-optimization/)
- [Will SiliconForge work on my PC?](https://siliconforge.tech/docs/compatibility/)
- [What can SiliconForge change on my PC?](https://siliconforge.tech/docs/)
