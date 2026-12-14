# What can SiliconForge change on my PC?

[SiliconForge · v1.0.4](https://siliconforge.tech/docs/)

SiliconForge gives a local AI agent scripts for inspecting a Windows PC and proposing changes. The skill asks the agent to start with a read-only audit and get approval for tuning. Updates to the skill itself follow a separate policy.

## Preview the Windows plan

Ask for `DryRun` and review each proposed value, the reason, the expected trade-off and how to undo it. Specify what has to keep working, including networking and virtualization. Running a script directly can skip the conversation with the agent.

For approved Windows changes, keep the matching `state_backup_<timestamp>.json` and `Rollback-SiliconForge.ps1`. They cover tracked settings. The optimizer can continue when Windows cannot create a restore point. Keep an independent backup of important files.

## Control which copies get updated

The updater checks GitHub Releases and normally caches the result for six hours. In `auto` mode it can update several standalone copies for Codex, Claude Code and Antigravity. Automatic discovery skips Git checkouts by default.

Before starting the agent, set `SILICONFORGE_AUTO_UPDATE` to `check` for notifications only or `off` to disable automatic checks and updates. From the directory containing `SKILL.md`, preview the restoration of the latest skill backup with this command.

`python -B scripts/auto_updater.py rollback --dry-run --json`

Restoring the skill files leaves Windows settings unchanged. Hardware profiles also require their own backups.

## Decide what to share

The contribution tool can prepare a local draft and remove known identifiers. Review the report, attachments and destination. Submission requires separate permission and `--confirm-send`. The AI client may process prompts or logs under its own data policy.

## Ask your AI agent

> Check which SiliconForge installations you see and explain the update policy. Show the proposed Windows changes and rollback options. Do not apply settings, update the skill or send reports.

## Keep in mind

The site does not read your PC. Local diagnostics may contact GitHub to check for releases and can write a cache. Remove personal details before sharing any output.

## Source code and documentation

- [auto_updater.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/auto_updater.py)
- [contribute_finding.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/contribute_finding.py)
- [windows_optimizer.ps1](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/windows_optimizer.ps1)
- [LICENSE](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/LICENSE)

## Related reading

- [How can I use an AI agent to optimize my Windows PC?](https://siliconforge.tech/guides/ai-pc-optimization/)
- [How do I install SiliconForge?](https://siliconforge.tech/docs/installation/)
- [Will SiliconForge work on my PC?](https://siliconforge.tech/docs/compatibility/)
