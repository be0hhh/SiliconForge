# How can I use an AI agent to optimize my Windows PC?

[SiliconForge · v1.0.3](https://siliconforge.tech/guides/ai-pc-optimization/)

Give an AI agent with local access a task you can repeat and tell it which programs must keep working. SiliconForge gives the agent scripts to inspect the PC, preview Windows settings and explain which change is worth testing first.

## Describe the slowdown in terms you can check

Pick a specific action, such as switching back to a game during a container build. Record how long the game takes to respond and whether the build keeps progressing. Mention when this started and any drivers or settings you changed around that time.

A browser chat needs a local agent or evidence you supply to inspect your PC. With the skill installed, a local agent can run the bundled checks on Windows 10 or 11 x64. The website itself never examines your hardware.

## Read the evidence behind the recommendation

The `audit_hardware.py` report includes processor layout, memory, graphics, storage, networking and detected workloads. If `probe_error` appears, ask which observations are missing. Treat `anti_pattern_warnings` as leads to investigate.

The `summary_flags.suggested_profile` field is a starting point. An installed copy of Docker and a dedicated graphics card can lead to a `HybridDevGaming` suggestion even when Docker is idle. Your actual workload decides whether that profile fits.

## Review one change and define success

Ask for a `DryRun` from `windows_optimizer.ps1`. Read the current value, proposed value and reason in `ProposedTweaks`, then review `SkippedItems` and `ProtectedGuards`. Ask how the first proposal could affect both programs and how to restore the original setting.

After an approved change, repeat the same switch during a comparable build. Check both the response time and the build duration. If results vary more between runs than the apparent gain, collect another comparison before keeping the change.

## Ask your AI agent

> Use SiliconForge to check my PC. Switching between my editor and a game has become slow. I need Docker and WSL2 running. Inspect settings only, show me what you found and propose one test. Ask before changing anything.

## Keep in mind

An audit can check GitHub Releases and cache the result. The default updater can replace standalone skill copies. For a fixed comparison, set `SILICONFORGE_AUTO_UPDATE` to `check` before starting the agent and keep an independent backup before tuning Windows.

## Source code and documentation

- [SKILL.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/SKILL.md)
- [audit_hardware.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/scripts/audit_hardware.py)
- [windows_optimizer.ps1](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/scripts/windows_optimizer.ps1)
- [auto_updater.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/scripts/auto_updater.py)

## Related reading

- [Why does my game stutter even at high FPS?](https://siliconforge.tech/guides/game-stuttering/)
- [Why does my Windows PC restart under load?](https://siliconforge.tech/guides/pc-stability/)
- [How do I install SiliconForge?](https://siliconforge.tech/docs/installation/)
