# SiliconForge

SiliconForge is an open-source AI agent skill for diagnosing and tuning a Windows PC. The website itself does not scan the computer.

[SiliconForge — AI skill for Windows diagnostics and tuning](https://siliconforge.tech/)

[Interactive demo](https://siliconforge.tech/demo/)

Windows 10 / 11 x64 · Python 3 · PowerShell 5.1 / 7+ · Codex, Claude Code, Antigravity, Cursor

## Install

```sh
npx skills add decoded-brain/SiliconForge
```

The command follows the repository’s default branch. The instructions on this page describe v1.0.4.

SiliconForge gives a local AI agent scripts for inspecting a Windows PC and proposing changes. The skill asks the agent to start with a read-only audit and get approval for tuning. Updates to the skill itself follow a separate policy.

## Sample requests

### [Whole-PC optimization](https://siliconforge.tech/guides/ai-pc-optimization/)

> I want better performance for work and gaming. Use SiliconForge to review my whole PC and show me a plan. Don’t change anything yet.

### [Game stutter](https://siliconforge.tech/guides/game-stuttering/)

> My games stutter even when the frame rate looks fine. Use SiliconForge to check why and tell me what I could test first. Read only.

### [Mouse and USB lag](https://siliconforge.tech/guides/input-lag/)

> The mouse freezes when I copy files to a USB drive. Can SiliconForge check whether the two are connected? Ask before recording or changing anything.

### [VPN and quote delays](https://siliconforge.tech/guides/network-latency/)

> Price updates stop for a few seconds on my VPN. Use SiliconForge to check my PC and connection without changing settings or interrupting my work.

### [Crashes and restarts](https://siliconforge.tech/guides/pc-stability/)

> My PC restarts under load. Use SiliconForge to check for clues and propose a test plan. Ask me before running tests or changing anything.

### [Heat and fan noise](https://siliconforge.tech/guides/quiet-pc/)

> My PC gets loud during long sessions. Use SiliconForge to suggest how to quiet it down and measure the effect on performance. Show me the plan first.

### [BIOS settings](https://siliconforge.tech/guides/bios-settings/)

> I updated my BIOS. Use SiliconForge to check which settings matter for the way I use this PC and what I should leave alone. No changes.

## Documentation

- [How do I install SiliconForge?](https://siliconforge.tech/docs/installation/)
- [Will SiliconForge work on my PC?](https://siliconforge.tech/docs/compatibility/)
- [What can SiliconForge change on my PC?](https://siliconforge.tech/docs/)

[GitHub](https://github.com/decoded-brain/SiliconForge) · [v1.0.4](https://github.com/decoded-brain/SiliconForge/releases/tag/v1.0.4) · [MIT](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/LICENSE)
