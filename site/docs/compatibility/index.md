# Will SiliconForge work on my PC?

[SiliconForge · v1.0.4](https://siliconforge.tech/docs/compatibility/)

SiliconForge targets Windows 10 and 11 on x64 PCs. It works through a local AI agent that can read files and run commands. The available checks depend on your hardware, installed drivers and permissions.

## Check the environment first

Examples here use Codex, Claude Code, Antigravity and Cursor. A remote chat without a connection to the PC can help interpret a report but cannot run the local audit on its own. The included scripts use Python 3 and Windows PowerShell 5.1 or PowerShell 7+.

## Match the check to the hardware

CPU scheduling checks distinguish between processor layouts, including AMD Ryzen, single and dual chiplet X3D models and hybrid Intel CPUs. Recommendations for one layout can be wrong for another.

For software that uses AVX-512, the audit can check whether Windows enables the required processor state. If the query fails, support remains unknown.

The NVIDIA workflow uses NVAPI. AMD Radeon and Intel Arc have separate guidance. A missing sensor reading or unsupported interface should be recorded as unknown.

Firmware support depends on the exact board, BIOS build and export format. An exported profile from a different build may have a different layout.

## Choose tools for a specific question

The basic system inventory uses the bundled scripts. A deeper firmware investigation may require REA. Stability work may call for separate programs such as OCCT or y-cruncher. Identify the question and the relevant evidence before adding tools.

## Ask your AI agent

> Use SiliconForge to list which checks apply to my Windows build, CPU, GPU and motherboard. Mark unsupported or unverified items. Do not install anything or change my PC.

## Keep in mind

An audit can be useful even when some checks are unavailable. Keep a list of skipped items. A successful inventory does not establish hardware stability.

## Source code and documentation

- [SKILL.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/SKILL.md)
- [cpu-topology-matrix.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/references/cpu-topology-matrix.md)
- [overclocking-gpu.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/references/overclocking-gpu.md)
- [bios-uefi-rea-pipeline.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/references/bios-uefi-rea-pipeline.md)
- [audit_hardware.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/audit_hardware.py)

## Related reading

- [How can I use an AI agent to optimize my Windows PC?](https://siliconforge.tech/guides/ai-pc-optimization/)
- [How do I install SiliconForge?](https://siliconforge.tech/docs/installation/)
- [What can SiliconForge change on my PC?](https://siliconforge.tech/docs/)
