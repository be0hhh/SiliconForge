# Why does my Windows PC restart under load?

[SiliconForge · v1.0.4](https://siliconforge.tech/guides/pc-stability/)

An unexpected restart under load has several possible causes. Start with the last moments before the restart, then compare them with the next Windows boot. SiliconForge can help distinguish events recorded before the failure from those Windows logged afterward.

## Describe exactly what stopped

Did the game close while Windows stayed open? Did the display go black while sound continued? Did you see the motherboard logo again? Record the time, activity and any message you could read. These details help distinguish an application failure from a full restart.

Include recent changes such as a driver installation or a new memory profile. Give an approximate date if you do not know the exact version.

## Check how far back the report goes

The `check-whea` command in `stress_orchestrator.py` reads Windows hardware error events. It reports `last_boot_utc`, `whea_count_since_boot` and up to five recent Kernel-Power 41 timestamps in `recent_kernel_power_41`.

A zero WHEA count after a reboot leaves the previous session unexamined. Ask the agent to check the System log around the original incident, with all times converted to the same time zone. Event 41 alone cannot identify a failed component.

If the screen went black first on an NVIDIA PC, `diagnose-tdr` can look for driver timeouts in `nvlddmkm` and `LiveKernelEvent` records. Compare their timestamps with the restart.

## Separate clues from conclusions

If OCCT was already running, `parse-occt-crash` can read its saved results. Check `ended`, `whea_errors` and `non_core_errors`. An incomplete test leaves stability unresolved.

Ask for the best-supported explanation, the strongest competing explanation and one observation that would distinguish them. If the incident never occurred during a test, keep the game timeline as the primary evidence.

## Ask your AI agent

> My PC restarted during a game. Use SiliconForge to review existing Windows events and any saved test reports. Show the timeline and rank the possible causes. Do not run tests or change settings.

## Keep in mind

Save your work before further checks. If the computer keeps restarting, avoid deliberately triggering another crash to collect a sample.

## Source code and documentation

- [stress_orchestrator.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/stress_orchestrator.py)
- [audit_hardware.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/audit_hardware.py)
- [overclocking-cpu-ram.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/references/overclocking-cpu-ram.md)
- [gpu_nvidia_oc.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/gpu_nvidia_oc.py)
- [Microsoft · Kernel-Power 41](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart)

## Related reading

- [How can I make my PC quieter without slowing down my work?](https://siliconforge.tech/guides/quiet-pc/)
- [What should I check after a BIOS update?](https://siliconforge.tech/guides/bios-settings/)
- [How do I install SiliconForge?](https://siliconforge.tech/docs/installation/)
