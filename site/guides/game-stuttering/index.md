# Why does my game stutter even at high FPS?

[SiliconForge · v1.0.3](https://siliconforge.tech/guides/game-stuttering/)

A high average FPS can hide individual frames that take unusually long to appear. Find a scene where the hitch repeats and ask SiliconForge to help check which changes in the PC or workload coincide with it.

## Find a repeatable stretch of play

Use the same save, route, resolution and frame limit. If the game shows a frame-time graph, watch the time between frames as you turn the camera. At a steady 120 FPS, a frame takes about 8.3 ms. A single 50 ms frame would occupy about six such intervals. These numbers illustrate the effect.

Note whether the hitch occurs on the first pass, on every pass, or at regular intervals even when standing still. If it only happens online, describe whether the whole picture pauses or other players jump while the camera stays smooth.

## Match the pattern to a check

For a hitch at the same point on the map, identify the drive that holds the game. The `storage.volumes` section of `audit_hardware.py` shows available space. A low-space warning alone cannot establish that the drive delayed a particular frame.

For repeated pauses across several games, ask about background monitoring in the `hooks_and_polling` section of `latency_diag.ps1`. If trouble started after a Windows tuning guide, check `anti_pattern_warnings` and the CPU layout before accepting any scheduling advice. A configuration report cannot reconstruct earlier frame times.

## Change one condition for the comparison

Suppose a sensor overlay is a plausible lead. With your approval, compare the route with that overlay visible and closed, leaving graphics settings alone. If the overlay supplies the graph, use the same independent timing source for both runs.

Compare the number and duration of hitches over equal runs. If closing the overlay makes no repeatable difference, restore your usual setup and move to the next hypothesis.

## Ask your AI agent

> My game hitches when I turn the camera at the same corner. Average FPS stays high. Use SiliconForge to inspect Windows and the hardware. Ask for any missing frame data. Keep settings unchanged and ask before recording.

## Keep in mind

Keep anti-cheat and Windows protections enabled. Ask the agent to explain any extra recording tool and what it will collect before you approve a trace.

## Source code and documentation

- [audit_hardware.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/scripts/audit_hardware.py)
- [latency_diag.ps1](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/scripts/latency_diag.ps1)
- [cpu-topology-matrix.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/references/cpu-topology-matrix.md)
- [windows-workload-latency.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/references/windows-workload-latency.md)
- [Intel · PresentMon](https://github.com/GameTechDev/PresentMon/blob/main/README-ConsoleApplication.md)

## Related reading

- [Why does my mouse freeze when I copy files to a USB drive?](https://siliconforge.tech/guides/input-lag/)
- [Why do live quotes freeze when my VPN is on?](https://siliconforge.tech/guides/network-latency/)
- [How do I install SiliconForge?](https://siliconforge.tech/docs/installation/)
