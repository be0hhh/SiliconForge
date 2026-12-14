# How can I make my PC quieter without slowing down my work?

[SiliconForge · v1.0.3](https://siliconforge.tech/guides/quiet-pc/)

Start by matching the noise to a particular task and a change in fan speed. Then choose a performance measure that matters to you. SiliconForge can help compare the two and identify what to check before you change any settings.

## Choose one repeatable task

Use a familiar project with the same export settings. Note the time when the noise begins, whether it builds steadily or pulses, and how long the export takes. Include the delay until the system quiets down afterward.

If the fan surges when opening a timeline but stays steady during exports, track these as two separate events. An average over the entire session can hide a brief surge.

## Identify which readings are available

On a compatible NVIDIA setup, `audit_hardware.py` can show a snapshot of temperature and power under `gpu.nvidia_smi`. The `telemetry` command in `gpu_nvidia_oc.py` can sample `temp_c`, `power_w`, `fan_rpm` and `throttle_reasons` when supported.

Some unavailable readings can appear as zero. Ask whether the driver supplied valid data. A GPU fan reading cannot identify a case fan, measure sound levels or rule out another source of noise.

## Decide what counts as an improvement

Ask for a `DryRun` of the `QuietWorkstation` profile in `windows_optimizer.ps1`. Review which Windows settings it proposes and which it skips. That preview cannot predict how loud your PC will be.

After any separately approved change, repeat the same export under similar conditions. Compare completion time, temperature, fan behavior and your impression from the same seat. Record any slowdown alongside the noise reduction.

## Ask your AI agent

> My PC gets loud during long video exports. Use SiliconForge to check existing readings, identify likely noise sources and explain how to compare noise with export time. Leave all settings alone.

## Keep in mind

Do not slow or stop fans as a diagnostic experiment. If the machine shuts down or reports a cooling fault, stop the workload and address the fault before testing again.

## Source code and documentation

- [audit_hardware.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/scripts/audit_hardware.py)
- [gpu_nvidia_oc.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/scripts/gpu_nvidia_oc.py)
- [windows_optimizer.ps1](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/scripts/windows_optimizer.ps1)
- [SKILL.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/skills/silicon-forge/SKILL.md)
- [NVIDIA · nvidia-smi](https://docs.nvidia.com/deploy/nvidia-smi/)

## Related reading

- [How can I use an AI agent to optimize my Windows PC?](https://siliconforge.tech/guides/ai-pc-optimization/)
- [Why does my Windows PC restart under load?](https://siliconforge.tech/guides/pc-stability/)
- [How do I install SiliconForge?](https://siliconforge.tech/docs/installation/)
