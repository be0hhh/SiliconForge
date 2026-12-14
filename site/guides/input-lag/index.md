# Why does my mouse freeze when I copy files to a USB drive?

[SiliconForge · v1.0.4](https://siliconforge.tech/guides/input-lag/)

A mouse and an external drive can share a USB controller even when they use different ports. SiliconForge can map their connections and check for device resets. To investigate the pause itself, first establish whether only the pointer stops or the whole screen freezes.

## Observe one copy in progress

During a normal transfer, move the pointer continuously and watch a clock or video on screen. Does the video continue during the pause? Does USB audio drop out? Note the time and whether the pointer moves normally once the transfer finishes.

Tell the agent whether the mouse is wired, connects through a USB receiver or uses Bluetooth. Include any dock or hub in the path. The receiver may appear under a different name from the mouse.

## Identify the devices Windows can see

Ask for `latency_diag.ps1 -AuditOnly -Json`. In `usb_topology.controllers`, look for the mouse or receiver and storage in the same `attached_devices` list. Roles are inferred from device names and IDs, so check the matches before acting.

Compare the time of the pause with entries in `pnp_xhci_clusters`. A disconnect or reset near the incident gives you a specific lead. Sharing a controller by itself cannot explain why the pointer stopped.

## Compare one change at a time

Once the transfer finishes, try moving only the mouse or receiver to another port, if available. Recheck the controller mapping, then repeat a comparable transfer. Check whether pauses also occur with no transfer running.

If a separate recording is justified, `mouse_diag_summary.json` reports `worst_active_mouse_gap_ms` and counts of gaps during activity. These describe the timing of input received by the recorder. Total delay from a physical movement to a visible frame requires other evidence.

## Ask your AI agent

> The pointer stops briefly during copies to my external SSD. Use SiliconForge to check the mouse or receiver, the drive and recent USB events. Show me which devices share a controller. Leave settings unchanged and ask before recording.

## Keep in mind

The optional kernel trace requires administrator access and can cancel a running Windows Performance Recorder session. Check for active recordings first. Review device paths in any report before sharing it.

## Source code and documentation

- [latency_diag.ps1](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/latency_diag.ps1)
- [MouseDiagCollector.cs](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/assets/MouseDiagCollector.cs)
- [UsbMouseDpc.wprp](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/assets/UsbMouseDpc.wprp)
- [SKILL.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/SKILL.md)
- [Microsoft · Windows Performance Recorder](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/step-1--starting-and-stopping-a-recording-using-wpr)

## Related reading

- [How can I use an AI agent to optimize my Windows PC?](https://siliconforge.tech/guides/ai-pc-optimization/)
- [Why does my game stutter even at high FPS?](https://siliconforge.tech/guides/game-stuttering/)
- [How do I install SiliconForge?](https://siliconforge.tech/docs/installation/)
