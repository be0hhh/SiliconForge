# Why do live quotes freeze when my VPN is on?

[SiliconForge · v1.0.4](https://siliconforge.tech/guides/network-latency/)

Start by checking whether the terminal still receives messages during the pause. SiliconForge can compare Windows network counters with the timing of the freeze. Confirming what happened to a specific WebSocket feed also requires evidence from the application.

## Find the first missing update

Note the time and time zone, the affected feed and whether other windows still refresh. If the terminal already records message arrival times, compare those with the last visible update.

Suppose the chart stops moving while messages for that chart keep arriving. Check the terminal’s processing and display first. If arrivals also pause, investigate the connection and the source of the feed.

## Compare two snapshots

Ask your agent for a snapshot during normal activity and another just after a pause. In the `network` section of `audit_hardware.py`, compare the increases in `segments_sent` and `segments_retransmitted` separately for `tcp_ipv4` and `tcp_ipv6`.

These counters cover the computer’s TCP traffic. A download can move them too. If the report says `low_sample`, the script has seen fewer than 500 sent segments for that protocol. Avoid drawing conclusions from that percentage alone.

## Check what the VPN warning means

In `latency_diag.ps1`, the `vpn_tunnels` list shows interface metrics, MTU and packet counters when available. The metric alone cannot tell you which route the terminal used.

Compare the next pause with an equally long interval of normal use on the same connection. Note whether retransmissions repeatedly coincide with missing arrivals. If they do not, ask which application or provider timestamps would help isolate the delay.

## Ask your AI agent

> Use SiliconForge to investigate pauses in my quotes. Keep the VPN and terminal running. Read existing counters and logs only. Tell me what changed during each pause and what we still need to verify.

## Keep in mind

Keep live sessions intact. Do not restart an adapter, disconnect the VPN or apply a network profile during the investigation.

## Source code and documentation

- [audit_hardware.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/audit_hardware.py)
- [latency_diag.ps1](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/latency_diag.ps1)
- [windows-workload-latency.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/references/windows-workload-latency.md)
- [Microsoft · netstat](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netstat)

## Related reading

- [How can I use an AI agent to optimize my Windows PC?](https://siliconforge.tech/guides/ai-pc-optimization/)
- [Why does my game stutter even at high FPS?](https://siliconforge.tech/guides/game-stuttering/)
- [How do I install SiliconForge?](https://siliconforge.tech/docs/installation/)
