# What should I check after a BIOS update?

[SiliconForge · v1.0.4](https://siliconforge.tech/guides/bios-settings/)

First confirm the exact motherboard and firmware version. Then check the features your everyday tasks depend on. SiliconForge can read the current Windows inventory and inspect compatible exported profiles offline, even if you want to keep every setting as it is.

## Establish a reliable baseline

In the `board_bios` section of `audit_hardware.py`, find `board_product` and `smbios_bios_ver`. Compare these with the board label and firmware screen. If you have a screenshot or export from before the update, record the build it came from.

Without a previous record, the agent can document current settings and identify missing prerequisites. It cannot reconstruct exactly what the update changed.

## If WSL2 stops working after a BIOS update

Save the exact WSL2 error and the time it occurred. For example, error `0x80370102` can point to a missing virtualization prerequisite. Check whether Windows has Virtual Machine Platform enabled and whether hardware virtualization is available in the BIOS. A firmware update alone does not establish which requirement is missing.

For a separate boot issue, the hardware audit records `pcie_refclk_locked` and `reason`. A split boot layout means the EFI partition and Windows may use different drives. If partition mapping is unavailable, treat the layout as unknown even if the flag is `false`.

## Compare only compatible exports

For supported ASUS `.CMO` or `.CMOS` files, `bios_cmo_tool.py` offers `inspect`, `verify-schema` and `diff`. Verify `board_name`, `build_token` and the correct slot for each file. A successful format check alone cannot establish compatibility across firmware versions.

For supported ASUS profiles, `catalog` can match stored values with firmware menu labels and the text export. For some settings a stored zero means Enabled.

For unmatched exports, request a checklist of confirmed menu items. After any separately approved correction, verify that the original application can start and complete its usual task.

## Ask your AI agent

> After a BIOS update, my virtual machines stopped starting. Use SiliconForge to check board details, Windows boot layout and available exports. List verified differences and unknowns. Do not change settings or generate a profile.

## Keep in mind

Keep original exports untouched. Avoid importing profiles from another build or board. Never flash a modified firmware image or write raw settings into live UEFI storage.

## Source code and documentation

- [audit_hardware.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/audit_hardware.py)
- [bios_cmo_tool.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/bios_cmo_tool.py)
- [bios-uefi-rea-pipeline.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/references/bios-uefi-rea-pipeline.md)
- [SKILL.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/SKILL.md)
- [Microsoft · WSL](https://learn.microsoft.com/en-us/windows/wsl/troubleshooting)

## Related reading

- [How can I use an AI agent to optimize my Windows PC?](https://siliconforge.tech/guides/ai-pc-optimization/)
- [Why does my Windows PC restart under load?](https://siliconforge.tech/guides/pc-stability/)
- [How do I install SiliconForge?](https://siliconforge.tech/docs/installation/)
