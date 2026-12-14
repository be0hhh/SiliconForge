# Interactive PC diagnostics demo

[SiliconForge · v1.0.4](https://siliconforge.tech/demo/)

Compare six SiliconForge examples to see how Docker, TCP sample size and missing boot drive data change a Windows PC audit. No installation required.

These results were calculated with SiliconForge v1.0.4 using sample data. This demo never scans your PC or changes settings.

## Same PC. Two profiles.

Your games stutter. Does the recommendation change if you also use this PC for development?

Does the audit detect Docker?

### No

Suggested starting profile · `CompetitiveGaming`

No WSL or Docker signal. The discrete GPU triggers the gaming branch.

```json
{
  "has_dgpu": true,
  "workloads_section": {
    "wslconfig": {
      "exists": false
    },
    "wsl2_vmmem_running": false,
    "docker_installed": false,
    "anti_cheat": {
      "riot_vanguard_present": false,
      "easy_anti_cheat": "NotDetected",
      "battleye": "NotDetected"
    }
  },
  "suggested_profile": "CompetitiveGaming"
}
```

### Yes

Suggested starting profile · `HybridDevGaming`

Same GPU, but Docker is installed. The audit suggests a profile for both development and gaming.

```json
{
  "has_dgpu": true,
  "workloads_section": {
    "wslconfig": {
      "exists": false
    },
    "wsl2_vmmem_running": false,
    "docker_installed": true,
    "anti_cheat": {
      "riot_vanguard_present": false,
      "easy_anti_cheat": "NotDetected",
      "battleye": "NotDetected"
    }
  },
  "suggested_profile": "HybridDevGaming"
}
```

[audit_hardware.py · L2026-L2045](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/audit_hardware.py#L2026-L2045)

Both inputs have a discrete GPU, no detected anti-cheat, no .wslconfig file and no active WSL2 memory process.

### What to ask next

Docker can be installed and idle. Before tuning, ask which programs need to keep running while you play.

### Ask your AI agent

> Use SiliconForge to review my Windows PC. Games stutter and I use Docker for work. Ask what must stay running, separate observations from hypotheses and suggest one comparison. Do not change settings or run stress tests.

[Explore all seven requests ↗](https://siliconforge.tech/?case=games#cases)

## What does 1% tell you?

Two counters show the same share of TCP retransmissions. Would you draw the same conclusion from both?

Retransmitted / sent

### 1 / 100

Rule output · `low_sample`

Fewer than 500 segments were sent. The sample is too small to assess the risk of a delay.

```json
{
  "segments_sent": 100,
  "segments_retransmitted": 1,
  "retransmit_percent": 1.0,
  "sample_sufficient": false,
  "status": "low_sample",
  "hol_blocking_risk": false
}
```

### 100 / 10,000

Rule output · `critical_hol_blocking`

The sample passes the size check. A ratio above 0.5% triggers this risk flag in v1.0.4.

```json
{
  "segments_sent": 10000,
  "segments_retransmitted": 100,
  "retransmit_percent": 1.0,
  "sample_sufficient": true,
  "status": "critical_hol_blocking",
  "hol_blocking_risk": true
}
```

[audit_hardware.py · L532-L559](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/audit_hardware.py#L532-L559)

Both examples have a 1% ratio. The thresholds belong to this specific SiliconForge rule.

### What to ask next

These counts cover the PC. A risk flag alone cannot tell you which application stalled, or why.

### Ask your AI agent

> Use SiliconForge to review two TCP counter snapshots. Explain how much evidence we have, what other traffic could account for the change and what else we need to identify the affected application. Leave the network unchanged.

[Explore all seven requests ↗](https://siliconforge.tech/?case=network#cases)

## What does false mean?

The same flag appears in both reports. Does the audit know which drive holds the boot partition?

Can Windows locate the EFI partition?

### Disk 0

Reason returned · `Unified boot topology on Disk 0 (NVMe).`

Both the EFI and Windows partitions map to disk 0, reported as NVMe.

```json
{
  "esp_disk_number": 0,
  "esp_bus_type": "NVMe",
  "boot_disk_number": 0,
  "boot_bus_type": "NVMe",
  "split_boot_detected": false,
  "cross_bus_boot": false,
  "pcie_refclk_locked": false,
  "reason": "Unified boot topology on Disk 0 (NVMe)."
}
```

### Unknown

Reason returned · `partition_mapping_unavailable`

The EFI disk number is missing. The script returns an explicit reason for that gap.

```json
{
  "esp_disk_number": null,
  "esp_bus_type": null,
  "boot_disk_number": 0,
  "boot_bus_type": "NVMe",
  "split_boot_detected": false,
  "cross_bus_boot": false,
  "pcie_refclk_locked": false,
  "reason": "partition_mapping_unavailable"
}
```

[audit_hardware.py · L453-L497](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/audit_hardware.py#L453-L497)

In both examples, Windows is on NVMe disk 0 and `pcie_refclk_locked` is `false`.

### What to ask next

Read the reason alongside the flag. Missing data leaves the topology unknown and gives no clearance to change clock settings.

### Ask your AI agent

> Use SiliconForge to check whether Windows and the EFI partition are on the same drive. Show the evidence and mark missing values explicitly. Keep BIOS, clock and storage settings unchanged.

[Explore all seven requests ↗](https://siliconforge.tech/?case=firmware#cases)
