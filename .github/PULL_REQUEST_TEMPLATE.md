## SiliconForge Evidence Card

### 1. Discovery Category
<!-- Check exactly one generalizable category: -->
- [ ] `script-bugfix` — Reproducible bug fix, Windows build quirk, PowerShell 5.1/7+ compatibility fix, or locale/encoding edge case
- [ ] `uefi-rea-map` — Verified motherboard/vendor UEFI DXE profile schema, `Setup.efi` scaling table, or HII/IFR `SuppressIf` mapping via REA
- [ ] `hardware-driver-quirk` — Telemetry-proven NIC, GPU, CPU scheduler, NVMe, or USB xHCI driver quirk
- [ ] `harmful-antipattern` — Third-party tweak or registry/BIOS setting proven harmful with hardware, kernel, anti-cheat, or protocol evidence

### 2. Sanitized Hardware & OS Build
<!-- CPU topology, motherboard + BIOS version, RAM rank/speed, GPU + driver, NIC + driver, Windows build (zero serials, MAC/IPs, hostnames, or usernames): -->
- **CPU / Topology:** 
- **Motherboard & BIOS:** 
- **RAM / GPU / NIC:** 
- **Windows Build:** 

### 3. Telemetry & Reproduction Evidence (Before vs After)
<!-- Quantitative metrics (WPR DPC/ISR µs, % TCP retransmissions, OCCT/y-cruncher/WHEA == 0, exact error output, or REA DXE offsets): -->
- **Before (Symptom / Baseline):** 
- **After (Measured Delta):** 
- **Rollback & Fail-Closed Behavior:** 

---

### 4. Gatekeeper Verification Checklist
- [ ] **Python Self-Tests:** `python -B <script> --self-test` passes across all `skills/silicon-forge/scripts/*.py` (`PYTHONDONTWRITEBYTECODE=1`, zero `__pycache__` / `.pyc` committed)
- [ ] **PowerShell AST & Assets:** `[System.Management.Automation.Language.Parser]::ParseFile` reports `0` syntax errors on `skills/silicon-forge/scripts/*.ps1` (and `UsbMouseDpc.wprp` / `MouseDiagCollector.cs` remain clean if touched)
- [ ] **Skill Contract:** `skills/silicon-forge/SKILL.md` stays `< 380` lines with valid frontmatter (`description <= 1024` chars, zero `<` or `>`), and no extraneous `.md` files were added at `skills/silicon-forge/` root
- [ ] **Zero PII / Leaked Secrets:** Sanitized via `python -B skills/silicon-forge/scripts/contribute_finding.py` (zero live usernames, computer names, non-placeholder `C:\Users\<name>` paths, MAC/IP addresses, serials/UUIDs, Wi-Fi SSIDs, VPN names, or tokens)
- [ ] **Zero Silicon-Lottery Cargo Cult:** Contains a generalizable, mechanism-backed engineering rule or fix — **not** personal chip-specific Curve Optimizer / VF / MHz lottery offsets
