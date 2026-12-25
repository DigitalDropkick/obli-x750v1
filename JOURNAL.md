# x750v1 working journal

Branch: `unrestricted-testing`. Baseline `7202f58` (main). Originals of
every restriction change backed up in `~/backups/x750v1-restrictions-*`.
Nothing pushed, nothing deployed to the GL-X750.

## 2026-12-25 — restriction removal

- Baseline: `./scripts/validate-local.sh` exit 0 (needed `jq`, `lua5.1`,
  `shellcheck` installed locally first).
- Removed: all 33 `confirmation.required = true` gates in
  operator-phase3/phase4/apple/actions planners; `operator-v3.lua`
  `required=p.confirm~=nil` → `required=false` (phrases informational).
- Removed in `ddk-console`: job-count cap, singleton/resource exclusivity
  rejections, "ADB RESOURCE IS BUSY" probe lock, protected-disk/protected-USB
  inventory filters.
- Kept: server-side validation/argv construction, PID/job identity,
  cellular two-phase rollback confirmation, LuCI auth, input sealing.
- Tests updated to new policy; validator guards updated.
- Result: `./scripts/validate-local.sh` exit 0, 7/7 tests pass.
- Committed locally: `2c16ca0`. Not pushed (project git discipline).

## 2026-12-25 — senior review + SDR research

- Read: docs/ (NEXT-MODULES, TARGET-ENVIRONMENT, ARCHITECTURE via
  references), tools/*.json registry (92 actions, all enabled),
  operator-*.lua, ddk-console gates.
- SDR today: rtl_433 (structured), readsb ADS-B, rtl_ais, rtl_test/rtl_tcp
  benchmark+stream. rtl_fm, rtl_power, rtl_sdr, dump1090 installed but
  not exposed. rigctl only in manifest expectations.
- CSI human sensing: QCA9533 extraction disputed; ESP32-CSI path viable.
- Full capability list: docs/CAPABILITY-REVIEW.md.
