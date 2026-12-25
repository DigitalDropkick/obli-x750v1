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

## 2026-12-25 — DEPLOYED

- Re-ran deploy.sh from Acer after resyncing to HEAD (e506909). Deploy
  exit 0; backup /root/ddk-backups/20261225T225104Z-field-console-v4.
- Verified on device: VERSION 4.2.1, renderCollection + collection menu
  entry present, operator-phase3 20x required=false / 0x required=true,
  ddk-network-tools + ddk-snmp binaries installed, /ddk HTTP 301 (login
  redirect). Router still on 4.2.1 lineage; no reboot, no service restart.
- Remaining: browser smoke test of Collection page (login, cards launch
  jobs, radar refresh against a real wireless.survey run).

- Imported deployed 4.2.1 (SNMP, ddk-network-tools, expanded network
  discovery) onto merge-4.2.1; merged unrestricted-testing. Collection
  page survived. Validator green after: version strings to 4.2.1,
  network.smb review entry, ddk-snmp size exemption, test fixtures for
  network.snmp/compare_scans, SC2329 suppressions.
- Deploy blocked at remote installer allowlist (ddk-network-tools not
  allowlisted) — fixed in 5f85db3, pushed. Deploy NOT yet run to completion;
  router still on stock 4.2.1. STOPPING POINT: branch merge-4.2.1 pushed,
  tree clean, awaiting model-serving restart. Next: re-run deploy.sh from
  Acer (control socket via sshpass), then verify Collection page on device.

- Read: docs/ (NEXT-MODULES, TARGET-ENVIRONMENT, ARCHITECTURE via
  references), tools/*.json registry (92 actions, all enabled),
  operator-*.lua, ddk-console gates.
- SDR today: rtl_433 (structured), readsb ADS-B, rtl_ais, rtl_test/rtl_tcp
  benchmark+stream. rtl_fm, rtl_power, rtl_sdr, dump1090 installed but
  not exposed. rigctl only in manifest expectations.
- CSI human sensing: QCA9533 extraction disputed; ESP32-CSI path viable.
- Full capability list: docs/CAPABILITY-REVIEW.md.
