# Capability review — GL-X750 Field Console

Senior-engineer pass over the repo on 2026-12-25 (`unrestricted-testing`
branch). Hardware facts from `docs/TARGET-ENVIRONMENT.md`: QCA9533 rev 2,
OpenWrt 22.03.4, `ath79/nand`/`mips_24kc`, 121 MB RAM, 28.5 GiB extroot,
884 packages. The console is a LuCI/Lua 5.1 + Python-adapter layer over
native tools; every capability below is a structured action on an already
installed binary unless marked NEW PACKAGE.

## Current SDR surface (already built)

- `radio.rtl433_snapshot` — structured rtl_433: 16 frequencies, decoder
  IDs 1–175, json/kv/csv, analyzer off/analyze/pulse. Installed 20.11-2.
- `adsb.receive` — readsb 3.9.0, `--no-interactive`, no networking.
- `radio.ais` — rtl_ais 0.3, NMEA to local port 10110.
- `radio.receiver_tools` — rtl_test benchmark/ppm, rtl_tcp stream.
- `wireless.monitor` / `wireless.survey` — monitor-mode capture on the
  router's own radios.

## SDR additions (installed binaries, not yet exposed)

| # | Capability | Binary | Notes |
|---|---|---|---|
| S1 | FM demodulation + WAV recording | `rtl_fm` | NOAA APT audio at 137 MHz; also FM broadcast, SSB/AM modes. Low CPU. |
| S2 | Band-occupancy spectrum survey | `rtl_power` | CSV power bins per frequency; ideal field survey artifact. |
| S3 | Raw I/Q capture to extroot | `rtl_sdr` | Offline decode later (AIS, POCSAG, LoRa). 2.048 MS/s = 4 MB/s; budget artifact size. |
| S4 | dump1090 Mode A/C + baseStation JSON | `dump1090` | Complements readsb; already installed, only referenced in manifests. |
| S5 | rtl_433 decoder expansion | `rtl_433` | 20.11 ships 175+ decoders (POCSAG, LoRa, TPMS, smart meters, weather). Console caps IDs at 175 already — extend to full `-R help` list and add 868/915 MHz presets. |
| S6 | NOAA APT image decode | `rtl_fm` + decoder | Needs a WAV→image decoder (noaa-apt Rust binary or aptdec). Not installed; small, no GPU needed. |
| S7 | rtl_ais NMEA → structured JSON | `rtl_ais` | Convert NMEA to JSONL for the console artifact format. |
| S8 | Spectrum waterfall rendering | `rtl_power` CSV | Render PNG server-side (no Python on router? python3 is present for adapters) or client-side from CSV. |

## Human-shape / presence sensing (the "map people with radio" ask)

The router's own QCA9533 CSI extraction is disputed (AR9331: no; QCA9531:
contested; QCA9558: yes). Do not bet the product on it.

| # | Capability | Path | Notes |
|---|---|---|---|
| H1 | Wi-Fi CSI presence detection | ESP32-S3 CSI sensor → USB serial / UDP → router | Reliable: espressif/esp-csi, esp32-csi-presence, WiFi-Rader. Router is hub; sensor is a $10 dongle. |
| H2 | Fall / breathing / activity | `wisense` (Python, statistical, no PyTorch) | Presence, fall, breathing-rate, coarse activity, occupant count. Feeds the serial/UDP CSI stream. |
| H3 | Router-as-sender CSI | ESP32 pings router; router replies carry CSI | Only one ESP32 needed; depends on router Wi-Fi behaviour. |
| H4 | CSI capture archive | USB serial ingest → extroot | Labelled captures for later model training. |
| H5 | mmWave pose (RF-Pose class) | NEW HARDWARE | Requires FMCW mmWave radar (e.g. AWR1642); inference needs a GPU host — offload to the Acer/VPS, router is just the bridge. Research-only until hardware exists. |

## Other installed-but-unexposed capabilities

| # | Capability | Binary | Notes |
|---|---|---|---|
| N1 | Ham radio rig control | `rigctl` | In manifest expectations only; no operator code. |
| N2 | Camera motion streaming | `Motion` / `v4l2rtspserver` | Installed, init-disabled; privacy consent required. |
| N3 | Serial-to-network bridge | `ser2net` | Installed; not exposed. |
| N4 | Bandwidth/traffic accounting | `nlbwmon` / `vnstat2` | vnstat2 already used by monitoring? verify; nlbwmon not exposed. |
| N5 | Web terminal | `ttyd` | Installed; intentionally not exposed (WAN policy). |
| N6 | Forensics: YARA/hashdeep/ssdeep/checksec | installed | forensics.* exists — check coverage vs. full CLI. |
| N7 | `mbpoll` Modbus client | ABSENT | Modbus write still blocked on a write-capable client (documented). |
| N8 | `candump`/`cansend` | ABSENT (canutils empty payload) | CAN needs a real interface + payload decision. |
| N9 | `fastboot`, `flashrom` | ABSENT | Android fastboot and flashrom-USB unavailable until packages land. |
| N10 | `gpsdecode`/`cgps` | installed | gps.* exists; check whether decode path is exposed. |

## Feasibility notes

- QCA9533 has one CPU core and ~37 MB free RAM at idle; every SDR job is
  short-lived and bounded (existing pattern). rtl_433/rtl_power/rtl_sdr at
  2.048 MS/s are the heaviest; cap durations and artifact sizes.
- No GNU Radio / SoapySDR / HackRF support on this target — building them
  for mips_24kc is a research project, not a patch. HackRF would need
  libhackrf + SoapySDR module built from source; treat as Phase 6.
- extroot has 28.5 GiB: I/Q captures and rtl_power surveys belong there,
  never /tmp.
