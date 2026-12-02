# Agent rooting & modem connector guide (authorized devices only)

This document tells an AI agent how to prepare a **modem/AP you own, or one you
have explicit written authorization to test**, so it can run the HUSH//NET
capture agent. HUSH//NET itself is defensive: it only listens. Root on the modem
is needed solely to run the capture agent (and, on the test bench, to attach a
second agent without disturbing the management link).

> **Hard boundary:** Do not attempt to gain root on any device you do not own or
> are not explicitly authorized to test. Do not use or write exploit code, do not
> bypass authentication on third-party hardware, and do not run a CVE exploit
> against a device outside the authorized scope. If no vendor-supported access
> path exists, stop and report that fact. This guide documents **how to research
> and assess**, not how to break into devices.

---

## 0. Gates the agent must pass before doing anything

1. **Authorization evidence** — record who owns the device, the scope (model,
   serial, network), and the date. If missing, stop.
2. **Impact assessment** — rooting can void warranty and brick firmware. Require
   a rollback plan (stock firmware image, config backup, recovery method).
3. **Isolation** — use a bench network; never point testing at a neighbor,
   ISP-managed, or corporate device.
4. **Blast radius** — on the VR400 test topology, the 5 GHz uplink
   (`wlp7s0` / `Uplink-5G-9f31` in the pseudonymized report) is the **only**
   management path. Never unbind, disable, or reconfigure it.

---

## 1. Identify the device and its firmware

Collect without modifying anything:

```sh
# From the host, if the web UI/SSH is already accessible
# - model, hardware revision, firmware version, board/chipset, LAN MAC
# - whether SSH/telnet/serial/UART/JTAG are already exposed
```

Record a facts table:

| Field | Value |
| --- | --- |
| Vendor / model / revision | |
| Firmware version / build date | |
| SoC / Wi-Fi chipset | |
| Existing management access | web UI / SSH / serial / none |
| Authorized scope reference | ticket / owner statement |
| Rollback asset | stock firmware image + config backup |

Back up the current configuration and firmware before any change.

---

## 2. Prefer supported, non-destructive access paths (in this order)

1. **Vendor-supported SSH / developer shell** — many business/ISP modems expose
   an SSH daemon that can be enabled in the UI with an explicit operator action.
2. **Web UI diagnostic shell** — some firmwares have a documented "diagnostics"
   page; use only what the vendor documents for owner support.
3. **Serial console (UART)** — on a device you own, a documented TTL-UART header
   can provide a bootloader or root shell. Use the board's documented pinout,
   correct voltage, and a USB-TTL adapter. This is physical access to your own
   hardware, not network exploitation.
4. **Bootloader unlock / OEM developer firmware** — follow vendor instructions.
5. **JTAG/SWD** — last hardware-backed resort on owned hardware, with the
   vendor's documented header and tooling.

If none of these are available on your exact model/revision, report that root is
not reasonably obtainable through authorized means and stop. Do not escalate to
exploitation of third-party devices.

---

## 3. CVE research methodology (assessment, not exploitation)

The agent should search public vulnerability databases for the **exact model,
revision and firmware** found in step 1, then summarize applicability.

Useful public sources:

```sh
# NVD (no key needed for low rate limits)
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=<MODEL>&resultsPerPage=20"

# Also check:
# - https://www.cve.org/  (MITRE CVE records)
# - vendor security advisories for the exact product
# - https://nvd.nist.gov/vuln/search
```

### Example CVEs in the same TP-Link modem/router families

These are **public records found during preparation of this guide**, not
confirmed present on the Archer VR400 V2 used in the live test. The agent must
verify applicability against its own model/firmware before drawing conclusions.

| CVE | Product family | Type | Reference |
| --- | --- | --- | --- |
| CVE-2023-31756 | Archer VR1600V (<= 0.1.0 0.9.1) | Command injection in administrative web portal | https://nvd.nist.gov/vuln/detail/CVE-2023-31756 |
| CVE-2021-4144 | TL-WR802N V4 (< 211202) | OS command injection | https://nvd.nist.gov/vuln/detail/CVE-2021-4144 |
| CVE-2021-44827 | Archer C20i | Authenticated OS command injection | https://nvd.nist.gov/vuln/detail/CVE-2021-44827 |
| CVE-2021-42232 | Archer A7 V5_210519 | Command injection via `/usr/bin/tddp` | https://nvd.nist.gov/vuln/detail/CVE-2021-42232 |
| CVE-2023-36498 | ER7206 Omada 1.3.0 | Post-auth command injection (PPTP client) | https://nvd.nist.gov/vuln/detail/CVE-2023-36498 |
| CVE-2023-42664 | ER7206 Omada | Post-auth command injection (PPTP global config) | https://nvd.nist.gov/vuln/detail/CVE-2023-42664 |

**No exploit steps are included here deliberately.** For each CVE, record:

| CVE | Affected firmware | Confirmed on my device? | Patch / fixed firmware | Action |
| --- | --- | --- | --- | --- |

If a CVE applies and the device is owned/authorized, the safe actions are: apply
the vendor's fixed firmware, restrict management access to a trusted LAN, and if
root access is still required for the capture agent, use a vendor-supported
method. Escalate to a qualified security lab rather than running an exploit.

---

## 4. Decision tree

```
Is the device owned/explicitly authorized? ── no ──> STOP
            │ yes
Is there a documented SSH/serial/unlock path? ── yes ──> use it; go to §5
            │ no
Do CVEs apply to this exact firmware? ── no ──> STOP: report not feasible
            │ yes
Apply vendor fix; ask vendor/lab for supported debug access ──> go to §5 if granted
```

**Always stop if:** authorization is unclear, a rollback image is unavailable,
or the only path is exploitation of a device outside the authorized scope.

---

## 5. Connector: make the rooted modem ready for HUSH//NET

Once root has been obtained **through an authorized path**, set up the capture
agent. This mirrors the validated VR400 topology in `README.md`.

1. **Enable local management only** — keep SSH/admin bound to the trusted LAN.
   Do not expose the agent port to WAN.
2. **Install the capture agent** on the modem (example path/pattern from the
   validated bench; filenames differ by platform):

   ```sh
   # on the modem (root)
   /tmp/vr400agent -w wl0 -m 0 -p 7000 -t 600 > /tmp/vr400agent-7000.log 2>&1 &
   ```

   `-w` selects the 2.4 GHz capture interface, `-m 0` the band, `-p` the TCP
   port, `-t` the client timeout. Persist it with the modem's init system if it
   must survive reboot, and log to a file you can inspect.

3. **Optional second agent** (only if another tool needs `:7000`):

   ```sh
   /tmp/vr400agent -w wl0 -m 0 -p 7001 -t 600 > /tmp/vr400agent-7001.log 2>&1 &
   ```

   Both agents share the same radio; channel changes are global. Pin the monitor
   with `--channel <AP channel>` for stable capture.

4. **Point HUSH//NET at it** from the host:

   ```sh
   PYTHONPATH=src python3 -m hushnet \
     --source vr400 --host <modem-ip> --port 7000 \
     --ssid "YourNetwork" --bssid <legitimate-bssid> --channel <AP-channel> \
     --web-port 8080
   ```

5. **Verify** — the UI must show `connected`, a non-zero frame rate, and the
   target SSID/BSSID learned from real beacons. A TCP connection with no HELLO
   means another client owns the single-client agent; see `README.md`.
6. **Keep the management path untouched** — do not unbind/rebind kernel drivers
   or reconfigure the 5 GHz uplink used to reach the modem.
7. **Injection stays off-modem** — if you also run a test transmitter, drive a
   separate USB adapter in userland; never attach it to the monitor's agent port.

Record the final configuration in `docs/LIVE-TEST-REPORT.md`, with identifiers
pseudonymized before publishing.

---

## 6. What the agent must return

A short report containing:

- model/revision/firmware and proof of authorization;
- CVE research table with links and applicability verdicts;
- the exact authorized root method used and the rollback assets;
- connector commands, ports, interface, and verification output;
- confirmation that the management uplink was not touched;
- any residual risk and the recommended next action.
