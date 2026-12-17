# Optional experiments — not required for review

Reviewers only need `python3 poc.py` from the repository root. The material in
this directory documents optional hardened verification performed in the
original laboratory investigation. None of it is part of the default execution
path. Run anything here only in an isolated, authorized environment.

## Hardened execution proof (optional)

The original laboratory verification additionally proved root execution
interactively by extending the payload marker to:

```
8.8.8.8;id>/dev/console;telnetd -l /bin/sh -p 9998;#
```

observing a root shell listener on port 9998 within 3 seconds
(`ps` showed `telnetd -l /bin/sh -p 9998` running as uid 0), and then killing
that process. Rules for repeating it:

- Isolated, authorized lab only (owned firmware on an isolated emulator).
- This starts a root shell listener; it is weaponization-grade. It must be
  killed immediately after verification.
- It is not part of the default PoC, not required for the vulnerability
  claim, and must not be shipped as a default code path.
- No script for it is provided in this public repository; the default PoC's
  benign marker is sufficient to document the vulnerability. If such a
  script is ever published, it must follow the redaction rules below.

## DBSAVE persistence experiment (optional)

The same Set action triggers a DBSAVE configuration commit, so the stored
payload persists across reboots and re-executes on every hourly schedule
tick and every log-full event. Verifying persistence requires rebooting the
device (or restarting the emulator) while the marker is stored — the
configuration is intentionally left in a modified state until cleanup. Risks:

- A crash or interruption between store and cleanup leaves the payload in
  the persistent configuration; restore manually (SysEmail=false,
  OnSchedule=false, SMTPServerAddress empty) before anything else.
- On the emulator, the laboratory login state can change after reboot.
- The public default PoC does not reboot the device; it verifies persistence
  by read-back only.

## Redaction rules for anything added here

- No real passwords, `PrivateKey` values, `HNAP_AUTH` values, `uid` cookies,
  or session material.
- No internal host paths or real intranet addresses.
- No captured traffic files (`.pcap`).
- Logs must be sanitized terminal output or serial-console excerpts with
  session material removed. Asserted-but-unobserved output is not evidence.
