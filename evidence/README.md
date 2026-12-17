# Evidence

Evidence set for the SENDMAIL SMTPServerAddress command-injection finding,
in the order it should be archived:

1. Two to three full run logs of `python3 poc.py` (the complete terminal
   output including the verdict line and exit code 0).
2. Serial-console excerpts of one run: the `SERVD` service restart sequence,
   `SERVD: event [SENDMAIL/default]`, and `id: not found` (the injected
   marker executing). The `SERVD: event [DBSAVE/default]` line documents
   why the payload persists.
3. Cleanup confirmations: the final read-back showing `SMTPServerAddress`
   empty after the finally-block restoration.

Redaction rules:

- Remove real passwords, `HNAP_AUTH` HMAC values, `uid` cookies, and any
  session material. The default PoC never prints them; do not add them.
- Remove internal host paths and real intranet addresses.
- Do not fabricate logs or screenshots. Asserted-but-unobserved output is
  not evidence.
- Serial-console excerpts must be verbatim except for redactions; state any
  redaction inline.

Actual sanitized run logs:

Three consecutive end-to-end runs of the current `poc.py` on 2026-12-17
against the FirmAE full-system QEMU emulation of firmware 2.05WWB02. Each
log is the verbatim terminal output; each run exited with code 0. The
default PoC never prints session material, so nothing was redacted —
nothing sensitive was printed.

- `poc_run1.log`: `[VULNERABLE]`; serial shows `SERVD: event
  [SENDMAIL/default]` and `id: not found`; read-back confirms the stored
  payload; cleanup verified.
- `poc_run2.log`: same verdict, same execution evidence, cleanup verified.
- `poc_run3.log`: same verdict, same execution evidence, cleanup verified.
