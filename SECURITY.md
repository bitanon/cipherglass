# Security policy

## Supported versions

Fixes are published in new releases, for the latest version only.

## Report a vulnerability

Do not open a public issue. Use **Report a vulnerability** in the
[Security tab](https://github.com/bitanon/pqc-scanner/security) and include the
version, the steps to reproduce it and its impact. We aim to answer within a
few business days, and we publish an advisory once a fix is released.

## In scope

The scanner reads code that may come from someone you don't know, so these
count as vulnerabilities:

- A scanned file that runs code, or that makes the scanner write outside the
  report files you named.
- A scanned file that puts working HTML or script into a report.
- Key material or a password from a scanned file in any report.
- A scanned file that crashes the scanner, or makes it run without end.

A wrong or missing finding is a bug, not a vulnerability: open an issue for it.
