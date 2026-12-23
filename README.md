# Cipherglass

Finds the cryptography in a codebase, shows what a quantum computer could
break, and says what to move to.

It is one program with no dependencies. It only reads files, and it never
uses the network, so source code stays where it is.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/images/report-dark.png">
  <img src=".github/images/report-light.png" width="800" alt="The report of a small example project: 9 uses of cryptography, 4 to do first, and how long NIST allows each algorithm">
</picture>

## Install

Download the program from the
[releases](https://github.com/bitanon/cipherglass/releases), or build it with
Go 1.27 or later:

```sh
go install github.com/bitanon/cipherglass/cmd/cipherglass@latest
```

The programs are not signed yet, so macOS and Windows show a warning at the
first start. `SHA256SUMS` in each release lists their checksums.

```sh
cipherglass scan path/to/project
cipherglass scan path/to/project -o report.html -o report.cbom.json
```

## What it finds

| Where | What |
| --- | --- |
| Code | Go, Java, Kotlin, Scala, Python, JavaScript, TypeScript, C, C++, C#, Rust, PHP, Ruby, Swift, Dart |
| Configuration | nginx, Apache, HAProxy, OpenSSL and SSH settings, Terraform, cert-manager, shell commands |
| Files | X.509 certificates, private and public keys, SSH keys, JWK, key stores |
| Dependencies | cryptographic libraries in 9 package ecosystems, and the version that adds post-quantum support where that is confirmed |

Each use gets a priority:

- **Do first**: key exchange and encryption that an attacker can record today
  and decrypt later, and keys that are too short even now.
- **Plan**: signatures and keys that a quantum computer can forge or recover,
  and ciphers that are weak today.
- **Review**: weak hashes, classical algorithms kept as a fallback beside a
  post-quantum one, and algorithms that are chosen at run time.
- **No action**: AES, SHA-2, ML-KEM, ML-DSA and others with no known
  practical quantum attack.

## Reports

The file name picks the format: `.html` for people, `.json` for other
programs, `.sarif` for code scanning, `.cbom.json` for a CycloneDX 1.7
cryptography bill of materials, and `.md` or `.txt`.

`--policy` compares the result with a transition plan:

| Policy | Source |
| --- | --- |
| `nist` (default) | NIST IR 8547 |
| `cnsa2` | NSA CNSA 2.0 |
| `asd` | Australian ISM |

To join the results of many repositories into one report:

```sh
cipherglass scan shop  --name shop  -f none -o shop.json
cipherglass scan billing --name billing -f none -o billing.json
cipherglass combine shop.json billing.json --name "Acme" -o acme.html
```

## In CI

Accept what is there today, and fail only on new uses:

```sh
cipherglass scan . --write-baseline .cipherglass-baseline.json   # once, then commit it
cipherglass scan . --baseline .cipherglass-baseline.json --fail-on medium
```

The baseline does not depend on line numbers, so moving code does not make an
old finding new. The exit code is 0 for a pass, 1 for new findings and 2 for
an error.

As a GitHub Action:

```yaml
- uses: actions/checkout@v7
- uses: bitanon/cipherglass@v0.2.1
  with:
    reports: cipherglass.html cipherglass.sarif
    args: --baseline .cipherglass-baseline.json --fail-on medium
```

To turn off one finding, put `cipherglass:ignore` and a reason in a comment on
its line or alone on the line above. Settings for a project go in
`.cipherglass.json`:

```json
{
  "name": "Shop",
  "exclude": ["third_party/**"],
  "policy": "nist",
  "failOn": "medium",
  "baseline": ".cipherglass-baseline.json"
}
```

A pull request can change both files, so ask for a review of changes to them.

## Limits

- It reads code, it does not run it. An algorithm that is chosen at run time,
  or through a company's own wrapper, is reported for review or not seen.
- Only Go is parsed in full. Other languages are read with a lexer and rules
  for known libraries, so a library without a rule is not seen.
- Tests, documents and examples are scanned but left out of the totals.
  `--include-tests` adds them.
- Cryptography inside databases, cloud services, hardware and compiled
  programs is out of reach.
- The policy dates and library versions were checked in December 2026.

## Contributing

A wrong or missing finding is the most useful thing to report: open an issue
with a few lines of code that show it. [CONTRIBUTING.md](CONTRIBUTING.md) says
how to add a rule, and [SECURITY.md](SECURITY.md) how to report a
vulnerability in the scanner itself.

## License

[BSD-3-Clause](LICENSE). A [Bitanon](https://bitanon.dev) project. If it is
useful to you, you can [sponsor it](https://github.com/sponsors/dipu-bd).
