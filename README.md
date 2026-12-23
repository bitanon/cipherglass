<h1 align="center">
  <img src="brand/icon.png" width="128" alt="The Cipherglass logo: a letter C drawn as a magnifying glass, over an amber dot"><br>
  Cipherglass
</h1>

<p align="center">
  <b>Find the cryptography in your code, and what a quantum computer could break.</b>
</p>

<p align="center">
  <a href="https://github.com/bitanon/cipherglass/releases/latest"><img src="https://img.shields.io/github/v/release/bitanon/cipherglass?label=release&amp;color=3b82f6" alt="Latest release"></a>
  <a href="https://github.com/bitanon/cipherglass/actions/workflows/ci.yml"><img src="https://github.com/bitanon/cipherglass/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/bitanon/cipherglass?logo=go&amp;logoColor=white&amp;label=go" alt="Go version"></a>
  <a href="#-check-every-pull-request"><img src="https://img.shields.io/badge/GitHub_Action-ready-2088FF?logo=githubactions&amp;logoColor=white" alt="GitHub Action"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BSD--3--Clause-2c6e49" alt="License: BSD-3-Clause"></a>
</p>

<p align="center">
  15 languages &middot; Server settings &middot; Certificates and keys &middot; Dependencies &middot; HTML, SARIF, CycloneDX reports &middot; CI checks
</p>

<p align="center">
  <b>
    <a href="#-download">Download</a> &nbsp;|&nbsp;
    <a href="#-quick-start">Quick start</a> &nbsp;|&nbsp;
    <a href="#-what-it-finds">What it finds</a> &nbsp;|&nbsp;
    <a href="#-reports">Reports</a> &nbsp;|&nbsp;
    <a href="#-check-every-pull-request">Pull requests</a> &nbsp;|&nbsp;
    <a href="#-settings">Settings</a>
  </b>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/images/report-dark.png">
    <img src=".github/images/report-light.png" width="860" alt="The HTML report of a small example project: 9 uses of cryptography, 4 to do first, and how long NIST allows each algorithm">
  </picture>
  <br>
  <sub>The HTML report of a small example project.</sub>
</p>

Cipherglass is one program that lists every use of cryptography it finds in a
project, puts the urgent ones first and says what to move to. It only reads
files and never uses the network, so source code stays where it is.

## ✨ Highlights

|     | Feature | What you get |
| :-: | --- | --- |
| 🔍 | **Wide coverage** | Code in 15 languages, server settings, certificates, keys and dependencies. |
| 🚦 | **Urgent work first** | Data that can be recorded today and decrypted later comes before signatures that can only be forged later. |
| 🧭 | **Clear next steps** | A suggested fix for every use that needs work, with the library version that supports it where that is confirmed. |
| 📅 | **Official dates** | When NIST, the NSA and the Australian ISM stop allowing each algorithm. |
| 📄 | **Reports to share** | HTML for people, SARIF for code scanning, and a CycloneDX bill of materials. |
| 🤖 | **Pull request checks** | Accept what is there today, and fail only on new uses. |
| 🔒 | **Runs offline** | One program with no dependencies. It reads files and sends nothing. |

## 📦 Download

| Platform | Programs |
| --- | --- |
| Linux | [x86-64](https://github.com/bitanon/cipherglass/releases/latest/download/cipherglass-linux-amd64) and [ARM64](https://github.com/bitanon/cipherglass/releases/latest/download/cipherglass-linux-arm64) |
| macOS | [Apple silicon](https://github.com/bitanon/cipherglass/releases/latest/download/cipherglass-darwin-arm64) and [Intel](https://github.com/bitanon/cipherglass/releases/latest/download/cipherglass-darwin-amd64) |
| Windows | [x86-64](https://github.com/bitanon/cipherglass/releases/latest/download/cipherglass-windows-amd64.exe) |

On Linux and macOS, make it executable with `chmod +x`. The programs aren't
signed by Apple or Microsoft yet, so macOS and Windows show a warning at the
first start. [Every release](https://github.com/bitanon/cipherglass/releases) lists
the SHA-256 checksums of its files.

Or build it with Go 1.27 or later:

```sh
go install github.com/bitanon/cipherglass/cmd/cipherglass@latest
```

## 🚀 Quick start

```sh
cipherglass scan path/to/project                    # print the result
cipherglass scan path/to/project -o report.html     # or write a report
```

A small project with a Go, a Python and a JavaScript file gives this:

```console
$ cipherglass scan shop
shop  3 files read, policy: NIST IR 8547 on 2026-12-23

3 uses of cryptography found. 2 need work. Start with the one to do first. It protects data
that an attacker could record today and decrypt later.

DO FIRST (1)

  X25519  key exchange  deprecated after 2030, not allowed after 2035
    X25519 protects data in a way a quantum computer can undo. Traffic or files captured
    today can be decrypted later.
    api/session.go:9
    Fix: Use ML-KEM-768 together with the classical exchange (a hybrid), so that both must
    be broken. In Go, use crypto/mlkem (Go 1.24), or crypto/hpke with MLKEM768X25519 (Go
    1.26).

PLAN (1)

  ECDSA P-256  token signing  deprecated after 2030, not allowed after 2035
    ECDSA P-256 signatures can be forged once a large quantum computer exists.
    web/login.js:4
    Fix: Tokens that expire soon are not urgent, because a signature is only at risk once a
    quantum computer exists. Keep the algorithm in configuration, and move to ML-DSA-65 (RFC
    9964) when your JWT library supports it.

NOTHING TO DO
  AES-GCM (1)
```

## 🔎 What it finds

| Where | What |
| --- | --- |
| **Code** | Go, Java, Kotlin, Scala, Python, JavaScript, TypeScript, C, C++, C#, Rust, PHP, Ruby, Swift, Dart |
| **Configuration** | nginx, Apache, HAProxy, OpenSSL and SSH settings, Terraform, cert-manager, shell commands |
| **Files** | X.509 certificates, private and public keys, SSH keys, JWK, key stores |
| **Dependencies** | Cryptographic libraries in 9 package ecosystems, and the version that adds post-quantum support where that is confirmed |

Each use gets a priority:

| Priority | What it means |
| --- | --- |
| 🔴&nbsp;**Do&nbsp;first** | Key exchange and encryption that an attacker can record today and decrypt later, and keys that are too short even now |
| 🟠&nbsp;**Plan** | Signatures and keys that a quantum computer can forge or recover, and ciphers that are weak today |
| 🔵&nbsp;**Review** | Weak hashes, classical algorithms kept as a fallback beside a post-quantum one, and algorithms that are chosen at run time |
| 🟢&nbsp;**No&nbsp;action** | AES, SHA-2, ML-KEM, ML-DSA and others with no known practical quantum attack |

## 📄 Reports

The file name picks the format. Repeat `-o` for more than one.

| File name | Format | Made for |
| --- | --- | --- |
| `report.html` | One HTML page | Sharing with people |
| `report.sarif` | SARIF | Code scanning, such as GitHub's |
| `report.cbom.json` | CycloneDX 1.7 | A cryptography bill of materials |
| `report.json` | JSON | Other programs, and `combine` |
| `report.md`, `report.txt` | Markdown, text | Issues, wikis and logs |

`--policy` picks the transition plan that sets the dates:

| Policy | Source | Who follows it |
| --- | --- | --- |
| `nist` (default) | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) | US federal agencies and many of their suppliers |
| `cnsa2` | NSA CNSA 2.0 | US national security systems and their suppliers |
| `asd` | Australian ISM | Australian government systems and their suppliers |

To join many repositories into one report, scan each one to JSON and combine
them:

```sh
cipherglass scan shop    --name Shop    -f none -o shop.json
cipherglass scan billing --name Billing -f none -o billing.json
cipherglass combine shop.json billing.json --name "Acme" -o acme.html
```

## 🤖 Check every pull request

First accept what is there today, and commit the baseline:

```sh
cipherglass scan . --write-baseline .cipherglass-baseline.json
```

Then add the Action to a workflow. It fails only on new uses:

```yaml
- uses: actions/checkout@v7
- uses: bitanon/cipherglass@v0.4.0
  with:
    reports: cipherglass.html cipherglass.sarif
    args: --baseline .cipherglass-baseline.json --fail-on medium
```

In any other CI, run the program itself:

```sh
cipherglass scan . --baseline .cipherglass-baseline.json --fail-on medium
```

The baseline does not depend on line numbers, so moving code does not make an
old finding new. The exit code is 0 for a pass, 1 for new findings and 2 for
an error.

## 🔧 Settings

Settings for a project go in `.cipherglass.json`:

```json
{
  "name": "Shop",
  "exclude": ["third_party/**"],
  "policy": "nist",
  "failOn": "medium",
  "baseline": ".cipherglass-baseline.json"
}
```

To turn off one finding, put `cipherglass:ignore` and a reason in a comment on
its line or alone on the line above. A pull request can change both, so ask
for a review of changes to them.

`cipherglass help` lists every option.

## 🚧 Limits

- **It reads code, it does not run it.** An algorithm that is chosen at run
  time, or through a company's own wrapper, is reported for review or not
  seen.
- **Only Go is parsed in full.** Other languages are read with a lexer and
  rules for known libraries, so a library without a rule is not seen.
- **Tests, documents and examples are left out of the totals.** They are still
  scanned, and `--include-tests` adds them.
- **Some places are out of reach:** cryptography inside databases, cloud
  services, hardware and compiled programs.
- **Dates change.** The policy dates and library versions were checked in
  December 2026.

## 🤝 Contributing

A wrong or missing finding is the most useful thing to report: open an
[issue](https://github.com/bitanon/cipherglass/issues) with a few lines of code that
show it. [CONTRIBUTING.md](CONTRIBUTING.md) says how to add a rule, and
[SECURITY.md](SECURITY.md) how to report a vulnerability in the scanner itself.

## License

[BSD-3-Clause](LICENSE). A [Bitanon](https://bitanon.dev) project. If it is
useful to you, you can [sponsor it](https://github.com/sponsors/dipu-bd).
