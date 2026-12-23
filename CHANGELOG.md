# _next_

- Fixes the wording of the summary when only one use is to do first,
  and wraps the summary in the terminal.
- Finds much more in Dart: the ciphers, signatures, key exchange, password
  hashes, key derivation and MACs of `cipherlib`, `hashlib`, `cryptography`,
  `pointycastle` and `encrypt`. Files that are a part of a library now use
  its imports.
- Reads the code inside `${...}` in Dart and Kotlin strings.
- Leaves benchmarks out of the totals, like tests. `--include-tests` adds
  them.

# 0.2.1

- The GitHub Action is named Cipherglass and has an icon, for the GitHub
  Marketplace. The scanner itself is unchanged.

# 0.2.0

The first open-source version, under the BSD-3-Clause license.

- The scanner is now called Cipherglass. The program is `cipherglass`, the
  settings file `.cipherglass.json` and the ignore comment
  `cipherglass:ignore`.
- `go install` and the GitHub Action work for everyone.
- Releases include the licenses of the scanner and of Go.

# 0.1.0

The first version.

- Finds cryptography in 15 languages, server and TLS settings, Terraform,
  certificates, keys and dependency files.
- Sorts each use into do first, plan, review or no action, and suggests a fix.
- Compares the result with NIST IR 8547, NSA CNSA 2.0 or the Australian ISM.
- Writes text, HTML, Markdown, JSON, SARIF 2.1.0 and CycloneDX 1.7 reports.
- Fails a build only on new uses, with a baseline and `--fail-on`.
- Joins the results of many projects into one report.
- Runs offline as one program on Linux, macOS and Windows. The programs are
  not signed yet, so macOS and Windows show a warning at the first start.
