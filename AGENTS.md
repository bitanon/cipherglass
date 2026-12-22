# AGENTS.md

`pqc-scanner` lists the cryptography in a codebase and says what a quantum
computer could break. It is a private commercial product. Never publish it,
its code or its reports.

## Commands

```sh
go vet ./... && gofmt -l .
go test ./...
go test ./internal/scan -fuzz FuzzBytes -fuzztime 30s -fuzzminimizetime 1x
go run ./cmd/pqc-scanner scan path
sh scripts/build.sh 0.1.0          # all platforms, into dist/
```

## Layout

- `internal/algo`: names, families and the risk of each algorithm.
- `internal/source`: the lexer that blanks comments and strings, and reads
  arguments and constants. Every language except Go goes through it.
- `internal/rules`: the rules, one file per group of languages.
- `internal/gocode`: Go, through the standard library's parser.
- `internal/artifact`: certificates, keys, SSH keys, JWK, key stores.
- `internal/scan`: walks files, reads dependencies, writes the advice.
- `internal/policy`: the transition dates.
- `internal/report`: text, Markdown, JSON, SARIF, CycloneDX, HTML.
- `internal/cli`: commands, baselines, exit codes.

## Rules

- **Only the standard library.** Customers review what they run.
- **No network, and no key material in any output.**
- **Say when something is unknown.** An algorithm chosen at run time is a
  finding to review, never a guess.
- **Every rule has a sample.** Add a line to `internal/scan/testdata/samples`
  that ends in `want: NAME`. A line without `want:` must give nothing, so
  add lines that only look like cryptography too.
- **Finding IDs are a contract.** Baselines store them. A change to a rule's
  id, an algorithm's name or a use's name makes old findings look new.
- **Dates and library versions carry a source.** Check them against the
  primary document before changing them, in `policy.go`, `advice.go` and
  `deps.go`.
- The product name is `Tool` in `internal/report/report.go`, plus the
  settings file, the ignore comment and the module path.
- Commit messages are one plain title line. No body and no co-author.
