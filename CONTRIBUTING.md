# Contributing

## Report a wrong or missing finding

Open an issue with the shortest code that shows it, the language, and what you
expected. Leave out private code and keys: a made-up example is enough.

## Add or fix a rule

1. Add a line to the file of its language in `internal/scan/testdata/samples`.
   End it with a comment `want: NAME`, where `NAME` is the algorithm to find. A
   line without `want:` must give no finding, so add lines that only look like
   cryptography too.
2. Run `go test ./...` and see it fail.
3. Change the rule in `internal/rules`, or in `internal/gocode` for Go.
4. Run the checks:

```sh
gofmt -l .
go vet ./...
go test ./...
```

[AGENTS.md](AGENTS.md) describes the layout and the rules of the code. Two
matter most: only Go's standard library is used, and the scanner never uses
the network.

A policy date or a library version needs a link to its primary source in the
pull request.

By contributing you agree that your work is under the
[BSD-3-Clause license](LICENSE).
