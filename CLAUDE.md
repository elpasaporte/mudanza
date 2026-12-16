# CLAUDE.md

Guidance for Claude Code working in this repository.

## What this is

`mudanza` is a Go CLI that imports Bitwarden JSON, 1Password 1PUX, Apple Passwords / Safari CSV, Google Password Manager CSV and FIDO CXF exports into a gopass store, in the entry format pasaporte-android and puente read. The README has the formats and the use; `docs/entries.md` has the naming rules, the entry format and the conflict policies, and `docs/design.md` the privacy model, the tests and the release.

## Commands

```bash
just ci      # golangci-lint, go test -race, go mod tidy -diff, build, goreleaser check
just test
just lint
```

## Layout

`cmd/mudanza/main.go` calls `internal/cmd`. `internal/domain` (`secret`, `entry`, `naming`, `otp`, `plan`) does no I/O and imports nothing from `internal/infra`; `plan.Writer` is the interface the gopass store fills. `internal/infra` has `importer` (one file per format), `passkey` (the conversion through gopass's `pkg/passkey`), `csvfile` (a CSV reader that returns bytes) and `gopass` (the `Runner` over `os/exec`). `internal/cmd/importcmd` is the `import` command.

## Rules that matter

- **Write only through `gopass insert --multiline` with the body on stdin.** Never put a secret in an argument, never encrypt in mudanza, never write a `.gpg` file directly: gopass encrypts for every recipient of the folder.
- **Passkey lines come from gopass's own code.** `infra/passkey` wraps every passkey (CXF or Bitwarden) in a one-item CXF document and runs `passkey.ImportCXF` and `Credential.Encode` from gopass 1.17.6. Do not build the JSON line by hand. Bump gopass in `go.mod` with formato's vectors, and copy the new `vectors/gopass-<version>.json` from formato into `internal/infra/importer/testdata` unchanged.
- **Secrets are `secret.Bytes` and are cleared.** Decode JSON strings with `secret.Bytes` (it unquotes into bytes), grow buffers with `secret.Append`, read CSV with `csvfile`, and wipe the export, the import and every entry body. A title, URL or username may be a string; a password, seed, note, field value or key may not.
- **The report names entries and item titles only.** No secret goes into the output, a log line or an error; an importer's skip reason must not quote a value.
- **Entry text follows pasaporte-android's `PassEntry`**: password line, `url`, `username`, fields, the `otpauth://` line, notes. Names follow the gopass skill's layout (`websites/<domain>/<username>`, domain without `www.`, `passkeys/<rp-id>/<account>`); `naming.Segment` is gopass's `sanitizeName`.
- **No test touches a real store.** Fixtures are made-up exports with `example.com` data; passkey keys are generated at run time, except formato's public test vectors. `TestGopass` uses a throwaway GPG home and gopass home, and kills its gpg-agent. Never run `gopass show` on a real store while working here.
- **golangci-lint runs with `default: all`.** Suppress one line with `//nolint:<linter> // <reason>`; do not grow the disable list.
- **Releases mirror revisor's**: `homebrew_casks`, the secret `HOMEBREW_TAP_GITHUB_TOKEN` (gopass `token/github/elpasaporte-homebrew-tap`), SBOMs and `actions/attest`. Keep `.goreleaser.yaml` in step with revisor's.

## Public-repo hygiene

This repository is public. Never commit a key, a password, a store entry, a real `.gpg-id`, an email address, a token, a real export, or output from a real store.
