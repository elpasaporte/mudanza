# mudanza

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

*Mudanza* is Spanish for "move", as in moving house: everything is packed in one place and unpacked in the next. This one moves passwords, one-time codes and passkeys from another password manager into a [gopass](https://www.gopass.pw/) store.

## Introduction

`mudanza` is a command-line tool that reads the export file of another password manager and writes each account into a gopass store, in the entry format that the rest of [elpasaporte](https://github.com/elpasaporte) reads: the Android client [pasaporte-android](https://github.com/elpasaporte/pasaporte-android), the browser extension [puente](https://github.com/elpasaporte/puente) and the auditor [revisor](https://github.com/elpasaporte/revisor).

| Format | `--from` | What is imported |
| --- | --- | --- |
| Bitwarden JSON export, unencrypted | `bitwarden` | Logins with their URIs, custom fields, TOTP and passkeys |
| 1Password 1PUX export | `1password` | Logins and passwords with their TOTP and section fields |
| Apple Passwords or Safari CSV | `apple` | Logins with their notes and TOTP |
| Google Password Manager CSV | `google` | Logins with their notes |
| FIDO Credential Exchange Format 1.x, unencrypted JSON | `cxf` | Logins (`basic-auth`), TOTP, notes, custom fields and passkeys |

Everything else (cards, identities, secure notes, SSH keys, archived 1Password items) is not imported and is listed by name at the end of the run. 1PUX, Apple's CSV and Google's CSV hold no passkey keys, so passkeys come only from Bitwarden and CXF.

## Where entries go

A login goes to `websites/<domain>/<username>`:

- The domain is the host of the item's first URL in lower case, without `www.` and without a port. An Android app link (`android://…@com.example.app/`) gives the package name.
- An item without a URL is named after its title in lower case, with dashes for spaces, as a site with no stable domain is.
- A login without a username ends in `account`.
- Characters that a file name cannot hold become `_`, the way gopass names passkey entries.

`--prefix` changes the `websites` folder.

The entry is gopass's key-value format:

```text
<password>
url: https://www.example.com/login
username: alice@example.com
<other fields as key: value, keys in lower case with dashes>
otpauth://totp/Example:alice@example.com?secret=…&issuer=Example
<notes>
```

A TOTP seed that is a bare base32 secret becomes an `otpauth://` URI with the issuer, account, algorithm, digits and period of the export. A seed that is neither, such as Steam's `steam://` codes, is kept as an `otp:` field. A field value of several lines goes after the notes, below its key.

A passkey goes to `passkeys/<rp-id>/<account>`, as one `passkey: <json>` line. The passkeys of one account share one entry, as gopass keeps them. mudanza converts every passkey with gopass 1.17.6's own `pkg/passkey`, so the line is byte for byte what gopass writes: gopass checks the PKCS#8 key, which must be ES256 (P-256), EdDSA (Ed25519) or RS256, and the RP ID. A passkey that gopass refuses, for example one with a P-384 key, is listed with gopass's reason. A Bitwarden passkey whose signature counter is above 0 is listed too: an imported passkey starts at 0, which a site that saw a higher count may refuse.

## Conflicts

mudanza asks gopass for the names in the store (`gopass ls --flat`) and plans every entry before it writes one. Names are compared without case, because a store on macOS lives on a file system that ignores case.

| `--on-conflict` | When the store has the entry |
| --- | --- |
| `skip` (the default) | The entry is not imported. |
| `suffix` | The entry is imported as `<name>-2`, `<name>-3`, … |
| `overwrite` | The entry is replaced (`gopass insert --force`). |

Two items of one export with the same name are both kept: the second gets a suffix, unless it is the same as the first. `overwrite` on a passkey entry replaces the passkeys the store holds for that account; `suffix` keeps both, and gopass finds passkeys in `passkeys/<rp-id>/<account>-2` too.

## Privacy

- **mudanza does no cryptography of its own.** It writes each entry with `gopass insert --multiline`, so gopass encrypts it for every recipient of its folder and commits it.
- **Secrets travel on stdin, never in arguments**, where other users of the machine could read them in the process list.
- **Secrets stay in byte slices and are cleared after use.** The export file, the decoded values and each entry are wiped when they are no longer needed; JSON strings are decoded straight into bytes, and the CSV reader returns bytes instead of strings. This is best effort: the Go runtime and gopass's key parser may still hold copies until the garbage collector reuses them.
- **The output names entries and the export's item titles only.** No password, seed, note or key is printed, in the plan or in an error.
- **Delete the export file after the import.** It holds every secret in plain text.

## Install

```bash
brew install elpasaporte/tap/mudanza
```

Or with Go:

```bash
go install github.com/elpasaporte/mudanza/cmd/mudanza@latest
```

mudanza needs `gopass` on `PATH` (or `--gopass` / `MUDANZA_GOPASS`) and a store that gopass can write to.

## Usage

See the plan first. A dry run lists the entries by name and writes nothing:

```bash
mudanza import --from bitwarden --dry-run bitwarden_export.json
```

```text
create    websites/example.com/alice@example.com
create    websites/shop.example/bob-2 (instead of websites/shop.example/bob: the store has the entry websites/shop.example/bob)
skip      websites/old.example/carol (the store has this entry; --on-conflict suffix or overwrite imports it)
create    passkeys/example.com/alice [passkey]
not imported: "Test card": a Bitwarden card; mudanza imports logins
3 to create, 0 to overwrite, 1 skipped, 1 items not imported
```

Then import:

```bash
mudanza import --from bitwarden --on-conflict suffix bitwarden_export.json
```

A run that writes pulls the store first (`gopass sync`), writes every entry with `--nosync` so that it makes one commit each without a push each, and pushes once at the end (`gopass sync` again). `--no-sync` skips both. gopass's commit message is its own: `Save secret <name>: Insert user supplied password`.

## Development

The layout follows [golang-standards/project-layout](https://github.com/golang-standards/project-layout): `cmd/mudanza` is the entry point, `internal/domain` holds the entry format, the naming rules, the TOTP URI and the plan with no I/O, `internal/infra` holds the importers, the passkey conversion and gopass, and `internal/cmd` wires them into the command.

```bash
just ci
```

`just ci` runs golangci-lint, the tests with the race detector, the `go.mod` tidy check, a build and `goreleaser check`. The tests read synthetic exports made up for them (`internal/infra/importer/testdata`) and use a fake gopass. Passkey keys are generated by the tests at run time, except for the public test keys of [formato](https://github.com/elpasaporte/formato)'s vectors: `TestVectorsRoundTrip` imports formato's passkeys from CXF and from Bitwarden, checks that the entry is the secret gopass writes, and signs an assertion that must verify with the vector's public key and, for EdDSA and RS256, equal gopass's signature. `TestGopass` imports into a throwaway gopass store with a throwaway GPG key, and skips itself when `gopass` or `gpg` is missing. No test touches a real store.

## Release

Push a tag `vX.Y.Z` from `main`:

```bash
git tag -a v0.1.0 -m "mudanza v0.1.0"
git push origin v0.1.0
```

The `release` workflow runs [GoReleaser](https://goreleaser.com/), which publishes a GitHub release with `mudanza_<os>_<arch>.tar.gz` for macOS and Linux on amd64 and arm64, an SPDX SBOM of each archive, `checksums.txt` and a changelog. The workflow signs a build provenance attestation for every file in `checksums.txt`; check a download with `gh attestation verify mudanza_darwin_arm64.tar.gz --repo elpasaporte/mudanza`.

GoReleaser also commits `Casks/mudanza.rb` to [elpasaporte/homebrew-tap](https://github.com/elpasaporte/homebrew-tap). That commit needs the repository secret `HOMEBREW_TAP_GITHUB_TOKEN`: a fine-grained GitHub token with "Contents: read and write" on `elpasaporte/homebrew-tap` only. Keep it in gopass at `token/github/elpasaporte-homebrew-tap`, the same token that revisor and respaldo use. Without it the release job fails.

## License

[MIT](LICENSE)
