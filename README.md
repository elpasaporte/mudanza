# mudanza

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

*Mudanza* is Spanish for "move", as in moving house: everything is packed in one place and unpacked in the next. This one moves passwords, one-time codes and passkeys from another password manager into a [gopass](https://www.gopass.pw/) store.

`mudanza` is a command-line tool that reads the export file of another password manager and writes each account into a gopass store. It uses the entry format that the rest of [elpasaporte](https://github.com/elpasaporte) reads: [pasaporte-android](https://github.com/elpasaporte/pasaporte-android), [puente](https://github.com/elpasaporte/puente) and [revisor](https://github.com/elpasaporte/revisor).

| Format | `--from` | What is imported |
| --- | --- | --- |
| Bitwarden JSON export, unencrypted | `bitwarden` | Logins with their URIs, custom fields, TOTP and passkeys |
| 1Password 1PUX export | `1password` | Logins and passwords with their TOTP and section fields |
| Apple Passwords or Safari CSV | `apple` | Logins with their notes and TOTP |
| Google Password Manager CSV | `google` | Logins with their notes |
| FIDO Credential Exchange Format 1.x, unencrypted JSON | `cxf` | Logins (`basic-auth`), TOTP, notes, custom fields and passkeys |

Everything else (cards, identities, secure notes, SSH keys, archived 1Password items) is not imported. The run lists it by name at the end. Passkeys come only from Bitwarden and CXF.

A login goes to `websites/<domain>/<username>` and a passkey to `passkeys/<rp-id>/<account>`. [docs/entries.md](docs/entries.md) has the naming rules, the entry format and the conflict policies. [docs/design.md](docs/design.md) has the privacy model.

## Status

mudanza has no release yet. Install it with Go until the first release.

## Install

```bash
go install github.com/elpasaporte/mudanza/cmd/mudanza@latest
```

After the first release, `brew install elpasaporte/tap/mudanza` installs it too. mudanza needs `gopass` on `PATH` (or `--gopass` / `MUDANZA_GOPASS`) and a store that gopass can write to.

## Usage

See the plan first. A dry run lists the entries by name and writes nothing:

```bash
mudanza import --from bitwarden --dry-run bitwarden_export.json
```

Then import. `--on-conflict` is `skip` (the default), `suffix` or `overwrite`:

```bash
mudanza import --from bitwarden --on-conflict suffix bitwarden_export.json
```

mudanza writes every entry through `gopass insert`, so gopass encrypts and commits it. The run pulls the store first and pushes once at the end; `--no-sync` skips both. Delete the export file after the import: it holds every secret in plain text.

## Development

```bash
just ci
```

`just ci` runs golangci-lint, the tests, the `go.mod` tidy check, a build and `goreleaser check`. No test touches a real store. [docs/design.md](docs/design.md#development) has the layout, the tests and the release.

## License

[MIT](LICENSE)
