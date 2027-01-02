# mudanza

<p align="center">
  <img src=".github/assets/banner.webp" alt="mudanza: a panda moves boxes of keys to an open vault" width="880">
</p>

<p align="center">
  <a href="https://github.com/elpasaporte/mudanza/actions/workflows/ci.yaml"><img src="https://img.shields.io/github/actions/workflow/status/elpasaporte/mudanza/ci.yaml?branch=main&style=flat-square&label=ci" alt="ci"></a>
  <a href="https://github.com/elpasaporte/mudanza/blob/main/go.mod"><img src="https://img.shields.io/github/go-mod/go-version/elpasaporte/mudanza?style=flat-square&color=0891b2" alt="go"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6366f1?style=flat-square" alt="license"></a>
  <a href="https://elpasaporte.github.io"><img src="https://img.shields.io/badge/part_of-El_Pasaporte-312e81?style=flat-square" alt="El Pasaporte"></a>
</p>

*Mudanza* is Spanish for moving house: you pack everything in one place and unpack it in the next. mudanza moves your passwords, one-time codes and passkeys from another password manager into a [gopass](https://www.gopass.pw/) store.

- 📦 **From five places**: Bitwarden, 1Password, Apple, Google, and the FIDO exchange format.
- 🪪 **Passkeys too**, from Bitwarden and FIDO.
- 👀 **A dry run first**, so you see the plan before anything is written.
- 🧾 **Nothing is lost in silence**: it lists by name what it couldn't import.

It is part of [El Pasaporte](https://github.com/elpasaporte). [pasaporte-android](https://github.com/elpasaporte/pasaporte-android), [puente](https://github.com/elpasaporte/puente) and [revisor](https://github.com/elpasaporte/revisor) read the entries it writes.

## 📦 Install

```bash
go install github.com/elpasaporte/mudanza/cmd/mudanza@latest
```

mudanza needs `gopass` on `PATH` (or `--gopass` / `MUDANZA_GOPASS`) and a store that gopass can write to.

> [!NOTE]
> mudanza has no release yet, so you install it from source. `brew install elpasaporte/tap/mudanza` comes with the first release.

## 🚀 Usage

1. Export your passwords from the old password manager, **unencrypted**, in a format from [the table below](#-what-it-reads).

2. Look at the plan. This writes nothing:

   ```bash
   mudanza import --from bitwarden --dry-run bitwarden_export.json
   ```

   ```text
   create    websites/example.org/ada
   not imported: "A card": a Bitwarden card; mudanza imports logins
   1 to create, 0 to overwrite, 0 skipped, 1 items not imported
   ```

3. Import:

   ```bash
   mudanza import --from bitwarden bitwarden_export.json
   ```

> [!CAUTION]
> The export file holds every secret in plain text. Delete it after the import.

When an entry exists already, mudanza skips it. With `--on-conflict suffix` it writes a second one beside it, and with `--on-conflict overwrite` it replaces the old one.

mudanza writes every entry through `gopass insert`, so gopass encrypts and commits it. The run pulls the store first and pushes once at the end; `--no-sync` skips both.

## 📚 What it reads

| Format | `--from` | What is imported |
| --- | --- | --- |
| Bitwarden JSON export, unencrypted | `bitwarden` | Logins with their URIs, custom fields, TOTP and passkeys |
| 1Password 1PUX export | `1password` | Logins and passwords with their TOTP and section fields |
| Apple Passwords or Safari CSV | `apple` | Logins with their notes and TOTP |
| Google Password Manager CSV | `google` | Logins with their notes |
| FIDO Credential Exchange Format 1.x, unencrypted JSON | `cxf` | Logins (`basic-auth`), TOTP, notes, custom fields and passkeys |

Everything else (cards, identities, secure notes, SSH keys, archived 1Password items) is not imported. The run lists it by name at the end. Passkeys come only from Bitwarden and CXF.

A login goes to `websites/<domain>/<username>` and a passkey to `passkeys/<rp-id>/<account>`. [docs/entries.md](docs/entries.md) has the naming rules, the entry format and the conflict policies. [docs/design.md](docs/design.md) has the privacy model.

## 🛠️ Development

```bash
just ci
```

`just ci` runs golangci-lint, the tests, the `go.mod` tidy check, a build and `goreleaser check`. No test touches a real store. [docs/design.md](docs/design.md#development) has the layout, the tests and the release.

## License

[MIT](LICENSE). The illustration in the banner was made with an image model.
