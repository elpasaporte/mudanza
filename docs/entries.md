# Entries and conflicts

This file says where mudanza puts each imported account, what the entry holds, and what it does when the store has the entry already.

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

## Passkeys

A passkey goes to `passkeys/<rp-id>/<account>`, as one `passkey: <json>` line. The passkeys of one account share one entry, as gopass keeps them. mudanza converts every passkey with gopass 1.17.6's own `pkg/passkey`, so the line is byte for byte what gopass writes: gopass checks the PKCS#8 key, which must be ES256 (P-256), EdDSA (Ed25519) or RS256, and the RP ID. A passkey that gopass refuses, for example one with a P-384 key, is listed with gopass's reason. A Bitwarden passkey whose signature counter is above 0 is listed too: an imported passkey starts at 0, which a site that saw a higher count may refuse.

## Conflicts

mudanza asks gopass for the names in the store (`gopass ls --flat`) and plans every entry before it writes one. Names are compared without case, because a store on macOS lives on a file system that ignores case.

| `--on-conflict` | When the store has the entry |
| --- | --- |
| `skip` (the default) | The entry is not imported. |
| `suffix` | The entry is imported as `<name>-2`, `<name>-3`, … |
| `overwrite` | The entry is replaced (`gopass insert --force`). |

Two items of one export with the same name are both kept: the second gets a suffix, unless it is the same as the first. `overwrite` on a passkey entry replaces the passkeys the store holds for that account; `suffix` keeps both, and gopass finds passkeys in `passkeys/<rp-id>/<account>-2` too.

## The plan

A dry run (`--dry-run`) lists the entries by name and writes nothing:

```text
create    websites/example.com/alice@example.com
create    websites/shop.example/bob-2 (instead of websites/shop.example/bob: the store has the entry websites/shop.example/bob)
skip      websites/old.example/carol (the store has this entry; --on-conflict suffix or overwrite imports it)
create    passkeys/example.com/alice [passkey]
not imported: "Test card": a Bitwarden card; mudanza imports logins
3 to create, 0 to overwrite, 1 skipped, 1 items not imported
```

## Sync

A run that writes pulls the store first (`gopass sync`), writes every entry with `--nosync` so that it makes one commit each without a push each, and pushes once at the end (`gopass sync` again). `--no-sync` skips both. gopass's commit message is its own: `Save secret <name>: Insert user supplied password`.
