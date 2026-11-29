# cordblood

Unofficial; not affiliated with or endorsed by Cord Blood Registry (CBR),
CooperSurgical or BillingPlatform.

`cordblood` signs in to a CBR client account as you and reads that
account's own records. They can go to
[medrec](https://github.com/own-your-health/medrec-cli) (`medrec import
--from cordblood`) or into files you keep yourself. It reads:

- each child's stored units (cord blood, cord tissue): the container,
  processing, volume, cell counts, and when the unit went into storage;
- each child's storage certificate (CBR's "Certificate of Deposit"), as a
  PDF;
- the storage invoices and payments on the account's billing ledger, with
  each invoice's PDF.

It is read-only. It sends the requests CBR's client portal sends to show
these pages, and nothing that changes the account.

## Who it is for

Anyone with a CBR client account, the "parent login" at
[clients.cordblood.com](https://clients.cordblood.com). You need:

- the account's email and password. An account that asks for a code by
  text message at each sign-in cannot be used: cordblood signs in with a
  password alone;
- macOS (the release builds are tested there) or Linux, where the vault's
  key goes into the desktop's Secret Service keyring.

## CBR's terms

CBR publishes no API, and its client portal's terms say nothing about
automated access. cordblood reads only your own account, as you, with the
portal's own requests, at the pace of one command. Use it for your own
records. Do not run it in a loop, and do not run it against an account
that is not yours.

## Install

From a release: pick the target for the machine, `aarch64-apple-darwin`
(Apple silicon), `x86_64-apple-darwin` (Intel Mac) or
`x86_64-unknown-linux-gnu`.

```sh
t=aarch64-apple-darwin
gh release download --repo own-your-health/cordblood-cli --pattern "cordblood-$t.tar.gz*" &&
  shasum -a 256 -c "cordblood-$t.tar.gz.sha256" &&
  tar -xzf "cordblood-$t.tar.gz" &&
  mkdir -p ~/.local/bin && mv cordblood ~/.local/bin/
```

`~/.local/bin` must be on `PATH`, or move the binary to a directory that is.

Or from source, at a tag:

```sh
cargo install --git https://github.com/own-your-health/cordblood-cli --tag v0.1.0 --locked
```

`cordblood self-update` moves to the newest release.

## Quick start

```sh
cordblood profiles add parent
# The password comes from stdin, an environment variable or 1Password;
# never from the command line.
cordblood auth login --profile parent --username-op "op://Private/CBR/username" --op "op://Private/CBR/password"
cordblood patients list --profile parent           # the account holder and each child, with their ids
cordblood units list --profile parent              # the stored units
cordblood documents list --profile parent          # certificates and invoices
cordblood documents download --all -o cbr --profile parent
cordblood payments list --profile parent
cordblood records export --profile parent --patient <ID> --ndjson | medrec import --from cordblood
```

Every command that reads the account needs `--profile` (or
`CORDBLOOD_PROFILE`). There is no default profile, and a lone profile is
never picked. Every command takes `--json`.

## Records

`records export` writes one person's records as a records-stream/v1 stream
(health-records/v1), one person per stream:

| Person | What their stream holds |
|---|---|
| a child | `Patient`; a `Specimen` per stored unit; the storage certificate as a `DocumentReference` with its `Binary` |
| the account holder | `Patient`; an `Account` per enrollment; an `Invoice` per invoice, with its PDF as a bill `DocumentReference` and `Binary`; a `PaymentReconciliation` per payment |

A bill and the units it pays storage for share the enrollment number
(`urn:cordblood:enrollment`). `docs/fhir.md` has the mapping, and
`docs/api.md` every request.

## Commands

| Command | |
|---|---|
| `auth login\|status\|logout\|reset` | the sign-in, kept in an encrypted vault whose key is in the keychain |
| `profiles list\|add\|remove` | one profile per CBR account |
| `patients list` | the account holder and each child (patient-list/v1) |
| `units list` | the stored units (unit-list/v1) |
| `payments list` | the payments on the ledger (payment-list/v1) |
| `records export` | one person's records (records-stream/v1) |
| `documents list\|download` | certificates and invoice PDFs (documents/v1) |
| `api GET <PATH>` | one read of CBR's client API, as it answers |
| `config path\|show`, `self-update`, `completions`, `info` | the family's standard commands |

Exit codes: 0 ok, 2 usage, 3 sign-in, 4 not found, 5 CBR failed,
6 confirmation needed.

## License

Copyright (C) 2026 Caleb Piekstra. Licensed under the GNU Affero General
Public License, version 3 only (AGPL-3.0-only); see LICENSE.
