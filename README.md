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

Or from source:

```sh
cargo install --git https://github.com/own-your-health/cordblood-cli --locked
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

Every command that uses a sign-in needs `--profile`. There is no default
profile, no environment variable names one, and a lone profile is never picked. Every command takes `--json`.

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
| `auth key` | read the vault's key past every cache and say whether macOS asked (auth-key/v1); no profile. Run it once at the screen after an install or an update and choose "Always Allow"; `--no-dialog` then checks, exit 0 when the next read raises no dialog, exit 3 when it would |
| `auth login\|status\|retry\|logout\|reset` | the sign-in, kept in an encrypted vault whose key is in the keychain. `status --json` has in `password_block` the last try of the stored password that did not sign in (`reason`, `at`, and `again_at` where a command may try once more), and in `certificate_block` the same for certificates, which have a sign-in of their own. `authenticated` is false once neither the token, the refresh token nor the password can be used. `retry` asks, then sends it once more, to CBR or, when only certificates are stopped, to `www2.cordblood.com`; `sign_in` and `certificates_blocked` say which one and what is left (`auth-retry/v1`). With nothing to retry it sends nothing, is exit 0 and prints `"sent": false`; `signed_in` then says only that a sign-in is stored, not that the password was accepted |
| `profiles list\|add\|rename\|remove\|leftovers` | one profile per CBR account (profile-list/v1, profile-change/v1, profile-leftovers/v1, profile-leftover-removed/v1) |
| `patients list` | the account holder and each child (patient-list/v1) |
| `units list` | the stored units (unit-list/v1) |
| `payments list` | the payments on the ledger (payment-list/v1) |
| `records export` | one person's records (records-stream/v1) |
| `documents list\|download` | certificates and invoice PDFs (documents/v1) |
| `api GET <PATH>` | one read of CBR's client API, as it answers |
| `config path\|show`, `self-update`, `completions`, `info` | the family's standard commands |

| Exit code | When |
| --- | --- |
| 0 | ok |
| 1 | other errors. `auth retry` when another command tried or stored a password while it was asking (`error.reason` is `password_state_changed`; nothing was sent). From the keychain: the vault's key is lost (`cordblood auth reset`), what is stored does not read (`cordblood auth logout`), or the key was not given: its dialog was denied, or the keychain is locked with nobody to ask (`error.reason` is `key_not_read`; nothing is lost, so run the command again and allow it), for every command but `auth key`. At a terminal the command waits while the dialog is open; without one it waits 60 seconds and is exit 3 (`key_not_read`): do not run it again at once, since each run raises another dialog; answer it, or run `cordblood auth key` at the screen. `CORDBLOOD_KEYCHAIN_WAIT` sets another wait in seconds, `0` for none |
| 2 | usage |
| 3 | no sign-in is stored, or CBR refused it. `error.reason` is `password_refused`, `account_locked`, `password_needs_person` or `password_outcome_unknown` when an earlier try of the stored password stops this command: nothing was sent. The first three are also the reasons when this command's own try, or `auth login`, gets that answer. `account_mismatch`: the profile was signed in as another account while the command ran; nothing was sent. Also `auth key` without the key (`error.reason` is `key_not_read`: a denied dialog, `--no-dialog` when one is needed, `--wait` ran out), `profiles leftovers --no-dialog` when a dialog is needed, its `--wait` run out, and any read of the key without a terminal past its wait |
| 4 | not found |
| 5 | CBR or the network failed; the keychain is out of reach (`error.reason` is `keychain_unreachable`: the process outlived its login session, or runs with another HOME); or another cordblood held the lock on the stored sign-ins for too long. After that last one `auth logout` has deleted the sign-in: run it again to finish |
| 6 | a command that asks first (`auth retry`, `auth reset`, `profiles remove`, `profiles leftovers --remove`) without a terminal to ask on and without `--force` |

A key that was not given is exit 1 from every command but `auth key`, and exit 3
from `auth key` (cli-common's `auth key` contract, DESIGN.md §1.4). A script that
must tell "allow the keychain's dialog" from "sign in again" reads
`error.reason`: `key_not_read` is the dialog, whatever the exit code.

`records export --ndjson` that fails before its stream begins prints the error
line, then its `--json` error document (`{"error": {code, message, reason?,
remedy?}}`) as the last line of stderr, so medrec reads why; stdout stays empty.

## Profiles

What cordblood keeps for a profile is its sign-in, the vault entry `<storage name>`.

A storage name is a profile's own and never changes: the name the profile was
added with, or for one added since `profiles rename` came, that name and 16
random hex digits (`storage_name` in the config). So a profile removed and
added again, or a config made anew, starts signed out.

`profiles leftovers` lists what is kept that no profile in this config has, and
`--remove <STORAGE_NAME>` deletes one after asking. Another `--config` of yours
may still use a listed one.

`medrec refresh` finds a source's login by the profile's name. After a rename,
bind the source again: `medrec --profile <FOLDER> refresh add --source <ID>
--provider-profile <NEW NAME>`.

A command renews its sign-in under a lock and reads the stored one again there,
so it takes what another command renewed meanwhile, a new password included.
After a read it stores the time of the read and nothing else, not over another
sign-in and not for a profile that was removed meanwhile; then it says nothing.
When storing fails for another reason, such as a lock held too long, the
command goes on with a warning.

Failed sign-ins can lock an account, so cordblood stops sending the stored
password by itself once CBR refuses it, says that there were too many tries, asks
for a code, or twice in a row gives no readable answer (the second time at least
15 minutes after the first). Commands are exit 3 then. The sign-in for a
certificate sends the same password to `www2.cordblood.com` and is counted by
itself: what stops it stops the certificates only, which `documents download
--all` and `records export` then skip. A rate limit, a server
error or no connection does not count. `auth status` says what happened. `auth
login --overwrite` stores the account's current password and goes on; `auth
retry` sends the stored one once more.

## Upgrading

Nothing to do for sign-ins: the profiles you have keep their names,
sign-ins and settings. Scripts change where they relied on one of these:

- `CORDBLOOD_PROFILE` is not read. Pass `--profile`.
- `profiles add` and `profiles remove` print `profile-change/v1`.
- `profiles add` of a configured profile is exit 2 (it was 0), and `profiles
  remove` of one that is not is exit 2 (it was 4). A setup step that may run
  twice checks `profiles list --json` first.
- A keychain that is out of reach (the process outlived its login session, or
  runs with another HOME) is exit 5 (it was 1), with `error.reason`
  `keychain_unreachable`. A vault key that was not given is exit 1 as before,
  now with `error.reason` `key_not_read`.
- `auth login` asks the keychain before it reads the password.
- `error.reason` for a sign-in that CBR refuses is `password_refused`,
  `account_locked` or `password_needs_person`, from `auth login` too (it was
  `credential_refused`). No later command sends that password.
- `auth status --json`: `authenticated` and `renews_itself` are false once the
  refresh token was refused and the stored password is held back. They were true
  whenever a sign-in was stored.
- A certificate that `www2.cordblood.com` blocks at its edge (a 403 to the
  sign-in) has `error.reason` `forbidden` (it was `credential_refused`).
- `documents download --all` and a child's `records export` skip a certificate
  that is refused, and are exit 0 (they were exit 3). `skipped` says why, and
  stderr too.
- A read whose renewed sign-in could not be stored succeeds with a warning. It
  failed.

Going back to v0.1.1 works until a profile is added or renamed. After that
v0.1.1 refuses the config (exit 1, "was written by a newer version") and
changes nothing. Before going back, remove each profile added since and rename
each renamed one back, with this release. A profile removed for this is added
and signed in again there.

## License

Copyright (C) 2026 Caleb Piekstra. Licensed under the GNU Affero General
Public License, version 3 only (AGPL-3.0-only); see LICENSE.
