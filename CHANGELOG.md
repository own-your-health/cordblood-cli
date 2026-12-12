# Changelog

## 0.2.0

- **Breaking: every command that uses a sign-in names its profile with
  `--profile`.** `CORDBLOOD_PROFILE` is no longer read. Without the flag it is exit 2,
  listing the configured profiles, before the keychain is read or a request
  made.
- **Breaking: `profiles add` and `profiles remove` print `profile-change/v1`**
  (`action`, `name`), not `profile-add/v1` and `profile-remove/v1`. Adding a
  configured profile is exit 2 (was 0 with `added: false`), and removing one
  that is not is exit 2 (was 4).
- **Breaking: a keychain that is out of reach is exit 5 (was 1)**,
  `error.reason` `keychain_unreachable`: the process outlived its login session,
  or runs with another HOME. A vault key that was not given is exit 1 as before,
  now with `error.reason` `key_not_read`.
- `profiles rename <FROM> <TO>`: the profile stays signed in. `profiles
  leftovers` lists what is kept that no profile in the config has; `--remove
  <STORAGE_NAME>` deletes one after asking. A profile added from now on keeps
  what it has under a storage name of its own, so one removed and added again
  starts signed out.
- `auth login` reads the vault's key before it reads the password, and stores
  nothing for a profile that was removed meanwhile.
- Fixed: a read wrote its sign-in back whole, also over a newer one, which can be
  another account's, and for a profile that was removed meanwhile. It now writes
  only over the sign-in it started with.
- A read whose renewed sign-in could not be stored succeeds with a warning. It
  failed. When another cordblood keeps the lock, a run waits for it once and then
  writes back no more.
- `auth reset` says that it covers every `--config`.
- Two cordblood commands that change the config at once both land.
- cli-common v0.56.0 and medical-common v0.6.17. Building needs Rust 1.89.

Upgrading and going back: README, "Upgrading".

## 0.1.1

- The billing ledger is read in one query, as BillingPlatform answers it.
  0.1.0 expected a paged query and refused the ledger, so `payments`,
  `documents` and the account holder's stream exited 5. A ledger answer
  whose row count differs from its `count_records`, or that carries none,
  is now refused.
- An invoice PDF whose base64 carries line breaks, a `data:` prefix or the
  URL-safe alphabet is read; 0.1.0 skipped it. An invoice file answer with
  no `Data` string names its field names and value types in the error;
  `Data` that is not base64 is reported by its length and kinds of
  characters. Neither includes values.

## 0.1.0

- First release: Cognito SRP sign-in kept in a vault; `patients`, `units`,
  `payments`, `records export` (one stream per person), `documents`,
  `api GET`, `profiles`, `config`, `self-update`, `completions`, `info`.
