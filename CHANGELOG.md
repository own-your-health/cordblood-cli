# Changelog

## 0.4.0

On cli-common v0.57.0 and medical-common v0.6.21 (from v0.56.0 and v0.6.17).

- **Breaking: `auth reset` is cli-common's.** `auth-reset/v1` counts what went as
  `entries_removed`. `removed`, the same count, is still there and deprecated:
  it goes at the next minor version; read `entries_removed`. It also gives
  `ended_at_provider: false` and, where the names read without a dialog,
  `entries_of_no_profile`. It asks, or needs `--force` (exit 6), as before.
- **A command that nobody watches no longer waits for ever for the keychain.**
  Without a terminal it ends after 60 seconds with exit 3 (`key_not_read`). Do not
  run it again at once, since each run raises another dialog: answer the dialog,
  or run `cordblood auth key` at the screen and choose Always Allow.
  `CORDBLOOD_KEYCHAIN_WAIT` sets another wait in seconds, `0` for none.
- **A missing, unknown or malformed `--profile` has a reason in the JSON error**:
  `profile_required`, `profile_unknown`, `profile_invalid`. Exit 2, as before.
- **Going back**: the first `profiles add` or `rename` of this release keeps the
  config as it was, in `config.json.before-storage-names`. To return to 0.3.0,
  install it and put that file in the place of `config.json`. Profiles added since
  are not in it.
- New: `auth key` reads the vault's key past every cache and says whether macOS
  asked (auth-key/v1). Run it once at the screen after an install or an update.
- New: `records export --ndjson` that fails before its stream begins ends stderr
  with its `--json` error document, so medrec reads its reason. The stream, and
  stdout, are as before; `--ndjson --json` is still refused.
- `CORDBLOOD_KEYCHAIN_SERVICE` no longer puts the vault's key in a file: in a
  release build the key of that service is a keychain item. The tests' key file is
  in a build with the feature `test-keys` alone (`CORDBLOOD_TEST_KEYS`).
- The stored password's guard and the one renewal per run are cli-common's
  (`password_guard`, `reauth::RunRenewal`). What is stored is read as before.

## 0.3.0

- **Breaking: `error.reason` for a sign-in that CBR refuses says which of three
  it is.** `credential_refused` was all of them. Now it is `password_refused`,
  `account_locked` (too many tries) or `password_needs_person` (a code or a
  reset), from `auth login` too. The exit code stays 3. A 403 at the edge of
  `www2.cordblood.com` has `forbidden`.
- **Breaking: a certificate that cannot be read ends neither `documents download
  --all` nor a child's `records export`.** It is in `skipped` with the reason and
  what to do, and the exit code is 0. A refused certificate was exit 3 with
  nothing after it.
- **Breaking: `auth status --json` can have `authenticated` and `renews_itself`
  false with a sign-in stored**: once the refresh token was refused and the
  password is held back. Both were true whenever a sign-in was stored.
- Fixed: a stored password that did not sign in was sent again by every later
  command, which can lock the account. What came of a try is now kept beside the
  password. After one of the three reasons above no later command sends it (exit
  3, the same `error.reason`). After a try without a readable answer one command
  sends it once more, 15 minutes later (`password_outcome_unknown`). A rate limit,
  a server error or no connection does not count.
- The sign-in for a certificate (`www2.cordblood.com`) sends the same password and
  has a record of its own, which stops the certificates only. CBR's own record
  stops both.
- `auth retry`: asks, then sends the stored password once more (`auth-retry/v1`;
  `--force` without a terminal). It says which of the two sign-ins it tried
  (`sign_in`) and whether certificates are still skipped (`certificates_blocked`). `auth login --overwrite` clears both records,
  with the same password as well.
- `auth status` has `password_block` and `certificate_block` (`reason`, `at`, and
  `again_at` where a command may try once more) while there is a record.
- Fixed: two commands at once could write an older token over a newer one, and
  send an old password while `auth login` stored a new one. A renewal now runs
  under the lock and reads the stored sign-in again there. After a read only its
  time is written.
- The first renewal that fails in a command is its last.
- Going back to 0.2.0 works, and sends a refused password again.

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
