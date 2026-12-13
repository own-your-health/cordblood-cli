# AGENTS.md — cordblood-cli

`cordblood` reads a Cord Blood Registry (CBR) client account's own records
(stored units, storage certificates, invoices and payments) for medrec
(`medrec import --from cordblood`). Rust, on cli-common (`pk-cli-*`) and
medical-common (`pk-med-*`), pinned to tags.

## Layout

| File | What it owns |
|---|---|
| `src/cli.rs` | The command tree |
| `src/app.rs` | Dispatch; `profiles`, `config`, `info` |
| `src/srp.rs` | Cognito's SRP-6a password proof (and the server half, for the tests) |
| `src/cognito.rs` | The Cognito sign-in and renewal |
| `src/http.rs` | The hosts, the test root override, one HTTP client |
| `src/auth.rs` | `auth *`, and `Reader`: client API reads that renew the token |
| `src/password_guard.rs` | What came of the last try of a stored password, and the one way to send it without a person. Knows no portal; the same file in other CLIs, until cli-common has it |
| `src/reauth.rs` | One renewal per run. Goes at the next cli-common pin |
| `src/session.rs` | The vault entries (the one seam that knows where secrets live) |
| `src/cbr.rs` | The client API's answers: holder, enrollments, children, units; the certificate |
| `src/billing.rs` | BillingPlatform: the sign-in link, the ledger, invoice PDFs |
| `src/records.rs` | The FHIR mapping and the two records streams |
| `src/read.rs` | `patients`, `units`, `payments`, `records export`, `documents` |
| `docs/api.md` | Every request, how it was learned, and the traps |
| `docs/fhir.md` | What each FHIR resource carries |

## Medical data rules

- Real records never reach tracked files, commits, pull requests or issues.
  Tests and fixtures are synthetic: invented values, invented scenarios.
- Field names, paths and codes CBR answers with are its contract and may
  appear in fixtures. Which items there are, how many, and any date, name,
  number or amount never come from a real answer.
- No credential in argv or a log. The password reaches `cordblood` by
  stdin, an environment variable, `op`, or a prompt.

## Profiles

Every command that uses a sign-in needs `--profile`
(`pk_med_records::require_profile`, medical-common DESIGN.md §1.1). There is no
default, no environment variable names one, and a lone one is never picked: a
missing one is exit 2 naming the configured ones.

The vault entry is the bare storage name (`StoredProfile::storage()`), never the
profile's name, which a rename changes. Every write and removal of a sign-in
goes through `LoginStore::lock`, which is not re-entrant. A read stores its time
with `put_back` only, which changes the entry as it is stored then: its token can
be newer than the read's. `auth
login` stops with nothing changed when `held` returns an error: the keychain did
not give the key. `auth logout`, `profiles remove` and `auth reset` remove
without reading an entry and need no key; removing a leftover reads the key
first.

## CBR

Read `docs/api.md` before changing a request. Every refused sign-in counts
toward the account's lock. Never retry a refused sign-in without a person:
only `auth retry`, after asking (or with `--force`), sends a stored password
that is on record, except one more try by a command, 15 minutes after a first
try with no readable answer. A command signs in with the password at most
once, and only after the refresh token is refused (`Reader`, `src/reauth.rs`),
failed or not; `auth retry` sends it without trying the refresh token. That
runs inside `LoginStore::renew`, which reads the stored sign-in again under
the lock. The stored password goes through `send_password` only
(`src/password_guard.rs`, which knows no portal), the certificate's sign-in at
`www2` included, with a record of its own that stops that alone: it is on
record before it is sent, and a try that did not sign in stops the next
command. A try that was not judged stops nothing. A new answer of CBR is
`Unsigned::untried` only when it shows that the password was not judged. Send
only the requests the portal itself sends; in particular, no SQL of
cordblood's own to BillingPlatform.

## Tests are offline, always

`cargo test` and `make verify` reach no CBR host and no keychain.
`CORDBLOOD_KEYCHAIN_SERVICE` makes the vault a test one with its key in a
file. `CORDBLOOD_TEST_ROOT` points every host at the mock in
`tests/support`, on 127.0.0.1. Its Cognito checks the SRP proof, so a wrong
password is refused there as it is at CBR. Nothing a test runs opens a
window or a dialog.

`tests/profile_required.rs` has every command, with whether it needs a login
(pk-med-records' `command_tests!`). A new command is added to its table.

## Shipping

`make verify` is the gate CI runs. `make dogfood` runs the black-box tests
against an installed binary. Releases come from a `v*` tag
(`.github/workflows/release.yml`).
