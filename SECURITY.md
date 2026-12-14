# Security

Report a vulnerability privately through GitHub's "Report a vulnerability"
(Security tab), not in an issue.

## What cordblood touches

- It contacts these hosts and no others:
  - Amazon Cognito (`cognito-idp.us-west-2.amazonaws.com`), to sign in and
    renew the token;
  - CBR's client API (an API Gateway stage) and `www2.cordblood.com`;
  - BillingPlatform (`my.billingplatform.com`);
  - GitHub, for `self-update`.
- No redirect is followed automatically. The billing sign-in's redirects
  are followed by hand, on the billing host alone.
- The password is sent as an SRP proof, never in the clear, except to
  `www2.cordblood.com`'s `User/AuthenticateOnly`. The portal sends it there
  too, over HTTPS. cordblood does so only when it reads a certificate, or when
  `auth retry` sends the password there again after a certificate's sign-in did
  not work.
- It sends the requests CBR's own portal sends. `cordblood api` is held to
  GET, under the client API's root, and checked before anything is sent.
- It stores one vault entry per profile, named by its storage name: the email, the password, the
  refresh token, the ID token with its expiry, and two times. Beside them is what
  came of the last try of the password at CBR, and at `www2`, when it did not sign in: why, when, and a
  random id of that password, neither the password nor a hash of it. The vault
  (`pk_cli_auth::vault`) is encrypted owner-only files under
  `~/.config/cordblood/vault/`, with one key in the keychain (service
  `piekstra.cordblood`, account `vault-key`).
- A secret never goes on a command line or into a log. No error quotes an
  answer's body. The billing sign-in link, which signs in whoever opens it,
  is kept in memory only.
- The config file (`0600`) holds the profile names and their storage names: no secret, no email,
  no record. The first storage name written to it leaves a copy of the file as it
  was beside it, `config.json.before-storage-names` (`0600` too), for going back to
  a release before; it holds the same kind of content.
- A release build keeps the vault's key only in the keychain. The tests' key in a
  file (`CORDBLOOD_TEST_KEYS`) is in a build with the feature `test-keys` alone,
  which no release has: `make smoke` checks that the binary does not hold the
  variable.
- Every write and removal of a sign-in holds one lock,
  `~/.config/cordblood/token-refresh.lock`. A renewal reads the stored sign-in
  again under it, and one for another account is refused with nothing sent.
- The stored password is not sent again by itself once CBR refuses it, says that
  there were too many tries or asks for a code, and after a try with no readable
  answer only once more, 15 minutes later. Other failures (a rate limit, a 5xx, no
  connection) do not judge the password, and a later command sends it again.
- `auth logout` and `profiles remove` remove what they name and need no vault
  key. With the keychain out of reach both stop with nothing removed. `auth
  reset` removes every sign-in and the vault key, for every `--config`, since
  all of them share the vault. `profiles leftovers` lists what is kept under a
  storage name that no profile in the config has, and `--remove` deletes it
  after asking. CBR is not told of a removal.
- A keychain dialog that is denied stops `auth login` before the password is
  read, with nothing changed. While it is open, the command waits at a
  terminal; without one it waits 60 seconds and ends with exit 3
  (`key_not_read`), nothing changed.

## What cordblood never does

- Changes anything on the account: no payment, message, form or setting.
- Sends a record or its contents anywhere except stdout, a file or
  directory you name, or the current directory when `documents download`
  has no `-o`.
