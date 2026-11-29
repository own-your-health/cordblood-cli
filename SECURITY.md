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
  too, over HTTPS, and cordblood does so only when it reads a certificate.
- It sends the requests CBR's own portal sends. `cordblood api` is held to
  GET, under the client API's root, and checked before anything is sent.
- It stores one vault entry per profile: the email, the password, the
  refresh token, the ID token with its expiry, and two times. The vault
  (`pk_cli_auth::vault`) is encrypted owner-only files under
  `~/.config/cordblood/vault/`, with one key in the keychain (service
  `piekstra.cordblood`, account `vault-key`).
- A secret never goes on a command line or into a log. No error quotes an
  answer's body. The billing sign-in link, which signs in whoever opens it,
  is kept in memory only.
- The config file (`0600`) holds the profile names: no secret, no email,
  no record.
- `auth logout`, `profiles remove` and `auth reset` remove what they name.

## What cordblood never does

- Changes anything on the account: no payment, message, form or setting.
- Sends a record or its contents anywhere except stdout, a file or
  directory you name, or the current directory when `documents download`
  has no `-o`.
