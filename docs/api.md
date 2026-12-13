# How cordblood reads a CBR client account

Cord Blood Registry (CBR) publishes no patient-access API. Its client portal,
`clients.cordblood.com`, is a single-page app whose own requests return
JSON. cordblood sends those same requests, with the same headers, and no
others. Everything here is the portal's own requests, as its JavaScript
sends them, written down in November 2026.

| Host | What it serves | Credential |
|---|---|---|
| `cognito-idp.us-west-2.amazonaws.com` | the sign-in and its renewal | the password's SRP proof; the refresh token |
| `5mwqj61txe.execute-api.us-west-2.amazonaws.com/main` (the client API) | the account, enrollments, stored units, the billing link | the Cognito ID token |
| `www2.cordblood.com/api` | the user token, the storage certificate | the email and password; the user token |
| `my.billingplatform.com/coopersurgical` (BillingPlatform) | the ledger and the invoice PDFs | a one-time link, then a session cookie |

The sign-in page reads "parent login": it is for the account holder of a
client account. Staff and providers do not sign in there.

## Signing in

Amazon Cognito user pool `us-west-2_GQrmIUAqy`, app client
`1lvltc96vtpmacia1v3i2e7qdq` (no client secret). Both are in the portal's
JavaScript. The portal signs in with `USER_SRP_AUTH`, as Amazon's
`amazon-cognito-identity-js` library does. The password never leaves the
machine.

1. `POST /` with `X-Amz-Target: AWSCognitoIdentityProviderService.InitiateAuth`
   and `Content-Type: application/x-amz-json-1.1`:
   `{"AuthFlow": "USER_SRP_AUTH", "ClientId": …, "AuthParameters":
   {"USERNAME": <email>, "SRP_A": <hex>}, "ClientMetadata": {}}`.
   The answer is `ChallengeName: PASSWORD_VERIFIER` with `SALT`,
   `SECRET_BLOCK`, `SRP_B`, `USERNAME` and `USER_ID_FOR_SRP`.
2. `POST /` with `RespondToAuthChallenge`: `{"ChallengeName":
   "PASSWORD_VERIFIER", "ClientId": …, "ChallengeResponses": {"USERNAME",
   "PASSWORD_CLAIM_SECRET_BLOCK", "TIMESTAMP", "PASSWORD_CLAIM_SIGNATURE"}}`.
   The answer's `AuthenticationResult` holds `IdToken`, `AccessToken`,
   `RefreshToken` and `ExpiresIn` (3600 seconds).
3. Renewal: `InitiateAuth` with `{"AuthFlow": "REFRESH_TOKEN_AUTH",
   "AuthParameters": {"REFRESH_TOKEN": …}}`. The answer carries a new ID
   token and no new refresh token. The portal also sends `DEVICE_KEY`, as
   `null`, since the pool does not remember devices. cordblood leaves it out.

`src/srp.rs` computes the claim. It is checked against pycognito's
implementation on invented inputs (`tests/fixtures/srp/vectors.json`, made
by `generate.py` beside it). Cognito's spelling differs from RFC 5054:

- numbers are hashed as hex strings padded to whole bytes, with `00` first
  when the top bit is set;
- `x = H(salt | H(poolName | userId | ":" | password))`, where `poolName` is
  the pool id after `_`;
- the key is HKDF-SHA256 of `S`, salted with `u`, with info "Caldera Derived
  Key", 16 bytes;
- the signature is the base64 of HMAC-SHA256 over `poolName`,
  `USER_ID_FOR_SRP`, the decoded secret block, and the timestamp. The
  timestamp is `Mon Jan 5 09:07:03 UTC 2026`: the day of the month is not
  padded.

Errors come back as HTTP 400 with `__type`. `NotAuthorizedException` and
`UserNotFoundException` are a refused password, which exits 3. A challenge
other than `PASSWORD_VERIFIER`, such as a text-message code or a new
password, also exits 3: cordblood answers none of them.

Each refused sign-in counts toward the account's lock. cordblood makes one
attempt for `auth login`, and in a later command at most one password
sign-in per run. That happens only after the refresh token is refused, except
in `auth retry`, which sends the stored password without trying the refresh
token, under cordblood's lock and within 60 seconds. What its answer says of the stored
password:

| Answer | Next command |
|---|---|
| `NotAuthorizedException` "Incorrect username or password.", `UserNotFoundException` | does not send it (`refused`) |
| `NotAuthorizedException` "Password attempts exceeded" (Cognito's documented text, not seen here) | does not send it (`locked`) |
| another `NotAuthorizedException`, `PasswordResetRequiredException`, `UserNotConfirmedException`, another challenge | does not send it (`needs_person`) |
| none after the proof went out, or one that does not read | sends it once more after 15 minutes, then no more (`outcome_unknown`) |
| `TooManyRequestsException`, `LimitExceededException`, 429, a 5xx, no connection, a failure before the proof is sent | sends it: the password was not judged |

## The user token

After its Cognito sign-in, the portal also signs in to `www2`:
`POST /api/User/AuthenticateOnly` with header `cwpapikey: <the portal's
public web key>` and body `{"email", "password"}`. The answer's `token` is
the user token, which the certificate link takes as `tk`. cordblood makes
this call only when it reads a certificate, at most once per run, and in `auth
retry` when only this call's record stops the password. The password is
the same stored one, so CBR's record stops this call too. What comes of it is on a
record of its own, since it may be this host or the key that fails: a 401 (which
does not say whether the password or the key is wrong), any other status, an
answer with no token or none at all is `outcome_unknown`; a 403 (a block at its
edge), 429 or 5xx is not judged.

## Reading

Every client API request carries three headers:

- `Authorization: <ID token>`, with no `Bearer`;
- `app_name: cosi-cwp`;
- `transaction_id`: the time as `yyyyMMddHHmmss` plus two digits.

A request without `app_name` or `transaction_id`, or without its query, is
answered 400 `Access Denied`. An expired token is answered 401.

| Request | Answer | Used for |
|---|---|---|
| `GET /contact?emailId=<email>` | `contact_response[]`: `id`, `firstName`, `lastName`, `personBirthdate` | the account holder |
| `GET /opportunity-contact?contactId=<id>` | `opportunity_contact_response[]`: `opportunityId`, `opportunityName`, `opportunityStatus` | each enrollment |
| `GET /asset?opportunityName=<name>` | `asset_response[]`: `assetId`, `baby*`, `optyStorageDate`, `collectionDevices[]` | each child and their stored units |
| `GET /payment-history?userName=<opportunityId>` | `auth_url_response.loginURL` | the billing link |

A `collectionDevices[]` entry is one stored unit. It carries:

- `id` and `serialNumber`;
- `collectionDevice` (`Cord Blood`, `Cord Tissue`) and `containerType`
  (`Bag`, `Vial`);
- `collectionType`, the kit, and `processingType`;
- `status` and `acceptableFlag`;
- `bloodVolume` in millilitres, which is 0 for tissue;
- `totalCellCount` and `MNCCount`;
- `installDate`, when the unit went into storage, and
  `kitLoginStartDateTime`, when the lab logged the kit in.

The portal also reads `contract?optyId=`, `billing/summary?OpportunitySFID=`,
`billing/schedule`, `billing/pricing-details`, `billing/referral-credit`,
`billing/paperless` and `notifications`. cordblood does not need them.
`cordblood api GET <path>` reads any of them.

The storage certificate ("Certificate of Deposit") is the portal's own link:
`GET www2.cordblood.com/api/Account/GenerateCertificateOfDeposit?a=<opportunityName>&b=<assetId>&c=print&ak=<web key>&tk=<user token>&bn=<first last>&cbes=null`.
It answers a PDF.

## Billing

CBR bills through BillingPlatform. The portal's "Payment history" opens it:

1. `payment-history` answers a sign-in link on BillingPlatform. It works
   once and for about 30 minutes, and it signs in whoever opens it, so it is
   kept as a secret and never printed.
2. `GET <link>` redirects (302) to `ssoLoggedIn.jsp` on the same host. That
   page holds a form with hidden `action_in`, `redirect_uri` and
   `thread_in`, which its script posts by itself.
3. `POST /coopersurgical/login.do` with those three fields, the
   `Origin: https://my.billingplatform.com` header and a browser
   `User-Agent`. It redirects (302) to `admin.jsp` and sets `JSESSIONID`.
4. Queries: `POST /coopersurgical/rest/2.0/query` with `{"sql": …}`. Each
   carries the cookie, a `sessionid` header with the same value, and
   `Origin`.

cordblood sends only the queries the billing page itself sends:

- `SELECT billingprofileid FROM external_user_account WHERE main_account = 1`:
  the signed-in user's billing profile.
- `select GetListFormQuery('14301', …) as query from dual`, with the
  profile's id and every period (`1=1`), verbatim in `src/ledger-form.sql`.
  Its answer's `query` is the SQL that lists the ledger.
- That SQL, as it comes back, unchanged. With the form's `0,0` arguments it
  has no `offset` or `fetch` clause and answers every row at once. Each
  row's `count_records` is the ledger's total. An answer whose row count
  differs from it, or whose rows carry no `count_records`, is refused
  (exit 5), since the balance is placed from the whole ledger.
- `GET /coopersurgical/rest/2.0/files/INVOICE/<TransactionId>/PdfFile`
  answers `fileDownloadResponse[0]`, with `FileName`, `Data` (the PDF in
  base64), `ErrorCode` (`0` when it worked), `ErrorText` and
  `ErrorElementField`. `Data` does not always decode as one unbroken
  standard-base64 string. cordblood drops whitespace and a `data:…;base64,`
  prefix, and reads either the standard or the URL-safe alphabet.

The ledger's columns, by the aliases its SQL gives them:

| Column | What |
|---|---|
| `node_key` | the ledger row's id |
| `C__38655_1` | `TransactionId`: the invoice's or payment's id |
| `C__38652_2`, `TransactionType` | `INVOICE`, `PAYMENT`, `CREDIT`, `REFUND PAYMENT` |
| `C__38651_3` | the date, `MM/DD/YYYY`, UTC |
| `C__38652_4` | `Invoice # <id>`, or a payment's method (`Credit Card`) |
| `C__38650_5` | the credit, for a negative amount |
| `C__38650_6` | the debit, for a positive amount |
| `C__38650_7` | the signed amount, `$1,234.56` or `-$1,234.56` |
| `FileDate` | when the invoice's PDF was made |

Rows of type `CREDIT` and `REFUND PAYMENT` count toward the balance. They
are not written as payments.

## Traps

- BillingPlatform answers 403 to a `User-Agent` that is not a browser's, and
  to a `login.do` post without `Origin`. Every cordblood request sends both.
- Opening the billing page from two places at once ends the earlier session.
  cordblood opens one billing session per enrollment per run.
- The client API's answers keep the name of every field the portal shows,
  including the child's. They go to the person's own terminal and into their
  own records store, never into a log or an error message.
- The answer to `asset` gives the birth's local time with no time zone.
  Specimen `collection.collectedDateTime` carries the birth date only.

## Status

Every request above was observed signed in to the client portal in November
2026, then sent outside the browser with the headers this page gives: the
sign-in and renewal, the client API, the certificate link, and
BillingPlatform's link, `login.do`, queries and invoice file.
