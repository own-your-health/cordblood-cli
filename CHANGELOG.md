# Changelog

## 0.1.1

- The billing ledger is read in one query, as BillingPlatform answers it.
  0.1.0 expected a paged query and refused the ledger, so `payments`,
  `documents` and the account holder's stream exited 5. A ledger answer
  with fewer rows than its `count_records` is now refused.
- An invoice PDF whose base64 carries line breaks, a `data:` prefix or the
  URL-safe alphabet is read; 0.1.0 skipped it. An answer cordblood cannot
  read names its field names and value types in the error, never values.

## 0.1.0

- First release: Cognito SRP sign-in kept in a vault; `patients`, `units`,
  `payments`, `records export` (one stream per person), `documents`,
  `api GET`, `profiles`, `config`, `self-update`, `completions`, `info`.
