# Fixtures

Every fixture is synthetic. Its keys, nesting and types follow the answers
`docs/api.md` describes. Its values are invented:

- the people are Alex Example (the account holder) and twins Sam and Robin
  Example, born on 1 January 1990 and 1 January 2020. Sam has one stored
  unit and Robin two;
- the ledger holds three invoices and two payments, with part of the last
  two invoices still owed;
- code values CBR names its own (the kit, the processing, a status) are
  `Example …`;
- numbers are zeros followed by at most three digits (`0000001`). CBR's
  Salesforce ids are `<prefix>EX` followed by zeros and one digit;
- emails are at `example.com`, and amounts are round;
- tokens are `example-…`. The SRP vectors (`srp/`) come from invented
  inputs, computed with pycognito by `srp/generate.py`.

No fixture is a capture, and none holds a value, a count or a scenario
taken from a real account. `tests/no_personal_data.rs` checks the tracked
files for personal-data shapes, and checks that the people the API fixtures
name are the invented ones.

`written-by-v0.1.1.json` is a config, vault and vault key that v0.1.1's own code
wrote, with dummy values: the mock's account and a made-up vault key.
