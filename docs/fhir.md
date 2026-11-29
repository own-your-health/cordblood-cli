# The FHIR cordblood writes

health-records/v1, method `portal`. Every resource carries `meta.source`
`cordblood:site` and the tag `mapped-from-client-portal` in
`https://github.com/own-your-health/cordblood-cli/fhir/tag`. Its id comes
from CBR's own number for it, so a resource read twice is one resource.

| System | Value |
|---|---|
| `urn:cordblood:enrollment` | CBR's enrollment number (`opportunityName`) |
| `urn:cordblood:unit` | a stored unit's serial number |
| `urn:cordblood:invoice` | BillingPlatform's invoice id |
| `urn:cordblood:payment` | BillingPlatform's payment id |

## People

A person's `Patient.id` is a letter and the first 20 hex digits of SHA-256
over CBR's identifiers for them, each written with its length:

- `h…` is the account holder, from CBR's contact id;
- `c…` is a child, from the enrollment number and the storage record's
  `assetId`.

The Patient carries the name, the birth date and, for a child, the gender,
as the portal shows them. The stream header's `patient` names no one.

## A child's stream

| Resource | From | Carries |
|---|---|---|
| `Organization` `cbr` | | Cord Blood Registry |
| `Patient` | `asset` | name, `birthDate`, `gender` |
| `Specimen` `unit-<id>` | `collectionDevices[]` | see below |
| `DocumentReference` `certificate-<assetId>` and its `Binary` | the certificate link | `type.text` `storage certificate`; `context.related` each of the child's Specimens |

A Specimen carries:

- `accessionIdentifier`: the enrollment number;
- `identifier`: the serial number;
- `type.text`: `Cord Blood` or `Cord Tissue`;
- `status`: `available` while CBR says `Stored`, `unsatisfactory` when the
  unit is flagged not acceptable, otherwise `unavailable`;
- `collection.collectedDateTime`: the birth date. CBR gives the time
  without a time zone, so only the day is kept;
- `collection.quantity`: the volume in mL, when CBR gives one above 0;
- `collection.method.text`: the collection kit;
- `receivedTime`: when the lab logged the kit in;
- `processing[]`: the processing type, then `storage` with the time the unit
  went into storage;
- `container[0].type.text`: `Bag` or `Vial`;
- `note[]`: the total cell count, the MNC count and CBR's status, as CBR
  spells them.

## The account holder's stream

| Resource | From | Carries |
|---|---|---|
| `Organization` `cbr` | | |
| `Patient` | `contact` | name, `birthDate` |
| `Account` `account-<enrollment>` | `opportunity-contact` | `identifier` the enrollment number; `status` `inactive` for a cancelled or closed enrollment |
| `Invoice` `invoice-<id>` | a ledger `INVOICE` row | `identifier` the invoice id, then the enrollment number; `date`; `account`; one line priced `billed` and `patient-responsibility`; `totalNet` and `totalGross` what is still owed |
| `DocumentReference` `statement-<id>` and its `Binary` | the invoice's PDF | `type` `bill`; `context.related` the Invoice and the Account; dated by the PDF |
| `PaymentReconciliation` `payment-<id>` | a ledger `PAYMENT` row | `paymentDate`, `paymentAmount` in USD, `disposition` the method; no `detail`, since the ledger does not say which invoice a payment paid |

Amounts keep the ledger's digits, as JSON numbers with two decimals.

## Balances

The ledger shows no balance per invoice. cordblood derives one:

1. The account's balance is the sum of every row's signed amount: invoices
   are positive, and payments and credits are negative.
2. Payments and credits pay the oldest invoices first, so what is still
   owed sits on the newest invoices. Each invoice owes the part of the
   balance that reaches it, newest first, up to its own amount.
3. An invoice that owes nothing is `balanced`, and one that owes something
   is `issued`. A credit balance owes nothing.
