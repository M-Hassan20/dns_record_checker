# DNS Records Checker

A small web tool for checking whether a domain's email authentication is
correctly configured. It looks up the domain's **SPF**, **DKIM**, and
**DMARC** DNS records and reports a verdict (`PASS`, `WARN`, or `FAIL`) for
each, along with a plain-English explanation.

## What it checks

**SPF (Sender Policy Framework)**
- Confirms exactly one valid `v=spf1` record exists at the domain root
  (zero or multiple records are both flagged as failures).
- Checks that the record ends in an enforcement mechanism (`-all`, `~all`,
  `?all`) rather than being left open.
- Flags `+all` as a critical misconfiguration (allows anyone to send as
  your domain).
- Counts nested lookup mechanisms (`include`, `a`, `mx`, `ptr`, `exists`,
  `redirect`) against the RFC 7208 limit of 10.

**DMARC (Domain-based Message Authentication, Reporting & Conformance)**
- Confirms a valid `v=DMARC1` record exists at `_dmarc.<domain>`.
- Validates the policy tag (`p=none` / `quarantine` / `reject`) and flags
  `p=none` as monitoring-only, not enforcement.
- Checks for an aggregate reporting address (`rua=`) so authentication
  failures are actually visible to the domain owner.

**DKIM (DomainKeys Identified Mail)**
- If a selector is provided, checks the record at
  `<selector>._domainkey.<domain>` directly.
- If no selector is provided, scans a list of common selectors
  (`default`, `google`, `k1`, `mail`, `mail2`, `sig1`, `selector1`,
  `selector2`) and reports which ones resolve.
- Validates record structure per RFC 6376: version tag ordering, key type
  (`k=rsa`/`ed25519`), service type (`s=`), testing flag (`t=y`), and
  whether the public key (`p=`) is present, empty (revoked), or below a
  secure key length.

## Using the tool

1. Enter a domain (e.g. `example.com`).
2. Optionally enter a DKIM selector, if you know it (check your email
   provider's dashboard/docs if unsure — DKIM selectors are not
   discoverable from DNS alone).
3. Click **Check**. Results for SPF, DKIM, and DMARC appear as separate
   cards, each with its verdict, the raw DNS record found, and the
   reasoning behind the verdict.

## Notes and limitations

- DNS lookups are done against public resolvers (`8.8.8.8` / `1.1.1.1`),
  so results reflect what any external mail server would see — not
  internal/split-horizon DNS.
- A DKIM "not found" result only means none of the checked selectors
  resolved — it does not prove DKIM isn't configured under a different,
  unlisted selector.
- This tool checks record *presence and syntax*, not live mail delivery.
  A record can be syntactically valid and still not reflect your actual
  sending infrastructure (e.g. missing an `include:` for a mail provider
  you use).
