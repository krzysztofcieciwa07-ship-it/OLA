# First-sale readiness gate

**Current disposition: NOT CLEARED.** This gate is a stop condition before signing, accepting money, collecting customer data, or promising delivery.

## A. Seller identity and legal ability to trade

- [ ] Identify the supplier (natural person or legal entity) and exact registered business name.
- [ ] Verify Crossroads Bank for Enterprises (CBE/KBO) registration and applicable activity codes.
- [ ] Confirm VAT status and tax treatment with the competent adviser or authority.
- [ ] Confirm a business payment account and bookkeeping process.
- [ ] Confirm the supplier can issue a valid invoice for the proposed service.
- [ ] For Belgian B2B transactions within the mandate, confirm structured e-invoicing / Peppol capability from 1 January 2026.

## B. Contract and data protection

- [ ] Approved statement of work, terms, cancellation/refund/payment terms and acceptance criteria.
- [ ] Privacy notice and data-retention/deletion rules.
- [ ] Security controls, access restriction, encryption, backup and incident contact.
- [ ] Subprocessor inventory and locations, if any.
- [ ] Data-processing agreement where the actual roles and data make GDPR Article 28 applicable.
- [ ] Initial pilot data boundary remains synthetic or genuinely anonymized.
- [ ] Customer confirms authority to share the materials.
- [ ] No personal data, credentials, payment data or production secrets are accepted by default.

## C. Intellectual property and brand

- [ ] Review the Unlicense/public-domain dedication and confirm the exact rights that can be promised.
- [ ] Check third-party dependencies, contributed material and provenance before making an IP ownership or exclusivity claim.
- [ ] Check name/logo availability before making a trademark or exclusivity claim.
- [ ] Pilot contract sells a limited assessment service; it does not promise exclusive ownership of the repository.

## D. Delivery capability

- [ ] Rehearse the exact assessment on synthetic data.
- [ ] Confirm supported input formats and record exact tool/source versions.
- [ ] Confirm report template, evidence manifest and review process.
- [ ] Confirm safe storage and approved retention/deletion process.
- [ ] Confirm a named human reviewer and customer acceptance contact.
- [ ] Do not claim production Human Gate, automated customer delivery or production SaaS readiness.

## E. Payment activation

- [ ] Legal seller and invoice path verified.
- [ ] Commercial offer and price approved.
- [ ] If online checkout is used: authorized LIVE Stripe account, verified live Product/Price, correct tax settings, public customer terms and support contact.
- [ ] Secure tenant/customer onboarding and key delivery proven.
- [ ] Signed LIVE webhook, idempotency, exact price and paid-state reconciliation verified.
- [ ] End-to-end payment → scoped assessment → report delivery verified with a controlled live test.
- [ ] Independent review and production authorization recorded.

Until these conditions are met, use discovery conversations only. Do not accept money, publish a binding offer, enable a payment link or upload customer evidence.

## Verified legal reference points

- Belgian official guidance states that businesses must register with the Crossroads Bank for Enterprises and check VAT obligations before operating: https://business.belgium.be/start-a-business
- Belgian structured B2B e-invoicing applies from 1 January 2026 to in-scope transactions between Belgian VAT-liable businesses: https://einvoice.belgium.be/en/FAQ/general-questions-b2b
- GDPR Article 28 requires a binding arrangement when processing is carried out on behalf of a controller: https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/
