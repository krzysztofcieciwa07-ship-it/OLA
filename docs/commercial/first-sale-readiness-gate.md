# First-sale readiness gate

**Current disposition: NOT CLEARED.** This gate is a stop condition before signing, accepting money, collecting customer data, or promising delivery.

## A. Seller identity and legal ability to trade

- [ ] Identify the supplier (natural person or legal entity), legal form, and exact registered business name.
- [ ] Confirm legal capacity and eligibility to carry out the activity in Belgium. Where applicable, check professional-card requirements; the official guidance says non-EU/EEA/Swiss nationals may need one unless exempt.
- [ ] Verify Crossroads Bank for Enterprises (CBE/KBO) registration, establishment unit(s), and the correct NACEBEL activity codes.
- [ ] For a self-employed natural person, confirm affiliation to a social insurance fund before starting the activity.
- [ ] If the registered head office is in Brussels-Capital or Wallonia, ask the accredited business counter which entrepreneurial/basic-management or professional-skill requirements apply to this activity.
- [ ] Confirm VAT status and tax treatment with the competent adviser or authority. If VAT-liable, activate the VAT identification before starting operations.
- [ ] If considering the small-enterprise VAT exemption (annual turnover threshold €25,000), verify eligibility and invoice wording with an adviser. Do not assume it removes Belgian B2B e-invoicing obligations.
- [ ] Confirm a traceable payment account and bookkeeping process. For a sole proprietorship a separate business account is recommended for privacy and accounting, although the official guidance does not describe it as a condition for registration.
- [ ] Confirm the supplier can issue a valid invoice for the proposed service.
- [ ] For Belgian B2B transactions within the mandate, confirm structured e-invoicing via Peppol (sending and receiving) or another compliant EN 16931 arrangement. A PDF sent by email is not sufficient for an in-scope B2B invoice from 1 January 2026. Assess statutory exceptions against the actual supplier, customer and transaction; do not assume one applies.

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

## Verified legal reference points (checked 14 December 2026)

- FPS Economy: self-employed eligibility, CBE registration, possible professional-card requirement, regional competence requirements, social-insurance affiliation and VAT identification: https://economie.fgov.be/en/themes/enterprises/starting-business/procedures-self-employed
- Belgian official portal: sole-proprietorship setup, CBE registration, VAT activation, small-enterprise exemption information and account guidance: https://business.belgium.be/4
- Belgian official e-invoicing FAQ: obligation applies to the small-enterprise exemption scheme (turnover not exceeding €25,000) and requires connected software for sending/receiving structured invoices: https://einvoice.belgium.be/en/FAQ/general-questions-b2b
- Belgian official B2B e-invoicing scope and exceptions, effective 1 January 2026: https://efacture.belgium.be/fr/article/pour-qui-la-facturation-electronique-deviendra-t-elle-obligatoire
- GDPR Article 28: where a processor processes personal data on behalf of a controller, processing must be governed by a binding contract or other legal act: https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/

This is an operational readiness checklist, not legal or tax advice. The exact supplier, activity, customer and transaction must be reviewed before launch.
