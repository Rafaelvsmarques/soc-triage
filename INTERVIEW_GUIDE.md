# Interview guide / Guia de entrevista

## Explain the implementation

1. How does an explicit time-zone offset become a UTC timestamp? Why reject naive timestamps?
2. What makes a fingerprint stable across equivalent inputs? Why is a SHA-256 dedupe key not evidence of authenticity?
3. Explain a fixed time-window rule and its boundary false negatives.
4. Why could failed sign-ins, a policy denial or an authorized privilege change be benign? Explain how to gather independent context before final disposition.
5. Why must an alert reopen when new evidence changes its evidence list? What is preserved in the review log?
6. Why is a CLI reviewer label not authentication, and how would you protect records in a multi-user environment?

## Practice without IA / Prática sem IA

- Import the example twice and explain the duplicate count. Inspect timestamp normalization, then run the scan twice and explain why identical scans do not add alerts.
- Review an alert as a false positive and export the report. Trace it from the alert ID to the normalized event IDs and review history.
- Add an invalid event to a fresh copy, attempt import, and demonstrate atomic validation.
- Extend a fictional time-bucket test and discuss possible false positives and missed events.
- Implement a review-state summary with tests and maintain the original evidence references.

## Honest description

**PT:** Laboratório defensivo de triagem de logs sintéticos, desenvolvido com assistência de IA. Normalização UTC, deduplicação, regras determinísticas, revisão manual e exportação JSON, com testes executados. Não é um SIEM em produção.

**EN:** AI-assisted defensive synthetic-log triage laboratory with UTC normalization, deduplication, deterministic rules, manual review and JSON reports. Automated tests executed; not a production SIEM.
