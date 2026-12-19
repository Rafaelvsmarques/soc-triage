# Design notes and roadmap

## Hypothetical business case

A small organization needs to explain which logs require review and preserve the reason for a disposition. This workshop uses synthetic records to practice normalization, deduplication and repeatable triage. It does not claim a real customer or actual breach.

## Architectural decisions

- Python standard library and SQLite: no account or package dependencies; sufficient for a laptop laboratory, deliberately not optimized for large-volume ingestion.
- Input validation before insertion: reject an invalid file without inserting partial records. Bound reads to 2 MB and 10,000 lines per input. Identical normalized records share a SHA-256 ID; this aids deduplication, not authenticity. Genuine indistinguishable events can collapse. Lowercased identifiers assume case-insensitive account naming; real source semantics may differ.
- UTC and quarter-hour fixed windows: reproducible, understandable rules; boundary crossings can cause false negatives. Repeated failures may be mundane user errors. No inference of attacker identity or intent.
- Stable alert IDs keyed by rule and evidence identity or bucket. Re-analysis of unchanged evidence preserves review. If new evidence arrives, reopen and log the reason, so a reviewed alert does not silently suppress changed evidence.
- Explicit manual review: status and reviewer are self-reported CLI labels, not authenticated identities. SQLite event rows are not altered by the program, but a local administrator can modify or delete the database; this is not a cryptographically secured ledger.

## Security risks

| Risk | Mitigation | Residual |
|---|---|---|
| malformed/oversized logs | schema, bounds, printable fields, timestamp/IP validation | cumulative DB size and exports are not bounded |
| SQL injection | parameterized data queries | malicious local database manipulation remains possible |
| false positive | explainable rules, manual notes, review history | no real detection benchmark |
| disclosure | local-only processing, reserved demo IPs | plaintext files; no encryption or access management |
| evidence changed after review | reopen alert and append change record | review identity and time rely on local system |

## Roadmap

1. Provide a versioned source adapter schema with original IDs and time-zone quality flags.
2. Add a reviewed rolling-window model and a larger labelled synthetic evaluation set.
3. Add retention policies, explicit schema migration, backup and bounded export.
4. Introduce authenticated analyst identities, audit retention controls and tamper-evidence.
5. Add authorized log collector integration and a safe locally hosted read-only timeline.
6. Validate analyst workflow and precision/recall on authorized labelled data, with no real confidential logs in the portfolio.

## Commercial hypothesis / hipótese comercial

Potential learners and users include entry-level SOC analysts, internal IT teams and educators. The problem is traceable and repeatable triage rather than replacing established platforms. Existing category alternatives include Elastic Security and Wazuh; this small program is not feature-equivalent. A commercial solution would require secure collection, retention, role-based access, support and independently evaluated detection quality before customer use. No revenue or demand is proven.

Relevant roles: junior SOC analyst, information security analyst, incident response support, data/automation support. Demonstrates normalized logs, explainable heuristics, evidence references, reproducible decisions and analyst handoff—not senior or enterprise security experience.
