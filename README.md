# SOC Triage

**Offline defensive security operations triage | Triagem defensiva de operações de segurança**

A small, reproducible SOC-learning MVP: ingest **synthetic** structured events, normalize timestamps to UTC, deduplicate records, surface explainable alerts and preserve analyst review history. No external dependencies, paid APIs, offensive functionality or automatic response actions.

## Quick start / English

Requirement: Python 3.11 or newer (tested on 3.12.16). Run from the project root:

```bash
python -m soc_triage --db demo.sqlite3 ingest examples/synthetic-events.jsonl
python -m soc_triage --db demo.sqlite3 scan
python -m soc_triage --db demo.sqlite3 timeline
python -m soc_triage --db demo.sqlite3 export demo-report.json
```

The seven fictional input records produce four alerts. The timeline prints UTC timestamps, severity, current review status, stable alert ID prefix and finding. Copy the applicable 12+ hex-character alert ID shown by the timeline and review it:

```bash
python -m soc_triage --db demo.sqlite3 review ALERT_ID --analyst demo-analyst --status false_positive --note "Synthetic user error verified"
```

Replace `ALERT_ID` with a real ID from the local timeline. Other review states: `acknowledged` and `resolved`. The program keeps previous status, new status, reviewer, note and UTC timestamp. Re-running identical imports and scans is idempotent; new evidence for an existing alert reopens it for manual review. JSON export includes the original normalized events, alerts, evidence record IDs and review log; it refuses to overwrite an existing report.

## Início rápido / Português

Requer Python 3.11+; nenhuma dependência adicional. Execute os quatro comandos iniciais acima. O programa importa sete registros fictícios, normaliza horários para UTC, remove duplicidades e exibe quatro alertas determinísticos. Use o identificador hexadecimal exibido no comando `timeline` para registrar uma avaliação humana com `review`. Os estados aceitos são ciência (`acknowledged`), falso positivo (`false_positive`) e resolvido (`resolved`). Alterações e comentários permanecem no histórico; evidências novas reabrem o alerta. O relatório JSON reúne eventos, alertas e revisões. Use exclusivamente dados sintéticos ou registros previamente autorizados e desidentificados.

## Event schema / Formato

One JSON object per line (UTF-8); at most 2 MB and 10,000 lines per input file.

| Field | Validation |
|---|---|
| `ts` | timezone-aware ISO timestamp, translated to UTC |
| `event_type` | login_failure, login_success, endpoint_alert, privilege_change, policy_denied |
| `actor`, `host` | 1–128 safe identifier characters; normalized to lowercase |
| `src_ip` | optional valid IPv4/IPv6 address |
| `detail` | printable text, 1–500 characters |

All supplied demo IPs are reserved example addresses. Event IDs are SHA-256 of canonical normalized JSON, including the detail field. Identical normalizations collapse; a real collector should use source event identifiers where available.

## Rules and human validation / Regras e validação humana

| Rule | Severity | Rationale |
|---|---|---|
| Three or more login failures for the same normalized actor and host in a UTC 15-minute fixed bucket | Medium | Review account context, input errors, and support activity |
| Endpoint tool alert | High | Independently validate the reported endpoint signal |
| Privilege change | Medium | Check the authorization/change record |
| Policy denial | Low | Determine whether an expected control operated |

Severity is a demonstration priority, not proof of an attack or business impact. Fixed time buckets can miss activity across boundaries; authorized administration and ordinary mistakes can produce alerts. No prediction, external lookup, threat attribution or automated containment occurs.

## Tests / Testes

```bash
python -m unittest discover -s tests -v
```

Development validation: **13 passing tests** with Python 3.12.16, including UTC/IP/schema validation, duplicate import, atomic validation, deterministic scanning, persistence, reviewer history, reopened alerts and end-to-end CLI export. No production accuracy, test coverage or speed claim.

## Architecture / Arquitetura

```mermaid
flowchart LR
  J[Local JSONL] --> V[Schema and UTC normalization]
  V --> E[(SQLite immutable event rows)]
  E --> R[Deterministic rules]
  R --> A[(Alerts)]
  A --> T[Timeline]
  A --> H[Analyst review]
  H --> L[(Review history)]
  E --> X[JSON export]
  A --> X
  L --> X
```

- [Design, risks and roadmap / Decisões, riscos e próximos passos](docs/DESIGN.md)
- [Security / Segurança](SECURITY.md)
- [AI disclosure / Uso de IA](AI_USAGE.md)
- [Learning / Guia de entrevista](INTERVIEW_GUIDE.md)

**Limitations / Limitações:** local single-process teaching example, not a SIEM, authenticated multi-user service, forensic ledger or endpoint protection system. No collector integrations, real detection-rate benchmark, cryptographically protected review log or automatic incident action. / Exemplo local, sem coleta contínua, autenticação, garantias forenses, métricas reais de acurácia ou resposta automática.
