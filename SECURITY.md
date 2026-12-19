# Security policy

This is a defensive educational project. It performs no network requests, attacks, credential testing, scanning or containment actions. It reads local JSONL files and writes SQLite/report data to paths selected by the operator. Inputs and review notes must not include confidential records, real credentials, tokens or customer identifiers.

- Only known event types and validated, bounded fields are accepted. SQL is parameterized. Invalid files are rejected before event writes.
- Data and review history are local plaintext data; use appropriate OS permissions. Never publish the database or exports of real activity.
- The CLI assumes a trusted local user. Review labels do not authenticate a real person. Hash IDs deduplicate input; they do not establish integrity, chain of custody or evidentiary admissibility.
- Do not treat alerts as findings of compromise. Independently validate the context and authorization before taking action.
- Report vulnerabilities without publishing actual logs or confidential data.

Em português: uso educacional local e defensivo; não há operações de rede ou resposta automática. Proteja o banco SQLite e os relatórios, não use dados confidenciais e verifique manualmente as hipóteses. O programa não possui autenticação, criptografia de arquivo ou garantias forenses.
