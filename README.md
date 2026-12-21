# agent-gateway (stage 1)

Araç kapısı + model kapısı; agent'ın dış dünyaya tek çıkışı.

- `POST /v1/tools/call`: kural 1 (manifest dışı araç → ret), 5 (sandbox → canlı araç ret),
  6 (dondurulmuş agent → ret), 7 (pilot grubu dışı → ret); kural 2 (risk ≥ 2 yazma onay),
  3 (dış içerik sonrası yazma/dışa gönderim onay), 4 (>1000 kayıt onay) → tek kullanımlık,
  `args_digest`'e bağlı onay (`POST /v1/approvals`).
- Çıktı: araç `fields` listesinden seçilir; kart/telefon/secret maskelenir.
- `POST /v1/agents/{agent}/freeze|GET ...`; `POST /v1/model/complete` (MODEL_MODE=stub deterministik planlayıcı; `http` ile `MODEL_BASE_URL` OpenAI uyumlu LiteLLM/vLLM).
- `POST /v1/approvals` `GATEWAY_APPROVAL_TOKEN` ayarlıysa `Authorization: Bearer` ister; onay isteği (`approval_required`) `tool` ve `args` alanlarını da taşır (platform-api köprüsü bunları kullanır).
- `trace_taint` dış içerik okunduktan sonra trace'i kirli işaretler; kural 3 sonraki yazmalarda devreye girer.
- Jira/GitHub gerçek HTTP adaptörü: `JIRA_BASE_URL`+`JIRA_EMAIL`+`JIRA_API_TOKEN` (+`JIRA_PROJECT`) veya `GITHUB_TOKEN`+`GITHUB_REPO` ayarlıysa gerçek API'ye gider; değilse stub (`KART-999`, `github.invalid`). `github.create_issue` aracı kapalı doğar (manifestte yoksa kural 1).
- Kalıcılık: `GATEWAY_DB` (SQLite). Araç listesi: `agent_gateway/tools.yaml`.
- Test: `.venv/bin/pytest agent-gateway/tests -q`.
