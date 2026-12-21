# agent-gateway

Araç kapısı + model kapısı; agent'ın dış dünyaya tek çıkışı.

- `POST /v1/tools/call`: kural 1 (manifest dışı araç → ret), 5 (sandbox → canlı araç ret),
  6 (dondurulmuş agent → ret), 7 (pilot grubu dışı → ret); kural 2 (risk ≥ 2 yazma onay),
  3 (dış içerik sonrası yazma/dışa gönderim onay), 4 (>1000 kayıt onay) → tek kullanımlık,
  `args_digest`'e bağlı onay (`POST /v1/approvals`).
- Çıktı: araç `fields` listesinden seçilir; kart/telefon/secret maskelenir.
- `POST /v1/model/complete`: `MODEL_MODE=stub` deterministik planlayıcı, `http` ile `MODEL_BASE_URL` OpenAI uyumlu LiteLLM/vLLM, `langgraph|copilot` ile `LANGGRAPH_URL`/`COPILOT_URL` yan servisi (`/v1/complete` protokolü; URL yoksa 503, geçersiz yanıt 502). Stub planlayıcı, oturum geçmişi eklenmiş mesajlarda **son** kullanıcı mesajını kullanır.
- `POST /v1/agents/{agent}/freeze|GET ...`.
- `GET /v1/agentgateway/tools`: agentgateway uyumlu araç meta verisi keşfi (handler/secret yok; çağrı yine gated `/v1/tools/call`).
- `agent.peer_call`: platform-api'de `parent_trace_id` + `chain` ile alt görev açar (döngü/derinlik koruması platform-api'de).
- Docket onayı: `GATEWAY_DB` onay kaydında `docket_approval_id` varsa araç kullanılmadan önce `DOCKET_URL` üzerinde `POST /v1/runtime-approvals/{id}/consume` çağrılır; docket yoksa/reddederse fail-closed.
- Docker: `Dockerfile` (non-root, read-only, sandbox demo `scripts/sandbox_demo.py`).
- `POST /v1/approvals` `GATEWAY_APPROVAL_TOKEN` ayarlıysa `Authorization: Bearer` ister; onay isteği (`approval_required`) `tool` ve `args` alanlarını da taşır (platform-api köprüsü bunları kullanır).
- `trace_taint` dış içerik okunduktan sonra trace'i kirli işaretler; kural 3 sonraki yazmalarda devreye girer.
- Jira/GitHub gerçek HTTP adaptörü: `JIRA_BASE_URL`+`JIRA_EMAIL`+`JIRA_API_TOKEN` (+`JIRA_PROJECT`) veya `GITHUB_TOKEN`+`GITHUB_REPO` ayarlıysa gerçek API'ye gider; değilse stub (`KART-999`, `github.invalid`). `github.create_issue` aracı kapalı doğar (manifestte yoksa kural 1).
- Kalıcılık: `GATEWAY_DB` (SQLite). Araç listesi: `agent_gateway/tools.yaml`.
- Test: `.venv/bin/pytest agent-gateway/tests -q` (7 test).
