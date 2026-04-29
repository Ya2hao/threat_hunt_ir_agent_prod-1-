# Threat Hunt & IR Agent

## Run
```bash
docker compose up -d --build
```

## Test
```bash
curl -X POST http://127.0.0.1:8000/alert -H "Content-Type: application/json" -d '{"alert_id":"A1","source":"EDR","severity":"high","ioc":{"src_ip":"1.1.1.1","hostname":"WIN01"},"event_type":"suspicious_powershell","raw":{}}'
```
