# Cite 6 Resto

Web challenge source (handout).

## Services
- **Reservation Portal (HTTP/2 over TLS):** `https://localhost:9305`
- **Staff Portal:** `http://localhost:9092`

## Run locally
```bash
cd challenge
docker compose up --build
```

Then open:
- Reservation portal: https://localhost:9305
- Staff portal: http://localhost:9092

Notes:
- The reservation portal is served as HTTP/2 over TLS (self-signed cert locally).
- The challenge is intentionally configured for local testing (`FLAG` is a fake placeholder in `challenge/docker-compose.yml`).
