# CampusConnect Chat Service

Real-time chat backend for the CampusConnect platform.

- **Runtime**: Bun + Socket.IO (official `oven/bun:1` Docker image)
- **Database**: dual-driver — SQLite (development) or PostgreSQL/Supabase (production), selected by `CHAT_DATABASE_URL`
- **Auth**: JWT HS256, verified on the socket handshake; every operation re-checks membership in the database

## Events

Direct messages: `dm:open`, `dm:join`, `dm:history`, `dm:send`, `dm:typing:start/stop`, `dm:read`, `dm:new`, `dm:presence`, `dm:activity`

Group chat: `group:join`, `group:leave`, `message:send`, `message:react`, `message:delete`, `typing:start/stop`, `presence:update`

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `CHAT_DATABASE_URL` | yes (prod) | `postgresql://…` for production, `file:…`/omitted for SQLite dev |
| `JWT_SECRET` | yes (prod) | Must match the main app's JWT secret (>= 16 chars) |
| `CHAT_CORS_ORIGIN` | yes (prod) | The main app's origin, e.g. `https://your-app.vercel.app` |
| `NODE_ENV` | recommended | `production` enables strict secret/CORS checks |
| `PORT` | auto | Injected by the hosting platform (Render) |

## Health checks

- `GET /` and `GET /health` — JSON status including a live database ping

## Local development

```bash
bun install
bun run dev   # listens on :3003 (CHAT_PORT to override)
```

## Deploy (Render)

Docker runtime; health check path `/health`. Free tier works — note it spins down after inactivity (first connection wakes it).
