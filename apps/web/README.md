# Sentinel Security Web

The frontend uses Next.js 15 App Router and React 19. The overview is server rendered and calls the existing FastAPI endpoints from the Next.js server; the browser never receives the API base URL or session token in JavaScript.

## Local development

Copy `.env.example` to `.env.local`, set `SENTINEL_API_INTERNAL_URL` to the local API origin, then run:

```powershell
npm install
npm run dev
```

Open `http://localhost:3000`. The browser session cookie is `HttpOnly`, `Secure`, and `SameSite=Strict`. Use `localhost` for local HTTP development so browser secure-cookie localhost handling applies. The API URL is server-only and must use HTTPS in production.

The API origin accepts HTTPS in every environment. Development may use HTTP only for `localhost`, `127.0.0.1`, or `::1`; production always requires HTTPS. Credentials, paths, queries, and fragments are rejected.

## Data and access

After login the server fetches `/api/v1/auth/me` and the existing read-only event endpoints: `/summary`, `/timeline`, `/top-rules`, `/top-ips`, and `/by-server`. The time filter uses 24 hours, 7 days, or 30 days, all within D5's configured event range. Requests disable caching and pass the session cookie only server to server. Logout revokes the upstream session and always clears the local cookie.

The overview shows severity labels exactly as returned by the API. The backend does not provide critical/high/medium classification thresholds, so the interface does not assign those labels. Missing severity is shown as “Sin severidad” and `server_id=0` as unassociated; it does not guess server relationships from agent names. IP frequency is not presented as maliciousness. Events, infrastructure, integrations, reports, and administration navigation items without a frontend route are visibly marked as pending; Administration appears only for admins.

Dates are sent to FastAPI as UTC ISO-8601 values and presented in `America/Mexico_City`. A successful session check indicates FastAPI is available; each event query is tracked separately. HTTP 503 from D5 is displayed as ClickHouse unavailable, and partial query failures are shown as degraded service while successful results remain visible. Empty successful responses remain valid empty states.

## Frontend validation

Run `npm test` for Vitest/React Testing Library tests and `npx tsc --noEmit` for TypeScript validation. `npm run build` performs the production Next.js build and type check. Test fixtures live under `tests/` and are excluded from the web Docker build context.
