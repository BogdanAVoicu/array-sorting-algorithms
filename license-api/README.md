# Northstar demo key API

This is a small backend for the Northstar access-screen mockup. It creates random demo keys, stores only SHA-256 hashes, validates keys, and lets an administrator revoke a key. It does not integrate with EMP or unlock any third-party program.

## Put it in the repository

Copy the contents of this folder into a new `license-api` folder in your GitHub repository, then commit and push. In Render, select that repository and set **Root Directory** to `license-api`, **Build Command** to `npm install`, and **Start Command** to `npm start`.

## Configure Render

Create a Render Postgres database. In the web service's Environment settings, add:

- `DATABASE_URL`: the database's **Internal Database URL** from Render.
- `ADMIN_TOKEN`: a long random secret that you keep private.
- `ALLOWED_ORIGIN`: the exact origin hosting the UI, for example `https://your-site.example` (no trailing slash). For local testing, `http://localhost:8000`.

Render provides HTTPS for the deployed web service. After deployment, check `https://YOUR-SERVICE.onrender.com/health`; it should return `{"ok":true}`.

## Create a key

Send an authenticated POST request to `/api/admin/keys`. The raw key is returned only once; save it somewhere safe. Omit `expiresAt` for a key with no expiry, or pass a future ISO 8601 date.

Example using PowerShell (replace the URL and secret):

```powershell
$headers = @{ Authorization = 'Bearer YOUR_ADMIN_TOKEN' }
$body = @{ expiresAt = '2027-01-01T00:00:00Z' } | ConvertTo-Json
Invoke-RestMethod -Uri 'https://YOUR-SERVICE.onrender.com/api/admin/keys' -Method Post -Headers $headers -ContentType 'application/json' -Body $body
```

## Validate a key

The UI sends JSON to `POST /api/validate`:

```json
{"key":"NS-YOUR-ISSUED-KEY"}
```

The response is `{"authorized":true}` or `{"authorized":false}`. The UI must be hosted at the origin configured in `ALLOWED_ORIGIN`. This mockup only displays the result; it does not launch an executable.

## Revoke a key

Use the key record's numeric `id` from the creation response:

```powershell
$headers = @{ Authorization = 'Bearer YOUR_ADMIN_TOKEN' }
Invoke-RestMethod -Uri 'https://YOUR-SERVICE.onrender.com/api/admin/keys/1/revoke' -Method Post -Headers $headers
```

Keep `ADMIN_TOKEN` private. Never put it in the HTML page or commit it to GitHub. Anyone with that token can issue or revoke keys.
