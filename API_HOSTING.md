# MARK BOOK API hosting

## Separate hosting

The frontend files are:

- `public/index.html` - teacher portal
- `public/admin.html` - administrator portal

Set the backend URL in each HTML file through:

```html
<meta name="markbook-api-base" content="https://api.example.com">
```

Leaving `content=""` uses the frontend's own origin. This is useful for local development.

## Backend

The complete backend is [server.js](server.js). It initializes Turso/libSQL itself, exposes REST APIs, and serves local frontend pages for development.

For production on separate domains:

1. Deploy `server.js` and `package.json` to the backend host.
2. Set `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN`.
3. Set a strong `JWT_SECRET`.
4. Set `CORS_ORIGINS` to the exact teacher/admin frontend origins.
5. Set `PAYMENT_API_URL` and `SMS_API_URL`.
6. Set `ADMIN_PHONE` and `ADMIN_PASSWORD`.
7. Deploy `public/index.html`, `public/admin.html`, `public/styles.css`, and `public/app.js` on the frontend host.

## SMS

SMS is sent only to a guardian phone registered against a student record. The API checks the account's SMS wallet before calling the provider. Bulk mode sends to multiple selected registered students and deducts each sent segment from the wallet.
