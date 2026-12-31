# Vercel deployment

1. Deploy this folder with `vercel --prod` or import it in Vercel.
2. Set environment variables:
   - `TURSO_DATABASE_URL`
   - `TURSO_AUTH_TOKEN`
   - `JWT_SECRET`
   - `CORS_ORIGINS`
   - `PAYMENT_API_URL`
   - `SMS_API_URL`
   - `ADMIN_PASSWORD`
3. Set `VERCEL=1` automatically for Vercel deployments.
4. Frontends call `window.MARKBOOK_API_BASE || 'http://localhost:3000'`. To deploy separately, set `window.MARKBOOK_API_BASE = 'https://your-api.vercel.app'` in both HTML files.

The server exports an Express app for Vercel serverless use and initializes Turso lazily.
