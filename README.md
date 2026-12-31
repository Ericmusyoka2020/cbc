# MARK BOOK

MARK BOOK is an API-first academic management platform built with Node.js, Express, vanilla HTML/CSS/JavaScript, and Turso/libSQL.

## Run locally

```sh
npm install
npm start
```

Open `http://localhost:3000`.

## Environment

The local `.env` file contains Turso and provider configuration. Before production, replace `JWT_SECRET` and configure `CORS_ORIGINS` with the deployed frontend domains.

## API documentation

Open `http://localhost:3000/api/docs` for the endpoint summary.

## Frontend and backend separation

The teacher portal is `public/index.html` and the administrator portal is `public/admin.html`. Set the `markbook-api-base` meta tag in either file to the deployed backend origin. The complete backend is consolidated in `server.js`; no separate database module is required. See `API_HOSTING.md`.

## Core endpoints

- `POST /api/teacher/register`
- `POST /api/teacher/login`
- `POST /api/auth/logout`
- `GET /api/teacher/me`
- `GET /api/teacher/dashboard`
- `GET|POST /api/teacher/students`
- `GET|POST /api/teacher/classes`
- `POST /api/teacher/attendance`
- `POST /api/send-sms`
- `POST /api/stk-push`
- `GET /api/status`

`pay.html` and `sms.html` are served by the backend and reuse the existing M-Pesa and SMS provider endpoints through secure server-side proxy routes.
