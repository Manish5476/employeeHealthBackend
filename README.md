# Employee Health & CR80 ID Studio — Node.js Backend

Standalone TypeScript + Express + PostgreSQL backend API designed to run directly against the existing PostgreSQL schema without migrating any data.

## Quick Start

```bash
cp .env.example .env
# Edit .env with your PostgreSQL DATABASE_URL and JWT_SECRET
npm install
npm run dev
```

## Scripts

- `npm run dev` — Start development server with hot reload (`tsx watch`)
- `npm run build` — Compile TypeScript to `dist/`
- `npm start` — Run compiled production server
- `npm run typecheck` — Strict TypeScript check
- `npm test` — Run unit tests (`vitest`)

## API Modules

- `/api/health` — Service & DB health check
- `/api/auth` — JWT login, current user profile, password change
- `/api/employees` — Paginated directory, extended fields, Excel bulk import
- `/api/medical` — Medical profiles, allergies, conditions, medications, emergency contacts
- `/api/cards` — 128-bit QR token issuance & Family Dependent ID cards
- `/api/public/emergency/:tokenOrCode` — Public QR emergency medical dossier lookup
- `/api/admin` — Staff login provisioning, role management, profile change approvals, hospital queue, edit grants
- `/api/audit-logs` — Admin & QR scan logs + direct 30-day/selective/full purge
- `/api/privacy` — DPDP Act 2023 consent toggles & personal JSON data export
- `/api/uploads` — Image upload via Cloudinary (or local `/uploads` fallback in dev)
