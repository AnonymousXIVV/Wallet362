# Chain-IQ Backend (PHP + SQLite)

PHP 8.4 front-controller backend. See `../ARCHITECTURE.md` for the full design.

## Layout

```
api/
├── public/index.php       ← single entry point, dispatches all /api/* requests
├── src/
│   ├── Bootstrap.php      ← paths, error handler, JSON helpers, autoloader
│   ├── Db.php             ← PDO singleton (SQLite, FK on, WAL)
│   ├── Migrate.php        ← filesystem-driven migration runner
│   └── Routes/
│       └── health.php     ← GET /api/health
├── migrations/
│   └── 0001_init.sql      ← creates the 10 core tables
└── migrate.php            ← CLI: apply pending migrations
```

The SQLite file lives at `../storage/app.db` (outside `api/public/`, so it can never be downloaded).

## Run locally

```bash
php api/migrate.php                        # apply migrations
php -S 0.0.0.0:8000 -t api/public          # start the dev server
curl -s http://localhost:8000/api/health   # smoke test
```

## Adding a new migration

Create `api/migrations/NNNN_short_name.sql` (numeric prefix > current). Inside, do whatever DDL you need and end with:

```sql
INSERT INTO schema_migrations (version, applied_at)
VALUES (NNNN, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
```

Then `php api/migrate.php` applies it inside one transaction.
