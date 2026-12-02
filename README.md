# ExitCode 1 — Vibe-Coded App Lockdown (`vibe_check.py`)

Zero-dependency self-audit script to catch leaked database tables, overly permissive `USING (true)` policies, and `service_role` / `sb_secret_` keys bundled into frontend JavaScript before you ship.

> **Ethical Notice:** Run `vibe_check.py` **only** on your own repositories and your own staging endpoints. Never probe or scan third-party websites you do not own.

## What It Catches
1. **Exposed Admin Keys in Frontend JS:** Flags `sb_secret_` / `service_role` tokens inside `dist/`, `build/`, `.next/`, or client `.js` files.
2. **Tables Missing RLS:** Flags any `CREATE TABLE` in `.sql` migrations that lacks `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`.
3. **Fake Security (`USING (true)`):** Flags permissive RLS rules generated to silence permission errors.
4. **Logged-Out Endpoint Test:** Optional `--url` + `--anon-key` check verifies your own endpoint rejects anonymous reads with `401`/`403`.

## Quick Start
```bash
python vibe_check.py /path/to/your-app
```

Test your own staging endpoint while logged out:
```bash
python vibe_check.py . --url "http://127.0.0.1:8000/rest/v1/profiles?select=*" --anon-key "YOUR_ANON_KEY"
```

## Fix Your Tables
Copy the policies in [`rls_hardening.sql`](./rls_hardening.sql) into your Supabase SQL editor to enforce `auth.uid() = user_id` on every user table.

## License
MIT
