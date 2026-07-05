# E-MedicVault — Post-Incident Remediation (SECR4483 Alternative Assessment)

Remediated source for MediChain Solutions Bhd's E-MedicVault HealthVault-API
supply-chain compromise case study. Fixes SQL injection, reflected XSS, a
byte/character boundary mismatch, an obsolete MD5 credential hash, and
ECB-mode encryption with a hardcoded key — see the accompanying report
(`MediChain_Audit_Report.docx`) for the full technical writeup.

## Setup

```bash
composer install
cp .env.example .env
php -r "echo base64_encode(random_bytes(32));"   # paste output into .env as VAULT_KEY_BASE64
```

To actually serve `search.php` / `auth.php` / `crypto_vault.php` over HTTP
you'll also need a local MySQL instance loaded from `schema.sql`, with the
`DB_*` values in `.env` pointing at a least-privilege reader account —
**not** root. Example grant for such an account:

```sql
CREATE USER 'app_reader'@'localhost' IDENTIFIED BY 'change_me';
GRANT SELECT ON medic_vault_db.patient_records TO 'app_reader'@'localhost';
GRANT SELECT ON medic_vault_db.staff_credentials TO 'app_reader'@'localhost';
FLUSH PRIVILEGES;
```

## Running the test suite

```bash
./vendor/bin/phpunit --testdox
```

**No database connection is required to run the tests.** `CryptoVaultTest`
uses a fixed local test key, and `AuthHashTest` exercises `AuthService.php`
directly (pure hashing/validation logic) rather than `auth.php` itself —
`auth.php` is a thin HTTP entrypoint that only touches the database inside
its POST-handling branch, so requiring it for tests would otherwise force
every test run to depend on a live MySQL instance. This suite exercises the
three required runtime states: an untampered encrypt/decrypt round-trip, a
tampered-ciphertext path that must throw `CryptoVaultException`, and
Argon2id credential hash integrity.

## File map

| File | Purpose |
|---|---|
| `search.php` | Remediated patient search endpoint (PDO + htmlspecialchars) |
| `auth.php` | Thin HTTP entrypoint for staff auth — wires `AuthService.php` to `$_POST`/`$pdo` |
| `AuthService.php` | Pure, DB-free auth logic: `validate_key_length()`, `hash_staff_key()` |
| `crypto_vault.php` | Remediated AES-256-GCM AEAD vault |
| `db_config.php` | Least-privilege PDO connection factory |
| `env_loader.php` | Minimal `.env` parser |
| `schema.sql` | Database schema + seed data (from the case study brief; unmodified) |
| `tests/CryptoVaultTest.php` | AEAD round-trip / tamper / malformed-frame tests |
| `tests/AuthHashTest.php` | Argon2id hash integrity + mb_strlen boundary tests |
| `.env.example` | Documents required env vars (safe to commit) |
| `.env` | **Never committed** — real secrets, local/server only |
| `.gitignore` | Excludes `.env` from version control |
| `composer.json` | Declares PHPUnit as a dev dependency |
| `phpunit.xml` | Test-runner configuration |

## Security note

`.env` must never be pushed to this repository. If you accidentally commit
it, rotate `VAULT_KEY_BASE64` and your database credentials immediately and
purge it from Git history (`git filter-repo` or BFG Repo-Cleaner), not just
delete-and-recommit.
