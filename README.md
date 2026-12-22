# Digital Banking & Wallet Management System

FastAPI backend foundation for a digital banking system. The current implementation includes JWT access and refresh tokens, bcrypt password hashing, customer registration, KYC-gated account requests, staff account approval and freezing, deposits, withdrawals, account transfers, immutable transaction snapshots, role checks, SQLAlchemy models, and Alembic migrations.

## Project structure

```text
app/
  config.py      Environment-based settings
  database.py    SQLAlchemy engine, base, and session dependency
  main.py        FastAPI app, API routes, authentication, and banking logic
  models.py      SQLAlchemy entities
  schemas.py     Pydantic request and response schemas
  seed_admin.py  Secure initial administrator setup
migrations/      Alembic migration environment and revisions
tests/           API workflow and accounting tests
docs/            ER diagram and Postman collection/environment
```

## Run locally

Requires Python 3.11+ and MySQL 8+. SQLite can be used for local development and tests.

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
Copy-Item .env.example .env
```

Set `DATABASE_URL` and a long, randomly generated `JWT_SECRET_KEY` in `.env`. The configured MySQL database must exist before applying migrations. Apply the schema and start the API:

```powershell
alembic upgrade head
py -m app.seed_admin admin@example.com 9876543210
uvicorn app.main:app --reload
```

The seed command prompts for the initial administrator password without echoing it. The first administrator can create staff and additional administrators through the staff administration API.

Interactive API documentation is available at `/docs`; health check is `/health`.

## Migrations and tests

```powershell
alembic revision --autogenerate -m "describe schema change"
alembic upgrade head
pytest
```

The initial migration creates tables from the SQLAlchemy metadata. Follow-up schema changes should be generated and reviewed as Alembic revisions.

## API outline

- `POST /api/v1/auth/register`, `/login`, `/refresh`
- `GET /api/v1/kyc/me`, `GET /api/v1/kyc/pending`, `POST /api/v1/kyc/review`
- `POST /api/v1/staff`, `GET /api/v1/staff`, `POST /api/v1/staff/{id}/deactivate` (admin only)
- `POST /api/v1/accounts` requests an account (verified KYC required)
- `GET /api/v1/accounts` lists only the customer's accounts for customer role
- `POST /api/v1/accounts/{id}/approve` and `/freeze` require staff or admin
- `POST /api/v1/transactions/accounts/{id}/deposit`
- `POST /api/v1/transactions/accounts/{id}/withdraw`
- `POST /api/v1/transactions/transfer`
- `GET /api/v1/transactions` paginates and supports date filtering

Registering a customer creates a pending KYC profile and wallet. A staff member must review the customer at `/api/v1/kyc/review` before account opening. KYC document storage and upload are not yet included.

## Security and accounting notes

Amounts use `Decimal` and `NUMERIC(14,2)`. Mutations use SQLAlchemy transactions and row locks (`SELECT FOR UPDATE`) on MySQL; all account locks are acquired in stable order to reduce deadlocks. Failed validations occur before any balance change. Each successful transaction stores before/after balances and a unique reference. Transactions have no update or delete API.

The current implementation does not yet include OTP delivery/revocation, daily aggregate limits, beneficiary verification/cooling periods, statement export, wallet transfers, admin reports, or KYC file storage. 