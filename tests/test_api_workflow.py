from decimal import Decimal
from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.config import settings
from app.main import app, passwords
from app.models import Account, AccountStatus, Customer, Role, User, Wallet


def test_customer_kyc_account_deposit_workflow(tmp_path, monkeypatch):
    original_upload_dir = settings.kyc_upload_dir
    settings.kyc_upload_dir = str(tmp_path)
    sent_codes = []
    monkeypatch.setattr("app.main.send_otp", lambda email, code, subject=None: sent_codes.append(code))
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    testing_sessions = sessionmaker(bind=engine, expire_on_commit=False)

    def override_get_db():
        with testing_sessions() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    with testing_sessions() as session:
        admin = User(
            email="admin@example.com",
            mobile="9876543211",
            password_hash=passwords.hash("Admin-password-123"),
            role=Role.ADMIN,
        )
        session.add(admin)
        session.commit()

    try:
        with TestClient(app) as client:
            registered = client.post(
                "/api/v1/auth/register",
                json={
                    "email": "customer@example.com",
                    "mobile": "9876543210",
                    "password": "Customer-password-123",
                    "full_name": "Test Customer",
                },
            )
            assert registered.status_code == 201
            customer = registered.json()

            admin_login = client.post(
                "/api/v1/auth/login",
                json={"email": "admin@example.com", "password": "Admin-password-123"},
            )
            assert admin_login.status_code == 200
            admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}
            customer_login = client.post(
                "/api/v1/auth/login",
                json={"email": "customer@example.com", "password": "Customer-password-123"},
            )
            assert customer_login.status_code == 200
            customer_headers = {"Authorization": f"Bearer {customer_login.json()['access_token']}"}

            with testing_sessions() as session:
                customer_record = session.scalar(select(Customer).where(Customer.user_id == UUID(customer["id"])))
                customer_id = str(customer_record.id)

            documents = [
                ("id_proof", "id.pdf", b"%PDF-1.4 id", "application/pdf"),
                ("address_proof", "address.jpg", b"\xff\xd8\xff\xe0proof", "image/jpeg"),
                ("photograph", "photo.png", b"\x89PNG\r\n\x1a\nphoto", "image/png"),
            ]
            for document_type, filename, contents, media_type in documents:
                uploaded = client.post(
                    f"/api/v1/kyc/documents/{document_type}",
                    headers=customer_headers,
                    files={"file": (filename, contents, media_type)},
                )
                assert uploaded.status_code == 201
            review = client.post(
                "/api/v1/kyc/review",
                headers=admin_headers,
                json={"customer_id": customer_id, "status": "verified", "remarks": "Documents checked"},
            )
            assert review.status_code == 200

            opened = client.post("/api/v1/accounts", headers=customer_headers, json={"account_type": "savings"})
            assert opened.status_code == 201
            account_id = opened.json()["id"]

            approved = client.post(f"/api/v1/accounts/{account_id}/approve", headers=admin_headers)
            assert approved.status_code == 200
            deposited = client.post(
                f"/api/v1/transactions/accounts/{account_id}/deposit",
                headers=customer_headers,
                json={"amount": "1500.00"},
            )
            assert deposited.status_code == 201
            assert deposited.json()["destination_balance_after"] == "1500.00"

            second_opened = client.post(
                "/api/v1/accounts",
                headers=customer_headers,
                json={"account_type": "savings"},
            )
            assert second_opened.status_code == 201
            second_account_id = second_opened.json()["id"]
            second_approved = client.post(
                f"/api/v1/accounts/{second_account_id}/approve",
                headers=admin_headers,
            )
            assert second_approved.status_code == 200
            moved = client.post(
                "/api/v1/transactions/transfer",
                headers=customer_headers,
                json={
                    "source_account_id": account_id,
                    "destination_account_id": second_account_id,
                    "amount": "500.00",
                },
            )
            assert moved.status_code == 201
            assert moved.json()["source_balance_after"] == "1000.00"
            assert moved.json()["destination_balance_after"] == "500.00"

            with testing_sessions() as session:
                recipient_user = User(
                    email="recipient@example.com",
                    mobile="9876543222",
                    password_hash=passwords.hash("Recipient-password-123"),
                    role=Role.CUSTOMER,
                )
                session.add(recipient_user)
                session.flush()
                recipient_customer = Customer(
                    user_id=recipient_user.id,
                    full_name="Recipient",
                    kyc_status="verified",
                )
                session.add(recipient_customer)
                session.flush()
                recipient_account = Account(
                    customer_id=recipient_customer.id,
                    account_number="123456789012",
                    account_type="savings",
                    balance=Decimal("1000.00"),
                    minimum_balance=Decimal("1000.00"),
                    status=AccountStatus.ACTIVE,
                )
                session.add_all([recipient_account, Wallet(customer_id=recipient_customer.id)])
                session.commit()
                recipient_account_id = recipient_account.id

            funded = client.post(
                f"/api/v1/transactions/accounts/{account_id}/deposit",
                headers=customer_headers,
                json={"amount": "20000.00"},
            )
            assert funded.status_code == 201
            beneficiary_response = client.post(
                "/api/v1/beneficiaries",
                headers=customer_headers,
                json={"account_number": "123456789012", "ifsc": "ABCD0123456"},
            )
            assert beneficiary_response.status_code == 201
            beneficiary_id = beneficiary_response.json()["id"]
            activated = client.post(
                f"/api/v1/beneficiaries/{beneficiary_id}/verify-otp",
                headers=customer_headers,
                json={"otp": sent_codes[-1]},
            )
            assert activated.status_code == 200
            with testing_sessions() as session:
                from app.models import Beneficiary

                beneficiary = session.get(Beneficiary, UUID(beneficiary_id))
                beneficiary.created_at = datetime.now(UTC) - timedelta(hours=25)
                session.commit()

            high_value_transfer = client.post(
                "/api/v1/transactions/transfer",
                headers=customer_headers,
                json={
                    "source_account_id": account_id,
                    "destination_account_id": str(recipient_account_id),
                    "amount": "11000.00",
                },
            )
            assert high_value_transfer.status_code == 202
            reference = high_value_transfer.json()["reference"]
            confirmed = client.post(
                f"/api/v1/transactions/{reference}/confirm",
                headers=customer_headers,
                json={"otp": sent_codes[-1]},
            )
            assert confirmed.status_code == 200

            wallet_funded = client.post(
                "/api/v1/wallet/deposit",
                headers=customer_headers,
                json={"account_id": account_id, "amount": "1000.00"},
            )
            assert wallet_funded.status_code == 201
            wallet_transfer = client.post(
                "/api/v1/wallet/transfer",
                headers=customer_headers,
                json={"recipient_mobile": "9876543222", "amount": "100.00"},
            )
            assert wallet_transfer.status_code == 201
            wallet_withdrawal = client.post(
                "/api/v1/wallet/withdraw",
                headers=customer_headers,
                json={"account_id": account_id, "amount": "50.00"},
            )
            assert wallet_withdrawal.status_code == 201

            rejected_withdrawal = client.post(
                f"/api/v1/transactions/accounts/{account_id}/withdraw",
                headers=customer_headers,
                json={"amount": "20000.00"},
            )
            assert rejected_withdrawal.status_code == 409
            with testing_sessions() as session:
                account = session.get(Account, UUID(account_id))
                second_account = session.get(Account, UUID(second_account_id))
                recipient_account = session.get(Account, recipient_account_id)
                assert account.balance == Decimal("9050.00")
                assert second_account.balance == Decimal("500.00")
                assert recipient_account.balance == Decimal("12000.00")
    finally:
        app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(engine)
        engine.dispose()
        settings.kyc_upload_dir = original_upload_dir
