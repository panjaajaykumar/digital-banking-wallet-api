from decimal import Decimal

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.database import Base
from app.main import record_transaction
from app.models import Account, AccountStatus, Customer, Role, Transaction, TxnType, User


def test_transfer_record_contains_balances_before_and_after():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False) as db:
        user = User(email="test@example.com", mobile="1111111111", password_hash="x", role=Role.CUSTOMER)
        db.add(user)
        db.flush()
        customer = Customer(user_id=user.id, full_name="Test Customer", kyc_status="verified")
        db.add(customer)
        db.flush()
        source = Account(
            customer_id=customer.id,
            account_number="1000000001",
            account_type="savings",
            balance=Decimal("5000.00"),
            minimum_balance=Decimal("1000.00"),
            status=AccountStatus.ACTIVE,
        )
        destination = Account(
            customer_id=customer.id,
            account_number="1000000002",
            account_type="savings",
            balance=Decimal("1000.00"),
            minimum_balance=Decimal("1000.00"),
            status=AccountStatus.ACTIVE,
        )
        db.add_all([source, destination])
        db.flush()
        txn = record_transaction(db, TxnType.TRANSFER, Decimal("125.50"), source, destination)
        db.commit()
        assert source.balance == Decimal("4874.50")
        assert destination.balance == Decimal("1125.50")
        assert txn.source_balance_before == Decimal("5000.00")
        assert txn.destination_balance_after == Decimal("1125.50")
        assert db.query(Transaction).count() == 1
