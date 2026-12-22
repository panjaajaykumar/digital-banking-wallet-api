import secrets
import smtplib
import csv
from contextvars import ContextVar
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from email.message import EmailMessage
from io import StringIO
import logging
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import settings
from app.database import get_db
from app.models import (
    Account,
    AccountStatus,
    AuditLog,
    Beneficiary,
    Customer,
    DailyLimitUsage,
    KycDocument,
    Notification,
    OtpVerification,
    RevokedToken,
    Role,
    Transaction,
    TransactionLimit,
    TxnStatus,
    TxnType,
    User,
    Wallet,
)
from app.schemas import (
    AccountRequest,
    AccountWalletRequest,
    AccountView,
    AmountRequest,
    BeneficiaryCreate,
    BeneficiaryView,
    ChangePasswordRequest,
    KycReview,
    LoginRequest,
    LimitsUpdate,
    OtpRequest,
    PasswordResetConfirm,
    PasswordResetRequest,
    ProfileUpdate,
    ProfileView,
    ReversalRequest,
    RefreshRequest,
    RegisterRequest,
    StaffCreateRequest,
    StaffUpdateRequest,
    TokenResponse,
    TransactionView,
    TransferRequest,
    UserView,
    WalletTransferRequest,
    WalletView,
)

app = FastAPI(
    title="Digital Banking & Wallet API",
    version="0.1.0",
    description="Customer onboarding, KYC, accounts, and secure transaction APIs.",
)
bearer = HTTPBearer(auto_error=False)
passwords = CryptContext(schemes=["bcrypt"], deprecated="auto")
request_ip = ContextVar("request_ip", default=None)


@app.exception_handler(StarletteHTTPException)
async def http_error_handler(_: Request, exc: StarletteHTTPException):
    message = exc.detail if isinstance(exc.detail, str) else "Request failed"
    return JSONResponse(status_code=exc.status_code, content={"error": {"code": exc.status_code, "message": message}})


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_: Request, exc: RequestValidationError):
    errors = [
        {"field": ".".join(str(part) for part in issue["loc"]), "message": issue["msg"]}
        for issue in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"error": {"code": 422, "message": "Validation failed", "fields": errors}})


@app.middleware("http")
async def capture_request_ip(request: Request, call_next):
    token = request_ip.set(request.client.host if request.client else None)
    try:
        return await call_next(request)
    finally:
        request_ip.reset(token)


def fail(status_code: int, message: str):
    raise HTTPException(status_code=status_code, detail=message)


def issue_token(user: User, token_type: str = "access") -> str:
    lifetime = (
        timedelta(minutes=settings.access_token_minutes)
        if token_type == "access"
        else timedelta(days=settings.refresh_token_days)
    )
    payload = {
        "sub": str(user.id),
        "type": token_type,
        "jti": str(UUID(int=secrets.randbits(128))),
        "ver": user.token_version,
        "exp": datetime.now(UTC) + lifetime,
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def token_claims(token: str, token_type: str = "access") -> dict:
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
        if payload.get("type") != token_type:
            fail(401, "Invalid or expired authentication token")
        return payload
    except (JWTError, KeyError, ValueError) as exc:
        raise HTTPException(401, "Invalid or expired authentication token") from exc


def read_token(token: str, token_type: str = "access") -> UUID:
    return UUID(token_claims(token, token_type)["sub"])


def current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        fail(401, "Authentication required")
    claims = token_claims(credentials.credentials)
    if db.get(RevokedToken, claims.get("jti", "")) is not None:
        fail(401, "Invalid or expired authentication token")
    user = db.get(User, UUID(claims["sub"]))
    if user is None or not user.is_active or claims.get("ver", 0) != user.token_version:
        fail(401, "User not found or inactive")
    return user


def allow(*roles: Role):
    def dependency(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            fail(403, "You do not have permission to perform this action")
        return user

    return dependency


def get_customer(db: Session, user: User) -> Customer:
    customer = db.scalar(select(Customer).where(Customer.user_id == user.id))
    if customer is None:
        fail(404, "Customer profile not found")
    return customer


def make_customer(db: Session, payload: RegisterRequest) -> tuple[User, Customer]:
    user = User(
        email=payload.email.lower(),
        mobile=payload.mobile,
        password_hash=passwords.hash(payload.password),
        role=Role.CUSTOMER,
    )
    db.add(user)
    db.flush()
    customer = Customer(user_id=user.id, full_name=payload.full_name)
    db.add(customer)
    db.flush()
    db.add(Wallet(customer_id=customer.id))
    return user, customer


def open_customer_account(db: Session, customer: Customer, account_type: str) -> Account:
    if customer.kyc_status != "verified":
        fail(403, "KYC verification is required")
    minimum = Decimal("1000.00") if account_type == "savings" else Decimal("5000.00")
    account = Account(
        customer_id=customer.id,
        account_number=f"{secrets.randbelow(10**10):010d}",
        account_type=account_type,
        minimum_balance=minimum,
    )
    db.add(account)
    db.flush()
    return account


def lock_active_account(db: Session, account_id: UUID) -> Account:
    account = db.scalar(select(Account).where(Account.id == account_id).with_for_update())
    if account is None:
        fail(404, "Account not found")
    if account.status != AccountStatus.ACTIVE:
        fail(409, "Account is not active")
    customer = db.get(Customer, account.customer_id)
    if customer is None or customer.kyc_status != "verified":
        fail(403, "KYC verification is required")
    return account


def ensure_account_access(db: Session, user: User, account_id: UUID) -> Account:
    account = db.get(Account, account_id)
    if account is None:
        fail(404, "Account not found")
    if user.role == Role.CUSTOMER and account.customer_id != get_customer(db, user).id:
        fail(403, "Account access denied")
    return account


def record_transaction(
    db: Session,
    txn_type: TxnType,
    amount: Decimal,
    source: Account | None,
    destination: Account | None,
) -> Transaction:
    txn = Transaction(
        txn_type=txn_type,
        status=TxnStatus.SUCCESS,
        amount=amount,
        source_account_id=source.id if source else None,
        destination_account_id=destination.id if destination else None,
        source_balance_before=source.balance if source else None,
        destination_balance_before=destination.balance if destination else None,
    )
    if source is not None:
        source.balance -= amount
        txn.source_balance_after = source.balance
    if destination is not None:
        destination.balance += amount
        txn.destination_balance_after = destination.balance
    db.add(txn)
    db.flush()
    return txn


def record_audit(
    db: Session,
    action: str,
    entity_type: str,
    entity_id: str,
    actor: User | None = None,
    details: str | None = None,
    old_value: str | None = None,
    new_value: str | None = None,
):
    db.add(
        AuditLog(
            actor_user_id=actor.id if actor else None,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            details=details,
            ip_address=request_ip.get(),
            old_value=old_value,
            new_value=new_value,
        )
    )


def send_otp(email: str, code: str, subject: str = "Digital Banking verification code"):
    if not all((settings.otp_smtp_host, settings.otp_from_email)):
        fail(503, "Email OTP delivery is not configured")
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings.otp_from_email
    message["To"] = email
    message.set_content(f"Your verification code is {code}. It expires in 5 minutes.")
    with smtplib.SMTP(settings.otp_smtp_host, settings.otp_smtp_port, timeout=10) as client:
        client.starttls()
        if settings.otp_smtp_username:
            client.login(settings.otp_smtp_username, settings.otp_smtp_password or "")
        client.send_message(message)


def create_otp(db: Session, user: User, purpose: str, entity_id: str | None = None) -> OtpVerification:
    code = f"{secrets.randbelow(1_000_000):06d}"
    verification = OtpVerification(
        user_id=user.id,
        purpose=purpose,
        entity_id=entity_id,
        code_hash=passwords.hash(code),
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    db.add(verification)
    db.flush()
    send_otp(user.email, code)
    return verification


def check_otp(db: Session, user: User, purpose: str, code: str, entity_id: str | None = None) -> OtpVerification:
    query = select(OtpVerification).where(
        OtpVerification.user_id == user.id,
        OtpVerification.purpose == purpose,
        OtpVerification.verified_at.is_(None),
    )
    if entity_id is not None:
        query = query.where(OtpVerification.entity_id == entity_id)
    otp = db.scalar(query.order_by(OtpVerification.created_at.desc()).with_for_update())
    if otp is None:
        fail(400, "No active OTP was found")
    expires_at = otp.expires_at.replace(tzinfo=UTC) if otp.expires_at.tzinfo is None else otp.expires_at
    if expires_at <= datetime.now(UTC):
        otp.attempts = 3
        if purpose == "transfer_confirmation" and entity_id:
            transaction = db.get(Transaction, UUID(entity_id))
            if transaction and transaction.status == TxnStatus.INITIATED:
                transaction.status = TxnStatus.FAILED
        db.commit()
        fail(400, "OTP has expired")
    if otp.attempts >= 3:
        fail(429, "OTP attempt limit exceeded")
    if not passwords.verify(code, otp.code_hash):
        otp.attempts += 1
        if otp.attempts >= 3 and purpose == "transfer_confirmation" and entity_id:
            transaction = db.get(Transaction, UUID(entity_id))
            if transaction and transaction.status == TxnStatus.INITIATED:
                transaction.status = TxnStatus.FAILED
        db.commit()
        fail(400, "Invalid OTP")
    otp.verified_at = datetime.now(UTC)
    return otp


def notify(db: Session, user_id: UUID, event_type: str, message: str):
    db.add(Notification(user_id=user_id, event_type=event_type, message=message))


def get_limits(db: Session) -> TransactionLimit:
    limits = db.scalar(select(TransactionLimit).where(TransactionLimit.id == 1).with_for_update())
    if limits is None:
        limits = TransactionLimit(id=1)
        db.add(limits)
        db.flush()
    return limits


def check_daily_limit(db: Session, account_id: UUID, amount: Decimal, limits: TransactionLimit):
    today = datetime.now(UTC).date()
    usage = db.scalar(
        select(DailyLimitUsage)
        .where(DailyLimitUsage.account_id == account_id, DailyLimitUsage.usage_date == today)
        .with_for_update()
    )
    if usage is None:
        usage = DailyLimitUsage(account_id=account_id, usage_date=today, amount=Decimal("0.00"))
        db.add(usage)
        db.flush()
    if usage.amount + amount > limits.daily_transfer:
        fail(409, "Daily transfer limit exceeded")
    usage.amount += amount


def get_wallet(db: Session, user: User, lock: bool = False) -> Wallet:
    customer = get_customer(db, user)
    query = select(Wallet).where(Wallet.customer_id == customer.id)
    if lock:
        query = query.with_for_update()
    wallet = db.scalar(query)
    if wallet is None:
        wallet = Wallet(customer_id=customer.id)
        db.add(wallet)
        db.flush()
    return wallet


def check_kyc(db: Session, user_id: UUID):
    customer = db.scalar(select(Customer).where(Customer.user_id == user_id))
    if customer is None or customer.kyc_status != "verified":
        fail(403, "KYC verification is required")
    return customer


def apply_account_transfer(db: Session, txn: Transaction, limits: TransactionLimit, actor: User):
    db.add(txn)
    locked = [
        lock_active_account(db, account_id)
        for account_id in sorted((txn.source_account_id, txn.destination_account_id), key=str)
    ]
    accounts = {account.id: account for account in locked}
    source = accounts[txn.source_account_id]
    destination = accounts[txn.destination_account_id]
    customer = check_kyc(db, actor.id)
    if source.customer_id != customer.id:
        fail(403, "Source account access denied")
    if destination.customer_id != source.customer_id:
        beneficiary = db.scalar(select(Beneficiary).where(
            Beneficiary.customer_id == customer.id,
            Beneficiary.beneficiary_account_id == destination.id,
            Beneficiary.active.is_(True),
        ))
        if beneficiary is None:
            fail(403, "Transfers to other customers require an active beneficiary")
        added_at = beneficiary.created_at.replace(tzinfo=UTC) if beneficiary.created_at.tzinfo is None else beneficiary.created_at
        if datetime.now(UTC) - added_at < timedelta(hours=24) and txn.amount > limits.beneficiary_cooling_limit:
            fail(409, "Beneficiary cooling-period transfer limit exceeded")
    fee = limits.transfer_fee
    if source.balance - txn.amount - fee < source.minimum_balance:
        fail(409, "Insufficient balance or minimum balance would be breached")
    check_daily_limit(db, source.id, txn.amount + fee, limits)
    txn.status = TxnStatus.SUCCESS
    txn.fee = fee
    txn.source_balance_before = source.balance
    txn.destination_balance_before = destination.balance
    source.balance -= txn.amount + fee
    destination.balance += txn.amount
    txn.source_balance_after = source.balance
    txn.destination_balance_after = destination.balance
    notify(db, customer.user_id, "transfer", f"Transfer {txn.reference} completed.")
    recipient = db.get(Customer, destination.customer_id)
    if recipient:
        notify(db, recipient.user_id, "transfer", f"A transfer was credited to account {destination.account_number}.")
    record_audit(db, "transaction.transfer", "transaction", str(txn.id), actor)


def record_wallet_transaction(
    db: Session,
    txn_type: TxnType,
    amount: Decimal,
    source_wallet: Wallet | None = None,
    destination_wallet: Wallet | None = None,
    source_account: Account | None = None,
    destination_account: Account | None = None,
) -> Transaction:
    source_balance = source_wallet.balance if source_wallet else source_account.balance if source_account else None
    destination_balance = (
        destination_wallet.balance if destination_wallet else destination_account.balance if destination_account else None
    )
    txn = Transaction(
        txn_type=txn_type,
        status=TxnStatus.SUCCESS,
        amount=amount,
        source_account_id=source_account.id if source_account else None,
        destination_account_id=destination_account.id if destination_account else None,
        source_wallet_id=source_wallet.id if source_wallet else None,
        destination_wallet_id=destination_wallet.id if destination_wallet else None,
        source_balance_before=source_balance,
        destination_balance_before=destination_balance,
    )
    if source_wallet:
        source_wallet.balance -= amount
        txn.source_balance_after = source_wallet.balance
    elif source_account:
        source_account.balance -= amount
        txn.source_balance_after = source_account.balance
    if destination_wallet:
        destination_wallet.balance += amount
        txn.destination_balance_after = destination_wallet.balance
    elif destination_account:
        destination_account.balance += amount
        txn.destination_balance_after = destination_account.balance
    db.add(txn)
    db.flush()
    return txn


def apply_wallet_transfer(db: Session, txn: Transaction, actor: User):
    db.add(txn)
    wallets = [
        db.scalar(select(Wallet).where(Wallet.id == wallet_id).with_for_update())
        for wallet_id in sorted((txn.source_wallet_id, txn.destination_wallet_id), key=str)
    ]
    wallets_by_id = {wallet.id: wallet for wallet in wallets if wallet is not None}
    source = wallets_by_id.get(txn.source_wallet_id)
    destination = wallets_by_id.get(txn.destination_wallet_id)
    if source is None or destination is None:
        fail(404, "Wallet not found")
    source_customer = db.get(Customer, source.customer_id)
    destination_customer = db.get(Customer, destination.customer_id)
    if source_customer is None or source_customer.user_id != actor.id:
        fail(403, "Wallet access denied")
    if source_customer.kyc_status != "verified" or destination_customer is None or destination_customer.kyc_status != "verified":
        fail(403, "Both customers must have verified KYC")
    limits = get_limits(db)
    if txn.amount > limits.per_transaction:
        fail(409, "Per-transaction limit exceeded")
    if source.balance < txn.amount:
        fail(409, "Insufficient wallet balance")
    if destination.balance + txn.amount > Decimal(settings.max_wallet_balance):
        fail(409, "Recipient wallet balance limit exceeded")
    txn.status = TxnStatus.SUCCESS
    txn.source_balance_before = source.balance
    txn.destination_balance_before = destination.balance
    source.balance -= txn.amount
    destination.balance += txn.amount
    txn.source_balance_after = source.balance
    txn.destination_balance_after = destination.balance
    notify(db, source_customer.user_id, "wallet_transfer", f"Wallet transfer {txn.reference} completed.")
    notify(db, destination_customer.user_id, "wallet_transfer", f"Wallet received transfer {txn.reference}.")
    record_audit(db, "wallet.transfer", "transaction", str(txn.id), actor)


def check_age(dob: date):
    today = datetime.now(UTC).date()
    years = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
    if years < 18:
        fail(422, "Customer must be at least 18 years old")


def revoke_token(db: Session, token: str, token_type: str):
    claims = token_claims(token, token_type)
    token_expiry = datetime.fromtimestamp(claims["exp"], UTC)
    db.merge(RevokedToken(jti=claims["jti"], expires_at=token_expiry))


@app.get("/health", tags=["System"])
def health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "connected"}


@app.post("/auth/register", response_model=UserView, status_code=201, tags=["Authentication"])
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    try:
        user, _ = make_customer(db, payload)
        record_audit(db, "auth.register", "user", str(user.id), user)
        db.commit()
        return UserView(id=user.id, email=user.email, mobile=user.mobile, role=user.role.value)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Email or mobile number is already registered") from exc


@app.post("/auth/login", response_model=TokenResponse, tags=["Authentication"])
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == payload.email.lower()))
    now = datetime.now(UTC)
    if user is None:
        fail(401, "Invalid email or password")
    if user.locked_until and user.locked_until.replace(tzinfo=UTC) > now:
        fail(423, "Account temporarily locked")
    if not passwords.verify(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= 5:
            user.locked_until = now + timedelta(minutes=15)
            user.failed_login_attempts = 0
        db.commit()
        fail(401, "Invalid email or password")
    user.failed_login_attempts = 0
    user.locked_until = None
    notify(db, user.id, "login", "A login was successful for your account.")
    record_audit(db, "auth.login", "user", str(user.id), user)
    db.commit()
    return TokenResponse(access_token=issue_token(user), refresh_token=issue_token(user, "refresh"))


@app.post("/auth/refresh", response_model=TokenResponse, tags=["Authentication"])
def refresh(payload: RefreshRequest, db: Session = Depends(get_db)):
    claims = token_claims(payload.refresh_token, "refresh")
    if db.get(RevokedToken, claims.get("jti", "")) is not None:
        fail(401, "Invalid or expired refresh token")
    user = db.get(User, UUID(claims["sub"]))
    if user is None or not user.is_active or claims.get("ver", 0) != user.token_version:
        fail(401, "User not found or inactive")
    revoke_token(db, payload.refresh_token, "refresh")
    db.commit()
    return TokenResponse(access_token=issue_token(user), refresh_token=issue_token(user, "refresh"))


@app.get("/auth/me", response_model=UserView, tags=["Authentication"])
def me(user: User = Depends(current_user)):
    return UserView(id=user.id, email=user.email, mobile=user.mobile, role=user.role.value)


@app.post("/auth/logout", tags=["Authentication"])
def logout(
    payload: RefreshRequest,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    if credentials is None:
        fail(401, "Authentication required")
    revoke_token(db, credentials.credentials, "access")
    revoke_token(db, payload.refresh_token, "refresh")
    record_audit(db, "auth.logout", "user", str(user.id), user)
    db.commit()
    return {"message": "Logged out"}


@app.post("/auth/change-password", tags=["Authentication"])
def change_password(
    payload: ChangePasswordRequest,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    if not passwords.verify(payload.current_password, user.password_hash):
        fail(400, "Current password is incorrect")
    user.password_hash = passwords.hash(payload.new_password)
    user.token_version += 1
    record_audit(db, "auth.password_changed", "user", str(user.id), user)
    db.commit()
    return {"message": "Password changed"}


@app.post("/auth/forgot-password", status_code=202, tags=["Authentication"])
def forgot_password(payload: PasswordResetRequest, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == payload.email.lower()))
    if user is not None:
        create_otp(db, user, "password_reset")
        db.commit()
    return {"message": "If the account exists, a verification code was sent"}


@app.post("/auth/reset-password", tags=["Authentication"])
def reset_password(payload: PasswordResetConfirm, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == payload.email.lower()))
    if user is None:
        fail(400, "Invalid verification details")
    check_otp(db, user, "password_reset", payload.otp)
    user.password_hash = passwords.hash(payload.new_password)
    user.token_version += 1
    record_audit(db, "auth.password_reset", "user", str(user.id), user)
    db.commit()
    return {"message": "Password reset"}


@app.get("/customers/me", response_model=ProfileView, tags=["Customer Profile"])
def get_profile(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return get_customer(db, user)


@app.put("/customers/me", response_model=ProfileView, tags=["Customer Profile"])
def update_profile(payload: ProfileUpdate, user: User = Depends(current_user), db: Session = Depends(get_db)):
    customer = get_customer(db, user)
    check_age(payload.date_of_birth)
    old_values = f"name={customer.full_name};pan={customer.pan};aadhaar={customer.aadhaar_number}"
    for field, value in payload.model_dump().items():
        setattr(customer, field, value)
    customer.kyc_status = "pending"
    for document in db.scalars(select(KycDocument).where(KycDocument.customer_id == customer.id)):
        document.status = "pending"
    record_audit(
        db,
        "customer.profile_updated",
        "customer",
        str(customer.id),
        user,
        old_value=old_values,
        new_value=f"name={customer.full_name};pan={customer.pan};aadhaar={customer.aadhaar_number}",
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "PAN or Aadhaar number is already registered") from exc
    return customer


@app.post("/kyc/documents/{document_type}", status_code=201, tags=["KYC"])
def upload_kyc_document(
    document_type: str,
    file: UploadFile = File(...),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    if document_type not in {"id_proof", "address_proof", "photograph"}:
        fail(422, "Document type must be id_proof, address_proof, or photograph")
    customer = get_customer(db, user)
    if customer.kyc_status == "verified":
        fail(409, "Verified KYC documents cannot be replaced")
    suffix = Path(file.filename or "").suffix.lower()
    allowed = {".pdf": "application/pdf", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png"}
    if suffix not in allowed or file.content_type != allowed[suffix]:
        fail(422, "Only PDF, JPG, and PNG documents are accepted")
    data = file.file.read(2 * 1024 * 1024 + 1)
    if not data or len(data) > 2 * 1024 * 1024:
        fail(413, "KYC documents must be 2 MB or smaller")
    signatures = {
        ".pdf": data.startswith(b"%PDF-"),
        ".jpg": data.startswith(b"\xff\xd8\xff"),
        ".jpeg": data.startswith(b"\xff\xd8\xff"),
        ".png": data.startswith(b"\x89PNG\r\n\x1a\n"),
    }
    if not signatures[suffix]:
        fail(422, "Document file content does not match its file type")
    upload_dir = Path(settings.kyc_upload_dir).resolve()
    upload_dir.mkdir(parents=True, exist_ok=True)
    stored_name = f"{customer.id}_{uuid4().hex}{suffix}"
    stored_path = upload_dir / stored_name
    stored_path.write_bytes(data)
    document = KycDocument(
        customer_id=customer.id,
        document_type=document_type,
        file_path=str(stored_path),
        status="pending",
    )
    customer.kyc_status = "under_review"
    db.add(document)
    record_audit(db, "kyc.document_uploaded", "kyc_document", str(document.id), user)
    db.commit()
    return {"id": str(document.id), "document_type": document.document_type, "status": document.status}


@app.get("/kyc/me", tags=["KYC"])
def my_kyc(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return {"status": get_customer(db, user).kyc_status}


@app.get("/kyc/pending", tags=["KYC"])
def pending_kyc(_: User = Depends(allow(Role.STAFF, Role.ADMIN)), db: Session = Depends(get_db)):
    customers = db.scalars(select(Customer).where(Customer.kyc_status.in_(["pending", "under_review"])))
    return [{"customer_id": str(item.id), "full_name": item.full_name, "status": item.kyc_status} for item in customers]


@app.get("/kyc/{customer_id}/documents", tags=["KYC"])
def get_kyc_documents(
    customer_id: UUID,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    customer = db.get(Customer, customer_id)
    if customer is None:
        fail(404, "Customer not found")
    if user.role == Role.CUSTOMER and customer.user_id != user.id:
        fail(403, "Customer data access denied")
    documents = db.scalars(select(KycDocument).where(KycDocument.customer_id == customer_id))
    return [
        {"id": str(doc.id), "document_type": doc.document_type, "status": doc.status, "remarks": doc.remarks}
        for doc in documents
    ]


@app.get("/kyc/documents/{document_id}/download", tags=["KYC"])
def download_kyc_document(
    document_id: UUID,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    document = db.get(KycDocument, document_id)
    if document is None:
        fail(404, "KYC document not found")
    customer = db.get(Customer, document.customer_id)
    if customer is None:
        fail(404, "Customer not found")
    if user.role == Role.CUSTOMER and customer.user_id != user.id:
        fail(403, "Customer data access denied")
    path = Path(document.file_path)
    if not path.is_file():
        fail(404, "KYC document file not found")
    return FileResponse(path, filename=path.name)


@app.post("/kyc/review", tags=["KYC"])
def review_kyc(payload: KycReview, reviewer: User = Depends(allow(Role.STAFF, Role.ADMIN)), db: Session = Depends(get_db)):
    customer = db.get(Customer, payload.customer_id)
    if customer is None:
        fail(404, "Customer not found")
    if customer.kyc_status == "verified":
        fail(409, "Verified KYC cannot be changed")
    documents = list(db.scalars(select(KycDocument).where(
        KycDocument.customer_id == customer.id,
        KycDocument.status == "pending",
    )))
    if payload.status == "verified":
        required_documents = {"id_proof", "address_proof", "photograph"}
        if not required_documents.issubset({doc.document_type for doc in documents}):
            fail(409, "All required KYC documents must be submitted before verification")
    previous = customer.kyc_status
    customer.kyc_status = payload.status
    for document in documents:
        document.status = payload.status
        document.remarks = payload.remarks
    notify(db, customer.user_id, "kyc_status", f"Your KYC status is {payload.status}.")
    record_audit(
        db,
        f"kyc.{payload.status}",
        "customer",
        str(customer.id),
        reviewer,
        payload.remarks,
        previous,
        payload.status,
    )
    db.commit()
    return {"customer_id": str(customer.id), "status": customer.kyc_status}


@app.post("/staff", response_model=UserView, status_code=201, tags=["Staff Administration"])
def create_staff(payload: StaffCreateRequest, admin: User = Depends(allow(Role.ADMIN)), db: Session = Depends(get_db)):
    user = User(
        email=payload.email.lower(),
        mobile=payload.mobile,
        password_hash=passwords.hash(payload.password),
        role=Role(payload.role),
    )
    db.add(user)
    try:
        db.flush()
        record_audit(db, "staff.created", "user", str(user.id), admin)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Email or mobile number is already registered") from exc
    return UserView(id=user.id, email=user.email, mobile=user.mobile, role=user.role.value)


@app.get("/staff", response_model=list[UserView], tags=["Staff Administration"])
def list_staff(_: User = Depends(allow(Role.ADMIN)), db: Session = Depends(get_db)):
    users = db.scalars(select(User).where(User.role.in_([Role.ADMIN, Role.STAFF])))
    return [UserView(id=item.id, email=item.email, mobile=item.mobile, role=item.role.value) for item in users]


@app.post("/staff/{user_id}/deactivate", response_model=UserView, tags=["Staff Administration"])
def deactivate_staff(user_id: UUID, admin: User = Depends(allow(Role.ADMIN)), db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if user is None or user.role not in (Role.ADMIN, Role.STAFF):
        fail(404, "Staff user not found")
    if user.id == admin.id:
        fail(409, "You cannot deactivate your own account")
    user.is_active = False
    record_audit(db, "staff.deactivated", "user", str(user.id), admin)
    db.commit()
    return UserView(id=user.id, email=user.email, mobile=user.mobile, role=user.role.value)


@app.put("/staff/{user_id}", response_model=UserView, tags=["Staff Administration"])
def update_staff(
    user_id: UUID,
    payload: StaffUpdateRequest,
    admin: User = Depends(allow(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)
    if user is None or user.role not in (Role.ADMIN, Role.STAFF):
        fail(404, "Staff user not found")
    previous = f"{user.email};{user.mobile};{user.role.value}"
    user.email = payload.email.lower()
    user.mobile = payload.mobile
    user.role = Role(payload.role)
    try:
        record_audit(
            db,
            "staff.updated",
            "user",
            str(user.id),
            admin,
            old_value=previous,
            new_value=f"{user.email};{user.mobile};{user.role.value}",
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Email or mobile number is already registered") from exc
    return UserView(id=user.id, email=user.email, mobile=user.mobile, role=user.role.value)


@app.post("/accounts", response_model=AccountView, status_code=201, tags=["Accounts"])
def request_account(payload: AccountRequest, user: User = Depends(current_user), db: Session = Depends(get_db)):
    customer = get_customer(db, user)
    account = open_customer_account(db, customer, payload.account_type)
    record_audit(db, "account.open_requested", "account", str(account.id), user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Account number conflict; please retry") from exc
    return account


@app.get("/accounts", response_model=list[AccountView], tags=["Accounts"])
def list_accounts(user: User = Depends(current_user), db: Session = Depends(get_db)):
    query = select(Account)
    if user.role == Role.CUSTOMER:
        query = query.where(Account.customer_id == get_customer(db, user).id)
    return list(db.scalars(query))


@app.post("/accounts/{account_id}/approve", response_model=AccountView, tags=["Accounts"])
def approve_account(account_id: UUID, _: User = Depends(allow(Role.STAFF, Role.ADMIN)), db: Session = Depends(get_db)):
    account = db.get(Account, account_id)
    if account is None:
        fail(404, "Account not found")
    if account.status != AccountStatus.PENDING:
        fail(409, "Account is not pending approval")
    previous = account.status.value
    account.status = AccountStatus.ACTIVE
    record_audit(db, "account.approved", "account", str(account.id), _, old_value=previous, new_value="active")
    customer = db.get(Customer, account.customer_id)
    if customer:
        notify(db, customer.user_id, "account_status", "Your bank account is now active.")
    db.commit()
    return account


@app.post("/accounts/{account_id}/freeze", response_model=AccountView, tags=["Accounts"])
def freeze_account(account_id: UUID, actor: User = Depends(allow(Role.STAFF, Role.ADMIN)), db: Session = Depends(get_db)):
    account = db.get(Account, account_id)
    if account is None:
        fail(404, "Account not found")
    if account.status != AccountStatus.ACTIVE:
        fail(409, "Only active accounts can be frozen")
    account.status = AccountStatus.FROZEN
    record_audit(db, "account.frozen", "account", str(account.id), actor, old_value="active", new_value="frozen")
    customer = db.get(Customer, account.customer_id)
    if customer:
        notify(db, customer.user_id, "account_status", "Your bank account was frozen.")
    db.commit()
    return account


@app.post("/accounts/{account_id}/unfreeze", response_model=AccountView, tags=["Accounts"])
def unfreeze_account(account_id: UUID, actor: User = Depends(allow(Role.STAFF, Role.ADMIN)), db: Session = Depends(get_db)):
    account = db.get(Account, account_id)
    if account is None:
        fail(404, "Account not found")
    if account.status != AccountStatus.FROZEN:
        fail(409, "Only frozen accounts can be unfrozen")
    account.status = AccountStatus.ACTIVE
    record_audit(db, "account.unfrozen", "account", str(account.id), actor, old_value="frozen", new_value="active")
    customer = db.get(Customer, account.customer_id)
    if customer:
        notify(db, customer.user_id, "account_status", "Your bank account was unfrozen.")
    db.commit()
    return account


@app.post("/accounts/{account_id}/close", response_model=AccountView, tags=["Accounts"])
def close_account(account_id: UUID, actor: User = Depends(allow(Role.ADMIN)), db: Session = Depends(get_db)):
    account = db.get(Account, account_id)
    if account is None:
        fail(404, "Account not found")
    if account.status == AccountStatus.CLOSED:
        fail(409, "Account is already closed")
    if account.balance != 0:
        fail(409, "Account balance must be zero before closing")
    previous = account.status.value
    account.status = AccountStatus.CLOSED
    record_audit(db, "account.closed", "account", str(account.id), actor, old_value=previous, new_value="closed")
    customer = db.get(Customer, account.customer_id)
    if customer:
        notify(db, customer.user_id, "account_status", "Your bank account was closed.")
    db.commit()
    return account


@app.post("/transactions/accounts/{account_id}/deposit", response_model=TransactionView, status_code=201, tags=["Transactions"])
def deposit(account_id: UUID, payload: AmountRequest, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_account_access(db, user, account_id)
    account = lock_active_account(db, account_id)
    txn = record_transaction(db, TxnType.DEPOSIT, payload.amount, None, account)
    record_audit(db, "transaction.deposit", "transaction", str(txn.id), user)
    db.commit()
    return txn


@app.post("/transactions/accounts/{account_id}/withdraw", response_model=TransactionView, status_code=201, tags=["Transactions"])
def withdraw(account_id: UUID, payload: AmountRequest, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_account_access(db, user, account_id)
    account = lock_active_account(db, account_id)
    if account.balance - payload.amount < account.minimum_balance:
        fail(409, "Withdrawal would breach the minimum balance")
    txn = record_transaction(db, TxnType.WITHDRAWAL, payload.amount, account, None)
    record_audit(db, "transaction.withdrawal", "transaction", str(txn.id), user)
    db.commit()
    return txn


@app.post("/transactions/transfer", response_model=TransactionView, status_code=201, tags=["Transactions"])
def transfer(payload: TransferRequest, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_account_access(db, user, payload.source_account_id)
    if payload.source_account_id == payload.destination_account_id:
        fail(400, "Source and destination accounts must differ")
    limits = get_limits(db)
    if payload.amount > limits.per_transaction:
        fail(409, "Per-transaction limit exceeded")
    destination = db.get(Account, payload.destination_account_id)
    if destination is None:
        fail(404, "Destination account not found")
    source_customer = get_customer(db, user)
    if destination.customer_id != source_customer.id:
        beneficiary = db.scalar(select(Beneficiary).where(
            Beneficiary.customer_id == source_customer.id,
            Beneficiary.beneficiary_account_id == destination.id,
            Beneficiary.active.is_(True),
        ))
        if beneficiary is None:
            fail(403, "Transfers to other customers require an active beneficiary")
        added_at = beneficiary.created_at.replace(tzinfo=UTC) if beneficiary.created_at.tzinfo is None else beneficiary.created_at
        if datetime.now(UTC) - added_at < timedelta(hours=24) and payload.amount > limits.beneficiary_cooling_limit:
            fail(409, "Beneficiary cooling-period transfer limit exceeded")
    txn = Transaction(
        txn_type=TxnType.TRANSFER,
        status=TxnStatus.INITIATED,
        amount=payload.amount,
        source_account_id=payload.source_account_id,
        destination_account_id=payload.destination_account_id,
    )
    if payload.amount > limits.otp_threshold:
        db.add(txn)
        db.flush()
        create_otp(db, user, "transfer_confirmation", str(txn.id))
        db.commit()
        return JSONResponse(
            status_code=202,
            content={"reference": txn.reference, "status": txn.status.value, "message": "OTP sent for confirmation"},
        )
    apply_account_transfer(db, txn, limits, user)
    db.commit()
    return txn


@app.post("/transactions/{reference}/confirm", response_model=TransactionView, tags=["Transactions"])
def confirm_transfer(
    reference: str,
    payload: OtpRequest,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    txn = db.scalar(select(Transaction).where(Transaction.reference == reference).with_for_update())
    if txn is None or txn.txn_type not in (TxnType.TRANSFER, TxnType.WALLET_TRANSFER):
        fail(404, "Transfer not found")
    if txn.status != TxnStatus.INITIATED:
        fail(409, "Transfer is not awaiting confirmation")
    if txn.txn_type == TxnType.TRANSFER:
        source = ensure_account_access(db, user, txn.source_account_id)
        if source.customer_id != get_customer(db, user).id:
            fail(403, "Transfer access denied")
    else:
        wallet = db.get(Wallet, txn.source_wallet_id)
        if wallet is None or wallet.customer_id != get_customer(db, user).id:
            fail(403, "Transfer access denied")
    check_otp(db, user, "transfer_confirmation", payload.otp, str(txn.id))
    if txn.txn_type == TxnType.TRANSFER:
        apply_account_transfer(db, txn, get_limits(db), user)
    else:
        apply_wallet_transfer(db, txn, user)
    db.commit()
    return txn


@app.post("/admin/transfers/{reference}/reverse", tags=["Administration"])
def reverse_transfer(
    reference: str,
    payload: ReversalRequest,
    admin: User = Depends(allow(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    original = db.scalar(select(Transaction).where(Transaction.reference == reference).with_for_update())
    if original is None or original.txn_type not in (TxnType.TRANSFER, TxnType.WALLET_TRANSFER):
        fail(404, "Transfer not found")
    if original.status != TxnStatus.SUCCESS:
        fail(409, "Only successful transfers can be reversed")
    reversal = Transaction(
        txn_type=TxnType.REVERSAL,
        status=TxnStatus.SUCCESS,
        amount=original.amount,
        reversal_reason=payload.reason,
        source_account_id=original.destination_account_id,
        destination_account_id=original.source_account_id,
        source_wallet_id=original.destination_wallet_id,
        destination_wallet_id=original.source_wallet_id,
    )
    if original.txn_type == TxnType.TRANSFER:
        recipients = [
            lock_active_account(db, account_id)
            for account_id in sorted(
                (original.source_account_id, original.destination_account_id),
                key=str,
            )
        ]
        accounts = {account.id: account for account in recipients}
        debit = accounts[original.destination_account_id]
        credit = accounts[original.source_account_id]
        if debit.balance < original.amount:
            fail(409, "Recipient account cannot cover this reversal")
        reversal.source_balance_before = debit.balance
        reversal.destination_balance_before = credit.balance
        debit.balance -= original.amount
        credit.balance += original.amount
        reversal.source_balance_after = debit.balance
        reversal.destination_balance_after = credit.balance
        notify(db, db.get(Customer, debit.customer_id).user_id, "transfer_reversal", f"Transfer {reference} was reversed.")
        notify(db, db.get(Customer, credit.customer_id).user_id, "transfer_reversal", f"Transfer {reference} was reversed.")
    else:
        wallet_ids = sorted((original.source_wallet_id, original.destination_wallet_id), key=str)
        locked_wallets = [
            db.scalar(select(Wallet).where(Wallet.id == wallet_id).with_for_update())
            for wallet_id in wallet_ids
        ]
        wallets = {wallet.id: wallet for wallet in locked_wallets if wallet is not None}
        debit = wallets.get(original.destination_wallet_id)
        credit = wallets.get(original.source_wallet_id)
        if debit is None or credit is None:
            fail(404, "Transfer wallet not found")
        if debit.balance < original.amount:
            fail(409, "Recipient wallet cannot cover this reversal")
        reversal.source_balance_before = debit.balance
        reversal.destination_balance_before = credit.balance
        debit.balance -= original.amount
        credit.balance += original.amount
        reversal.source_balance_after = debit.balance
        reversal.destination_balance_after = credit.balance
        debit_customer = db.get(Customer, debit.customer_id)
        credit_customer = db.get(Customer, credit.customer_id)
        notify(db, debit_customer.user_id, "transfer_reversal", f"Transfer {reference} was reversed.")
        notify(db, credit_customer.user_id, "transfer_reversal", f"Transfer {reference} was reversed.")
    original.status = TxnStatus.REVERSED
    record_audit(
        db,
        "transaction.reversed",
        "transaction",
        str(original.id),
        admin,
        payload.reason,
        old_value="success",
        new_value="reversed",
    )
    db.add(reversal)
    db.commit()
    return {"reference": reversal.reference, "status": reversal.status.value, "reason": payload.reason}


@app.get("/transactions", response_model=list[TransactionView], tags=["Transactions"])
def list_transactions(
    from_date: datetime | None = Query(default=None),
    to_date: datetime | None = Query(default=None),
    txn_type: TxnType | None = Query(default=None),
    status: TxnStatus | None = Query(default=None),
    min_amount: Decimal | None = Query(default=None, ge=0),
    max_amount: Decimal | None = Query(default=None, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    query = select(Transaction).order_by(Transaction.created_at.desc()).limit(limit).offset(offset)
    if user.role == Role.CUSTOMER:
        customer = get_customer(db, user)
        own_account_ids = select(Account.id).where(Account.customer_id == customer.id)
        own_wallet_ids = select(Wallet.id).where(Wallet.customer_id == customer.id)
        query = query.where(
            Transaction.source_account_id.in_(own_account_ids)
            | Transaction.destination_account_id.in_(own_account_ids)
            | Transaction.source_wallet_id.in_(own_wallet_ids)
            | Transaction.destination_wallet_id.in_(own_wallet_ids)
        )
    if from_date is not None:
        query = query.where(Transaction.created_at >= from_date)
    if to_date is not None:
        query = query.where(Transaction.created_at <= to_date)
    if txn_type is not None:
        query = query.where(Transaction.txn_type == txn_type)
    if status is not None:
        query = query.where(Transaction.status == status)
    if min_amount is not None:
        query = query.where(Transaction.amount >= min_amount)
    if max_amount is not None:
        query = query.where(Transaction.amount <= max_amount)
    return list(db.scalars(query))


def pdf_document(lines: list[str]) -> bytes:
    pages = [lines[index : index + 48] for index in range(0, max(len(lines), 1), 48)]
    page_ids = [4 + index * 2 for index in range(len(pages))]
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{' '.join(f'{page_id} 0 R' for page_id in page_ids)}] /Count {len(pages)} >>".encode(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
    ]
    for index, page_lines in enumerate(pages):
        page_id = page_ids[index]
        stream_id = page_id + 1
        operations = ["BT /F1 9 Tf 45 750 Td 13 TL"]
        for line in page_lines:
            safe = line.encode("latin-1", "replace").decode("latin-1")
            safe = safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            operations.append(f"({safe[:150]}) Tj T*")
        operations.append("ET")
        stream = "\n".join(operations).encode("latin-1")
        objects.extend(
            [
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {stream_id} 0 R >>".encode(),
                b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
            ]
        )
    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{index} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode())
    output.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF".encode()
    )
    return bytes(output)


@app.get("/accounts/{account_id}/statement", tags=["Statements"])
def account_statement(
    account_id: UUID,
    from_date: date,
    to_date: date,
    output_format: str = Query(default="csv", pattern="^(csv|pdf)$"),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    if from_date > to_date:
        fail(422, "from_date must be on or before to_date")
    ensure_account_access(db, user, account_id)
    start = datetime.combine(from_date, datetime.min.time(), UTC)
    end = datetime.combine(to_date, datetime.max.time(), UTC)
    transactions = list(
        db.scalars(
            select(Transaction)
            .where(
                (Transaction.source_account_id == account_id)
                | (Transaction.destination_account_id == account_id)
            )
            .where(Transaction.created_at >= start, Transaction.created_at <= end)
            .order_by(Transaction.created_at)
        )
    )
    lines = [
        f"{item.created_at.isoformat()} | {item.reference} | {item.txn_type.value} | "
        f"{item.status.value} | {item.amount} | {item.source_balance_after or item.destination_balance_after}"
        for item in transactions
    ]
    if output_format == "pdf":
        body = pdf_document(["Digital Banking Account Statement", f"Period: {from_date} to {to_date}", *lines])
        return Response(
            content=body,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="statement-{account_id}.pdf"'},
        )
    file = StringIO()
    writer = csv.writer(file)
    writer.writerow(["created_at", "reference", "type", "status", "amount", "balance_after"])
    for item in transactions:
        balance_after = item.source_balance_after if item.source_account_id == account_id else item.destination_balance_after
        writer.writerow([item.created_at.isoformat(), item.reference, item.txn_type.value, item.status.value, item.amount, balance_after])
    return StreamingResponse(
        iter([file.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="statement-{account_id}.csv"'},
    )


@app.get("/notifications", tags=["Notifications"])
def list_notifications(
    unread_only: bool = False,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    query = select(Notification).where(Notification.user_id == user.id).order_by(Notification.created_at.desc())
    if unread_only:
        query = query.where(Notification.is_read.is_(False))
    return [
        {
            "id": str(item.id),
            "event_type": item.event_type,
            "message": item.message,
            "is_read": item.is_read,
            "created_at": item.created_at,
        }
        for item in db.scalars(query.limit(100))
    ]


@app.post("/notifications/{notification_id}/read", tags=["Notifications"])
def mark_notification_read(
    notification_id: UUID,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    notification = db.get(Notification, notification_id)
    if notification is None or notification.user_id != user.id:
        fail(404, "Notification not found")
    notification.is_read = True
    db.commit()
    return {"id": str(notification.id), "is_read": True}


@app.get("/admin/audit-logs", tags=["Administration"])
def read_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(allow(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    logs = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).offset(offset))
    return [
        {
            "id": str(item.id),
            "actor_user_id": str(item.actor_user_id) if item.actor_user_id else None,
            "action": item.action,
            "entity_type": item.entity_type,
            "entity_id": item.entity_id,
            "old_value": item.old_value,
            "new_value": item.new_value,
            "details": item.details,
            "ip_address": item.ip_address,
            "created_at": item.created_at,
        }
        for item in logs
    ]


@app.get("/reports/daily-summary", tags=["Reports"])
def daily_summary(
    report_date: date = Query(default_factory=lambda: datetime.now(UTC).date()),
    _: User = Depends(allow(Role.ADMIN, Role.STAFF)),
    db: Session = Depends(get_db),
):
    start = datetime.combine(report_date, datetime.min.time(), UTC)
    end = datetime.combine(report_date, datetime.max.time(), UTC)
    rows = db.execute(
        select(Transaction.txn_type, Transaction.status, func.count(Transaction.id), func.sum(Transaction.amount))
        .where(Transaction.created_at.between(start, end))
        .group_by(Transaction.txn_type, Transaction.status)
    )
    return [
        {"type": row[0].value, "status": row[1].value, "count": row[2], "amount": str(row[3] or 0)}
        for row in rows
    ]


@app.get("/reports/high-value", tags=["Reports"])
def high_value_report(
    minimum: Decimal | None = Query(default=None, ge=0),
    _: User = Depends(allow(Role.ADMIN, Role.STAFF)),
    db: Session = Depends(get_db),
):
    limits = get_limits(db)
    threshold = minimum if minimum is not None else limits.otp_threshold
    return list(db.scalars(select(Transaction).where(Transaction.amount >= threshold).order_by(Transaction.created_at.desc()).limit(1000)))


@app.get("/reports/account-balances", tags=["Reports"])
def account_balance_report(_: User = Depends(allow(Role.ADMIN, Role.STAFF)), db: Session = Depends(get_db)):
    return list(db.scalars(select(Account).order_by(Account.account_number)))


@app.get("/reports/customer-transactions/{customer_id}", response_model=list[TransactionView], tags=["Reports"])
def customer_transaction_report(
    customer_id: UUID,
    limit: int = Query(default=100, ge=1, le=1000),
    _: User = Depends(allow(Role.ADMIN, Role.STAFF)),
    db: Session = Depends(get_db),
):
    account_ids = select(Account.id).where(Account.customer_id == customer_id)
    wallet_ids = select(Wallet.id).where(Wallet.customer_id == customer_id)
    query = select(Transaction).where(
        Transaction.source_account_id.in_(account_ids)
        | Transaction.destination_account_id.in_(account_ids)
        | Transaction.source_wallet_id.in_(wallet_ids)
        | Transaction.destination_wallet_id.in_(wallet_ids)
    )
    return list(db.scalars(query.order_by(Transaction.created_at.desc()).limit(limit)))


@app.get("/reports/failed-transactions", response_model=list[TransactionView], tags=["Reports"])
def failed_transaction_report(
    limit: int = Query(default=100, ge=1, le=1000),
    _: User = Depends(allow(Role.ADMIN, Role.STAFF)),
    db: Session = Depends(get_db),
):
    return list(db.scalars(
        select(Transaction)
        .where(Transaction.status == TxnStatus.FAILED)
        .order_by(Transaction.created_at.desc())
        .limit(limit)
    ))


@app.get("/reports/kyc-status", tags=["Reports"])
def kyc_status_report(_: User = Depends(allow(Role.ADMIN, Role.STAFF)), db: Session = Depends(get_db)):
    rows = db.execute(select(Customer.kyc_status, func.count(Customer.id)).group_by(Customer.kyc_status))
    return {status: count for status, count in rows}


@app.get("/reports/new-accounts", response_model=list[AccountView], tags=["Reports"])
def new_accounts_report(
    from_date: date,
    to_date: date,
    _: User = Depends(allow(Role.ADMIN, Role.STAFF)),
    db: Session = Depends(get_db),
):
    if from_date > to_date:
        fail(422, "from_date must be on or before to_date")
    start = datetime.combine(from_date, datetime.min.time(), UTC)
    end = datetime.combine(to_date, datetime.max.time(), UTC)
    return list(db.scalars(select(Account).where(Account.created_at.between(start, end))))


@app.get("/wallet", response_model=WalletView, tags=["Wallet"])
def wallet_balance(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return get_wallet(db, user)


@app.post("/wallet/deposit", response_model=TransactionView, status_code=201, tags=["Wallet"])
def wallet_deposit(
    payload: AccountWalletRequest,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    customer = check_kyc(db, user.id)
    account = ensure_account_access(db, user, payload.account_id)
    account = lock_active_account(db, account.id)
    wallet = get_wallet(db, user, lock=True)
    if account.customer_id != customer.id:
        fail(403, "Account access denied")
    if account.balance - payload.amount < account.minimum_balance:
        fail(409, "Withdrawal would breach the minimum balance")
    if wallet.balance + payload.amount > Decimal(settings.max_wallet_balance):
        fail(409, "Maximum wallet balance exceeded")
    txn = record_wallet_transaction(
        db,
        TxnType.WALLET_CREDIT,
        payload.amount,
        destination_wallet=wallet,
        source_account=account,
    )
    notify(db, user.id, "wallet_deposit", f"Funds were added to wallet: {txn.reference}.")
    record_audit(db, "wallet.deposit", "transaction", str(txn.id), user)
    db.commit()
    return txn


@app.post("/wallet/withdraw", response_model=TransactionView, status_code=201, tags=["Wallet"])
def wallet_withdraw(
    payload: AccountWalletRequest,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    check_kyc(db, user.id)
    account = ensure_account_access(db, user, payload.account_id)
    account = lock_active_account(db, account.id)
    wallet = get_wallet(db, user, lock=True)
    if account.customer_id != get_customer(db, user).id:
        fail(403, "Account access denied")
    if wallet.balance < payload.amount:
        fail(409, "Insufficient wallet balance")
    txn = record_wallet_transaction(
        db,
        TxnType.WALLET_DEBIT,
        payload.amount,
        source_wallet=wallet,
        destination_account=account,
    )
    notify(db, user.id, "wallet_withdrawal", f"Funds were transferred from wallet: {txn.reference}.")
    record_audit(db, "wallet.withdrawal", "transaction", str(txn.id), user)
    db.commit()
    return txn


@app.post("/wallet/transfer", response_model=TransactionView, status_code=201, tags=["Wallet"])
def wallet_transfer(
    payload: WalletTransferRequest,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    check_kyc(db, user.id)
    recipient = db.scalar(select(User).where(User.mobile == payload.recipient_mobile))
    if recipient is None or recipient.id == user.id:
        fail(404, "Recipient not found")
    recipient_wallet = db.scalar(select(Wallet).where(Wallet.customer_id == select(Customer.id).where(Customer.user_id == recipient.id).scalar_subquery()))
    if recipient_wallet is None:
        fail(404, "Recipient wallet not found")
    source_wallet = get_wallet(db, user, lock=True)
    limits = get_limits(db)
    if payload.amount > limits.per_transaction:
        fail(409, "Per-transaction limit exceeded")
    txn = Transaction(
        txn_type=TxnType.WALLET_TRANSFER,
        status=TxnStatus.INITIATED,
        amount=payload.amount,
        source_wallet_id=source_wallet.id,
        destination_wallet_id=recipient_wallet.id,
    )
    if payload.amount > limits.otp_threshold:
        db.add(txn)
        db.flush()
        create_otp(db, user, "transfer_confirmation", str(txn.id))
        db.commit()
        return JSONResponse(
            status_code=202,
            content={"reference": txn.reference, "status": txn.status.value, "message": "OTP sent for confirmation"},
        )
    apply_wallet_transfer(db, txn, user)
    db.commit()
    return txn


def find_beneficiary_account(db: Session, customer: Customer, payload: BeneficiaryCreate) -> Account:
    account = db.scalar(select(Account).where(Account.account_number == payload.account_number))
    if account is None or account.status != AccountStatus.ACTIVE:
        fail(404, "Active beneficiary account not found")
    if account.customer_id == customer.id:
        fail(400, "Use own-account transfer for your accounts")
    check_kyc(db, db.get(Customer, account.customer_id).user_id)
    return account


@app.post("/beneficiaries", response_model=BeneficiaryView, status_code=201, tags=["Beneficiaries"])
def create_beneficiary(
    payload: BeneficiaryCreate,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    customer = check_kyc(db, user.id)
    account = find_beneficiary_account(db, customer, payload)
    beneficiary = Beneficiary(
        customer_id=customer.id,
        beneficiary_account_id=account.id,
        account_number=account.account_number,
        ifsc=payload.ifsc,
        active=False,
    )
    db.add(beneficiary)
    try:
        db.flush()
        create_otp(db, user, "beneficiary_activation", str(beneficiary.id))
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Beneficiary already exists") from exc
    return beneficiary


@app.get("/beneficiaries", response_model=list[BeneficiaryView], tags=["Beneficiaries"])
def list_beneficiaries(user: User = Depends(current_user), db: Session = Depends(get_db)):
    customer = get_customer(db, user)
    return list(db.scalars(select(Beneficiary).where(Beneficiary.customer_id == customer.id)))


@app.post("/beneficiaries/{beneficiary_id}/verify-otp", response_model=BeneficiaryView, tags=["Beneficiaries"])
def verify_beneficiary(
    beneficiary_id: UUID,
    payload: OtpRequest,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    beneficiary = db.get(Beneficiary, beneficiary_id)
    if beneficiary is None or beneficiary.customer_id != get_customer(db, user).id:
        fail(404, "Beneficiary not found")
    check_otp(db, user, "beneficiary_activation", payload.otp, str(beneficiary.id))
    beneficiary.active = True
    record_audit(db, "beneficiary.activated", "beneficiary", str(beneficiary.id), user)
    db.commit()
    return beneficiary


@app.put("/beneficiaries/{beneficiary_id}", response_model=BeneficiaryView, tags=["Beneficiaries"])
def update_beneficiary(
    beneficiary_id: UUID,
    payload: BeneficiaryCreate,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    beneficiary = db.get(Beneficiary, beneficiary_id)
    customer = get_customer(db, user)
    if beneficiary is None or beneficiary.customer_id != customer.id:
        fail(404, "Beneficiary not found")
    account = find_beneficiary_account(db, customer, payload)
    beneficiary.account_number = account.account_number
    beneficiary.beneficiary_account_id = account.id
    beneficiary.ifsc = payload.ifsc
    beneficiary.active = False
    create_otp(db, user, "beneficiary_activation", str(beneficiary.id))
    db.commit()
    return beneficiary


@app.delete("/beneficiaries/{beneficiary_id}", status_code=204, tags=["Beneficiaries"])
def delete_beneficiary(
    beneficiary_id: UUID,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    beneficiary = db.get(Beneficiary, beneficiary_id)
    if beneficiary is None or beneficiary.customer_id != get_customer(db, user).id:
        fail(404, "Beneficiary not found")
    db.delete(beneficiary)
    record_audit(db, "beneficiary.deleted", "beneficiary", str(beneficiary.id), user)
    db.commit()


@app.get("/admin/limits", tags=["Administration"])
def read_limits(_: User = Depends(allow(Role.ADMIN)), db: Session = Depends(get_db)):
    limits = get_limits(db)
    db.commit()
    return limits


@app.put("/admin/limits", tags=["Administration"])
def update_limits(
    payload: LimitsUpdate,
    admin: User = Depends(allow(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    limits = get_limits(db)
    for name, value in payload.model_dump().items():
        setattr(limits, name, value)
    record_audit(db, "limits.updated", "transaction_limits", "1", admin)
    db.commit()
    return limits


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
