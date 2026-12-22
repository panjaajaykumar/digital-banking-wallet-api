from datetime import date, datetime
from decimal import Decimal
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints

Money = Annotated[Decimal, Field(gt=0, max_digits=14, decimal_places=2)]
Mobile = Annotated[str, StringConstraints(pattern=r"^\+?[0-9]{10,15}$")]


class RegisterRequest(BaseModel):
    email: EmailStr
    mobile: Mobile
    password: Annotated[str, Field(min_length=10, max_length=72)]
    full_name: Annotated[str, Field(min_length=2, max_length=200)]


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: Annotated[str, Field(min_length=10, max_length=72)]


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    email: EmailStr
    otp: str = Field(pattern=r"^[0-9]{6}$")
    new_password: Annotated[str, Field(min_length=10, max_length=72)]


class AccountRequest(BaseModel):
    account_type: str = Field(pattern="^(savings|current)$")


class AccountView(BaseModel):
    id: UUID
    account_number: str
    account_type: str
    balance: Decimal
    minimum_balance: Decimal
    status: str
    model_config = ConfigDict(from_attributes=True)


class AmountRequest(BaseModel):
    amount: Money


class TransferRequest(BaseModel):
    source_account_id: UUID
    destination_account_id: UUID
    amount: Money


class TransactionView(BaseModel):
    reference: str
    txn_type: str
    status: str
    amount: Decimal
    source_balance_before: Decimal | None
    source_balance_after: Decimal | None
    destination_balance_before: Decimal | None
    destination_balance_after: Decimal | None
    fee: Decimal
    model_config = ConfigDict(from_attributes=True)


class UserView(BaseModel):
    id: UUID
    email: str
    mobile: str
    role: str


class ProfileView(BaseModel):
    full_name: str
    date_of_birth: date | None
    address: str | None
    pan: str | None
    aadhaar_number: str | None
    kyc_status: str
    model_config = ConfigDict(from_attributes=True)


class ProfileUpdate(BaseModel):
    full_name: str = Field(min_length=2, max_length=200)
    date_of_birth: date
    address: str = Field(min_length=5, max_length=500)
    pan: str = Field(pattern=r"^[A-Z]{5}[0-9]{4}[A-Z]$")
    aadhaar_number: str = Field(pattern=r"^[0-9]{12}$")


class BeneficiaryCreate(BaseModel):
    account_number: str = Field(pattern=r"^[0-9]{10,20}$")
    ifsc: str = Field(pattern=r"^[A-Z]{4}0[A-Z0-9]{6}$")


class BeneficiaryView(BaseModel):
    id: UUID
    account_number: str
    ifsc: str
    active: bool
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class OtpRequest(BaseModel):
    otp: str = Field(pattern=r"^[0-9]{6}$")


class WalletTransferRequest(BaseModel):
    recipient_mobile: str = Field(pattern=r"^\+?[0-9]{10,15}$")
    amount: Money


class WalletView(BaseModel):
    balance: Decimal
    model_config = ConfigDict(from_attributes=True)


class AccountWalletRequest(BaseModel):
    account_id: UUID
    amount: Money


class LimitsUpdate(BaseModel):
    per_transaction: Decimal = Field(gt=0, max_digits=14, decimal_places=2)
    daily_transfer: Decimal = Field(gt=0, max_digits=14, decimal_places=2)
    otp_threshold: Decimal = Field(gt=0, max_digits=14, decimal_places=2)
    beneficiary_cooling_limit: Decimal = Field(gt=0, max_digits=14, decimal_places=2)
    transfer_fee: Decimal = Field(ge=0, max_digits=14, decimal_places=2)


class ReversalRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


class KycReview(BaseModel):
    customer_id: UUID
    status: str = Field(pattern="^(verified|rejected)$")
    remarks: str = Field(min_length=2, max_length=500)


class StaffCreateRequest(BaseModel):
    email: EmailStr
    mobile: Mobile
    password: Annotated[str, Field(min_length=10, max_length=72)]
    role: str = Field(pattern="^(staff|admin)$")


class StaffUpdateRequest(BaseModel):
    email: EmailStr
    mobile: Mobile
    role: str = Field(pattern="^(staff|admin)$")
