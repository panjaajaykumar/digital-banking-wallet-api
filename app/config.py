from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "sqlite:///./banking.db"
    jwt_secret_key: str = "development-only-change-this-secret"
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    max_wallet_balance: str = "100000.00"
    per_transaction_limit: str = "50000.00"
    daily_transfer_limit: str = "200000.00"
    high_value_otp_threshold: str = "10000.00"
    otp_smtp_host: str | None = None
    otp_smtp_port: int = 587
    otp_smtp_username: str | None = None
    otp_smtp_password: str | None = None
    otp_from_email: str | None = None
    kyc_upload_dir: str = ".storage/kyc"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
