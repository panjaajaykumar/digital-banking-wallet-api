import sys
from getpass import getpass

from sqlalchemy import select

from app.database import SessionLocal
from app.main import passwords
from app.models import Role, User


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: py -m app.seed_admin <email> <mobile>")
    email, mobile = sys.argv[1].lower(), sys.argv[2]
    password = getpass("Initial admin password (10-72 characters): ")
    if not 10 <= len(password) <= 72:
        raise SystemExit("Password must be between 10 and 72 characters")
    with SessionLocal.begin() as db:
        if db.scalar(select(User.id).where(User.role == Role.ADMIN).limit(1)):
            raise SystemExit("An admin already exists; use the staff administration API")
        if db.scalar(select(User.id).where((User.email == email) | (User.mobile == mobile))):
            raise SystemExit("Email or mobile number is already registered")
        db.add(User(email=email, mobile=mobile, password_hash=passwords.hash(password), role=Role.ADMIN))
    print("Initial administrator created")


if __name__ == "__main__":
    main()
