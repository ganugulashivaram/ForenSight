
import re
import getpass
from datetime import datetime, timezone

from argon2 import PasswordHasher
from argon2.exceptions import HashingError

from database import get_connection


password_hasher = PasswordHasher()


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def validate_username(username):
    return bool(re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username))


def validate_email(email):
    return bool(
        re.fullmatch(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
            email
        )
    )


def create_first_admin():
    connection = get_connection()

    try:
        user_count = connection.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        if user_count > 0:
            print("Administrator setup blocked.")
            print("A user account already exists.")
            print("Use the authenticated account-management process.")
            return

        print("FORENSIGHT - FIRST ADMINISTRATOR SETUP")
        print("---------------------------------------")

        username = input("Administrator username: ").strip()
        email = input("Administrator email: ").strip()

        if not validate_username(username):
            print(
                "Invalid username. Use 3-32 characters: "
                "letters, numbers, underscore, dot or hyphen."
            )
            return

        if not validate_email(email):
            print("Invalid email address.")
            return

        password = getpass.getpass("Administrator password: ")
        confirmation = getpass.getpass("Confirm password: ")

        if len(password) < 12:
            print("Password must contain at least 12 characters.")
            return

        if password != confirmation:
            print("Passwords do not match.")
            return

        if len(password) > 128:
            print("Password must not exceed 128 characters.")
            return

        try:
            password_hash = password_hasher.hash(password)
        except HashingError:
            print("Password hashing failed. Account was not created.")
            return

        timestamp = current_timestamp()

        connection.execute(
            """
            INSERT INTO users (
                username,
                email,
                password_hash,
                role,
                is_active,
                failed_login_attempts,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, 'ADMIN', 1, 0, ?, ?)
            """,
            (
                username,
                email,
                password_hash,
                timestamp,
                timestamp
            )
        )

        connection.commit()

        print()
        print("Administrator account created successfully.")
        print("Username:", username)
        print("Role: ADMIN")
        print("Password stored as an Argon2 hash.")

    except Exception as error:
        connection.rollback()
        print("Administrator account creation failed.")
        print("Reason:", error)

    finally:
        connection.close()


if __name__ == "__main__":
    create_first_admin()
