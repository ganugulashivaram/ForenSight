
import re
import sqlite3
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)

from flask import (
    Blueprint,
    abort,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)

from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_user,
    logout_user,
)

from database import get_connection


auth_bp = Blueprint("auth", __name__)

login_manager = LoginManager()
password_hasher = PasswordHasher()

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


class User(UserMixin):

    def __init__(self, user_id, username, email, role, is_active):
        self.id = str(user_id)
        self.username = username
        self.email = email
        self.role = role
        self._is_active = bool(is_active)

    @property
    def is_active(self):
        return self._is_active


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def initialize_account_requests():

    connection = get_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS account_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE,
                email TEXT NOT NULL COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING'
                    CHECK (
                        status IN ('PENDING', 'APPROVED', 'REJECTED')
                    ),
                requested_at TEXT NOT NULL,
                reviewed_at TEXT,
                reviewed_by INTEGER
            )
        """)

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_account_requests_pending_username
            ON account_requests(username)
            WHERE status = 'PENDING'
        """)

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_account_requests_pending_email
            ON account_requests(email)
            WHERE status = 'PENDING'
        """)

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def initialize_auth(app):

    initialize_account_requests()

    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.session_protection = "strong"

    app.register_blueprint(auth_bp)


def require_admin():

    if not current_user.is_authenticated:
        abort(403)

    if current_user.role != "ADMIN":
        abort(403)


@login_manager.user_loader
def load_user(user_id):

    connection = get_connection()

    try:
        record = connection.execute(
            """
            SELECT id, username, email, role, is_active
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()

        if not record or not record["is_active"]:
            return None

        return User(
            user_id=record["id"],
            username=record["username"],
            email=record["email"],
            role=record["role"],
            is_active=record["is_active"],
        )

    finally:
        connection.close()


def get_user_by_username(username):

    connection = get_connection()

    try:
        return connection.execute(
            """
            SELECT *
            FROM users
            WHERE username = ?
            """,
            (username,),
        ).fetchone()

    finally:
        connection.close()


def record_failed_login(user):

    connection = get_connection()

    try:
        attempts = user["failed_login_attempts"] + 1
        locked_until = None

        if attempts >= MAX_FAILED_ATTEMPTS:
            locked_until = (
                datetime.now(timezone.utc)
                + timedelta(minutes=LOCKOUT_MINUTES)
            ).isoformat()

        connection.execute(
            """
            UPDATE users
            SET failed_login_attempts = ?,
                locked_until = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                attempts,
                locked_until,
                current_timestamp(),
                user["id"],
            ),
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def reset_failed_logins(user_id):

    connection = get_connection()

    try:
        timestamp = current_timestamp()

        connection.execute(
            """
            UPDATE users
            SET failed_login_attempts = 0,
                locked_until = NULL,
                last_login_at = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (timestamp, timestamp, user_id),
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


@auth_bp.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("home"))

    error = None

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if (
            not username
            or len(username) > 32
            or not password
            or len(password) > 128
        ):
            error = "Invalid username or password."

        else:

            user = get_user_by_username(username)

            if not user or not user["is_active"]:
                error = "Invalid username or password."

            else:

                now = datetime.now(timezone.utc)
                locked_until = None

                if user["locked_until"]:
                    try:
                        locked_until = datetime.fromisoformat(
                            user["locked_until"]
                        )

                        if locked_until.tzinfo is None:
                            locked_until = locked_until.replace(
                                tzinfo=timezone.utc
                            )

                    except ValueError:
                        locked_until = None

                if locked_until and locked_until > now:
                    error = (
                        "Account temporarily locked. "
                        "Please try again later."
                    )

                else:

                    if locked_until:

                        connection = get_connection()

                        try:
                            connection.execute(
                                """
                                UPDATE users
                                SET failed_login_attempts = 0,
                                    locked_until = NULL,
                                    updated_at = ?
                                WHERE id = ?
                                """,
                                (current_timestamp(), user["id"]),
                            )

                            connection.commit()

                        except Exception:
                            connection.rollback()
                            raise

                        finally:
                            connection.close()

                        user = get_user_by_username(username)

                    try:
                        password_valid = password_hasher.verify(
                            user["password_hash"],
                            password,
                        )

                    except (
                        VerifyMismatchError,
                        VerificationError,
                        InvalidHashError,
                    ):
                        password_valid = False

                    if password_valid:

                        reset_failed_logins(user["id"])

                        authenticated_user = User(
                            user_id=user["id"],
                            username=user["username"],
                            email=user["email"],
                            role=user["role"],
                            is_active=user["is_active"],
                        )

                        login_user(
                            authenticated_user,
                            remember=False,
                            fresh=True,
                        )

                        return redirect(url_for("home"))

                    else:

                        record_failed_login(user)
                        error = "Invalid username or password."

                        updated_user = get_user_by_username(username)

                        if (
                            updated_user
                            and updated_user["failed_login_attempts"]
                            >= MAX_FAILED_ATTEMPTS
                        ):
                            error = (
                                "Too many failed attempts. "
                                "Account temporarily locked."
                            )

        if error:
            return render_template(
                "login.html",
                error=error,
            ), 401

    return render_template("login.html", error=error)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():

    if current_user.is_authenticated:
        return redirect(url_for("home"))

    error = None
    success = None

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
            error = (
                "Username must contain 3–32 characters "
                "using letters, numbers, dots, underscores or hyphens."
            )

        elif (
            len(email) > 254
            or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
        ):
            error = "Enter a valid email address."

        elif len(password) < 12 or len(password) > 128:
            error = "Password must contain between 12 and 128 characters."

        elif password != confirm_password:
            error = "Passwords do not match."

        else:

            connection = get_connection()

            try:
                existing_user = connection.execute(
                    """
                    SELECT id
                    FROM users
                    WHERE username = ? OR email = ?
                    """,
                    (username, email),
                ).fetchone()

                existing_request = connection.execute(
                    """
                    SELECT id
                    FROM account_requests
                    WHERE status = 'PENDING'
                      AND (username = ? OR email = ?)
                    """,
                    (username, email),
                ).fetchone()

                if existing_user:
                    error = (
                        "An account with that username or email "
                        "already exists."
                    )

                elif existing_request:
                    error = (
                        "A pending request already exists for that "
                        "username or email."
                    )

                else:
                    password_hash = password_hasher.hash(password)

                    connection.execute(
                        """
                        INSERT INTO account_requests (
                            username,
                            email,
                            password_hash,
                            status,
                            requested_at
                        )
                        VALUES (?, ?, ?, 'PENDING', ?)
                        """,
                        (
                            username,
                            email,
                            password_hash,
                            current_timestamp(),
                        ),
                    )

                    connection.commit()

                    success = (
                        "Your registration request has been submitted. "
                        "An administrator must approve your account "
                        "before you can sign in."
                    )

            except sqlite3.IntegrityError:
                connection.rollback()
                error = (
                    "A pending request already exists for that "
                    "username or email."
                )

            except Exception:
                connection.rollback()
                raise

            finally:
                connection.close()

    return render_template(
        "register.html",
        error=error,
        success=success,
    )


@auth_bp.route("/admin/accounts", methods=["GET"])
def admin_accounts():

    require_admin()

    connection = get_connection()

    try:
        pending_requests = connection.execute(
            """
            SELECT
                id,
                username,
                email,
                requested_at
            FROM account_requests
            WHERE status = 'PENDING'
            ORDER BY requested_at ASC
            """
        ).fetchall()

        reviewed_requests = connection.execute(
            """
            SELECT
                id,
                username,
                email,
                status,
                requested_at,
                reviewed_at
            FROM account_requests
            WHERE status IN ('APPROVED', 'REJECTED')
            ORDER BY reviewed_at DESC
            LIMIT 20
            """
        ).fetchall()

        approved_count = connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM users
            WHERE is_active = 1
            """
        ).fetchone()["total"]

        return render_template(
            "admin_accounts.html",
            pending_requests=pending_requests,
            reviewed_requests=reviewed_requests,
            approved_count=approved_count,
        )

    finally:
        connection.close()


@auth_bp.route(
    "/admin/accounts/<int:request_id>/review",
    methods=["POST"]
)
def review_account_request(request_id):

    require_admin()

    action = request.form.get("action", "").upper()

    if action not in ("APPROVE", "REJECT"):
        abort(400)

    connection = get_connection()

    try:
        record = connection.execute(
            """
            SELECT *
            FROM account_requests
            WHERE id = ?
              AND status = 'PENDING'
            """,
            (request_id,),
        ).fetchone()

        if record is None:
            flash("This request no longer exists or was already reviewed.")
            return redirect(url_for("auth.admin_accounts"))

        reviewed_at = current_timestamp()

        if action == "APPROVE":

            existing_user = connection.execute(
                """
                SELECT id
                FROM users
                WHERE username = ? OR email = ?
                """,
                (record["username"], record["email"]),
            ).fetchone()

            if existing_user:
                flash(
                    "Cannot approve: username or email "
                    "is already registered."
                )
                return redirect(url_for("auth.admin_accounts"))

            connection.execute(
                """
                INSERT INTO users (
                    username,
                    email,
                    password_hash,
                    role,
                    is_active,
                    failed_login_attempts,
                    locked_until,
                    created_at,
                    updated_at,
                    last_login_at
                )
                VALUES (?, ?, ?, 'INVESTIGATOR', 1, 0, NULL, ?, ?, NULL)
                """,
                (
                    record["username"],
                    record["email"],
                    record["password_hash"],
                    reviewed_at,
                    reviewed_at,
                ),
            )

            connection.execute(
                """
                UPDATE account_requests
                SET status = 'APPROVED',
                    reviewed_at = ?,
                    reviewed_by = ?
                WHERE id = ?
                  AND status = 'PENDING'
                """,
                (reviewed_at, int(current_user.id), request_id),
            )

            connection.commit()
            flash("Account approved. The user can now sign in.")

        else:

            connection.execute(
                """
                UPDATE account_requests
                SET status = 'REJECTED',
                    reviewed_at = ?,
                    reviewed_by = ?
                WHERE id = ?
                  AND status = 'PENDING'
                """,
                (reviewed_at, int(current_user.id), request_id),
            )

            connection.commit()
            flash("Registration request rejected.")

    except sqlite3.IntegrityError:
        connection.rollback()
        flash("Could not process the request because the account already exists.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

    return redirect(url_for("auth.admin_accounts"))


@auth_bp.route("/logout", methods=["POST"])
def logout():

    if current_user.is_authenticated:
        logout_user()

    flash("You have been logged out.")

    return redirect(url_for("auth.login"))
