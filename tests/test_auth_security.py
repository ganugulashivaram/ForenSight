
import re
import unittest
from datetime import datetime, timedelta, timezone

import tests.test_case_rbac as case_tests

from auth import (
    MAX_FAILED_ATTEMPTS,
    password_hasher,
)


class AuthenticationSecurityTests(unittest.TestCase):

    def setUp(self):
        self.original_csrf_enabled = (
            case_tests.app.config.get("WTF_CSRF_ENABLED", False)
        )

        case_tests.CaseRBACIntegrationTests.setUp(self)

        self.password = "ForenSight-Test@2026"
        self.password_hash = password_hasher.hash(self.password)

        self.connection.execute(
            """
            UPDATE users
            SET password_hash = ?
            """,
            (self.password_hash,),
        )

        self.connection.commit()

    def tearDown(self):
        case_tests.app.config["WTF_CSRF_ENABLED"] = (
            self.original_csrf_enabled
        )

        case_tests.CaseRBACIntegrationTests.tearDown(self)

    def enable_csrf(self):
        case_tests.app.config["WTF_CSRF_ENABLED"] = True

    def test_valid_login(self):
        response = self.client.post(
            "/login",
            data={
                "username": "investigator_test",
                "password": self.password,
            },
        )

        self.assertEqual(response.status_code, 302)

        with self.client.session_transaction() as session:
            self.assertEqual(session.get("_user_id"), "2")
            self.assertTrue(session.get("_fresh"))

        user = self.connection.execute(
            """
            SELECT failed_login_attempts, last_login_at
            FROM users
            WHERE id = 2
            """
        ).fetchone()

        self.assertEqual(user["failed_login_attempts"], 0)
        self.assertIsNotNone(user["last_login_at"])

    def test_invalid_password_is_rejected(self):
        response = self.client.post(
            "/login",
            data={
                "username": "investigator_test",
                "password": "Wrong-Password@2026",
            },
        )

        self.assertEqual(response.status_code, 401)

        user = self.connection.execute(
            """
            SELECT failed_login_attempts
            FROM users
            WHERE id = 2
            """
        ).fetchone()

        self.assertEqual(user["failed_login_attempts"], 1)

    def test_inactive_account_cannot_login(self):
        self.connection.execute(
            "UPDATE users SET is_active = 0 WHERE id = 2"
        )
        self.connection.commit()

        response = self.client.post(
            "/login",
            data={
                "username": "investigator_test",
                "password": self.password,
            },
        )

        self.assertEqual(response.status_code, 401)

        with self.client.session_transaction() as session:
            self.assertNotIn("_user_id", session)

    def test_five_failed_attempts_trigger_lockout(self):
        for attempt in range(MAX_FAILED_ATTEMPTS):
            response = self.client.post(
                "/login",
                data={
                    "username": "investigator_test",
                    "password": "Wrong-Password@2026",
                },
            )

            self.assertEqual(response.status_code, 401)

        user = self.connection.execute(
            """
            SELECT failed_login_attempts, locked_until
            FROM users
            WHERE id = 2
            """
        ).fetchone()

        self.assertEqual(
            user["failed_login_attempts"],
            MAX_FAILED_ATTEMPTS,
        )
        self.assertIsNotNone(user["locked_until"])

    def test_locked_account_rejects_correct_password(self):
        locked_until = (
            datetime.now(timezone.utc)
            + timedelta(minutes=15)
        ).isoformat()

        self.connection.execute(
            """
            UPDATE users
            SET failed_login_attempts = ?,
                locked_until = ?
            WHERE id = 2
            """,
            (MAX_FAILED_ATTEMPTS, locked_until),
        )
        self.connection.commit()

        response = self.client.post(
            "/login",
            data={
                "username": "investigator_test",
                "password": self.password,
            },
        )

        self.assertEqual(response.status_code, 401)

        user = self.connection.execute(
            """
            SELECT failed_login_attempts, locked_until
            FROM users
            WHERE id = 2
            """
        ).fetchone()

        self.assertEqual(
            user["failed_login_attempts"],
            MAX_FAILED_ATTEMPTS,
        )
        self.assertIsNotNone(user["locked_until"])

    def test_expired_lockout_allows_valid_login(self):
        expired_lockout = (
            datetime.now(timezone.utc)
            - timedelta(minutes=1)
        ).isoformat()

        self.connection.execute(
            """
            UPDATE users
            SET failed_login_attempts = ?,
                locked_until = ?
            WHERE id = 2
            """,
            (MAX_FAILED_ATTEMPTS, expired_lockout),
        )
        self.connection.commit()

        response = self.client.post(
            "/login",
            data={
                "username": "investigator_test",
                "password": self.password,
            },
        )

        self.assertEqual(response.status_code, 302)

        user = self.connection.execute(
            """
            SELECT failed_login_attempts, locked_until,
                   last_login_at
            FROM users
            WHERE id = 2
            """
        ).fetchone()

        self.assertEqual(user["failed_login_attempts"], 0)
        self.assertIsNone(user["locked_until"])
        self.assertIsNotNone(user["last_login_at"])

    def test_successful_login_resets_failed_attempts(self):
        self.connection.execute(
            """
            UPDATE users
            SET failed_login_attempts = 3
            WHERE id = 2
            """
        )
        self.connection.commit()

        response = self.client.post(
            "/login",
            data={
                "username": "investigator_test",
                "password": self.password,
            },
        )

        self.assertEqual(response.status_code, 302)

        user = self.connection.execute(
            """
            SELECT failed_login_attempts
            FROM users
            WHERE id = 2
            """
        ).fetchone()

        self.assertEqual(user["failed_login_attempts"], 0)

    def test_logout_invalidates_session(self):
        login_response = self.client.post(
            "/login",
            data={
                "username": "investigator_test",
                "password": self.password,
            },
        )

        self.assertEqual(login_response.status_code, 302)

        with self.client.session_transaction() as session:
            self.assertEqual(session.get("_user_id"), "2")

        logout_response = self.client.post("/logout")

        self.assertEqual(logout_response.status_code, 302)

        with self.client.session_transaction() as session:
            self.assertNotIn("_user_id", session)

    def test_login_rejects_missing_csrf_token(self):
        self.enable_csrf()

        response = self.client.post(
            "/login",
            data={
                "username": "investigator_test",
                "password": self.password,
            },
        )

        self.assertEqual(response.status_code, 400)

    def test_registration_rejects_missing_csrf_token(self):
        self.enable_csrf()

        response = self.client.post(
            "/register",
            data={
                "username": "new_investigator",
                "email": "new@test.local",
                "password": self.password,
                "confirm_password": self.password,
            },
        )

        self.assertEqual(response.status_code, 400)

    def test_login_accepts_valid_csrf_token(self):
        self.enable_csrf()

        get_response = self.client.get("/login")

        self.assertEqual(get_response.status_code, 200)

        html = get_response.get_data(as_text=True)

        match = re.search(
            r'name="csrf_token"\s+value="([^"]+)"',
            html,
        )

        self.assertIsNotNone(
            match,
            "Login form did not contain a CSRF token.",
        )

        csrf_token = match.group(1)

        post_response = self.client.post(
            "/login",
            data={
                "username": "investigator_test",
                "password": self.password,
                "csrf_token": csrf_token,
            },
        )

        self.assertEqual(post_response.status_code, 302)

        with self.client.session_transaction() as session:
            self.assertEqual(session.get("_user_id"), "2")


if __name__ == "__main__":
    unittest.main()
