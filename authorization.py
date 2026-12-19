from functools import wraps

from flask import abort
from flask_login import current_user


ALLOWED_ROLES = {
    "ADMIN",
    "INVESTIGATOR",
    "AUDITOR",
}


def is_authenticated_active(user=None):
    """Check whether a user is authenticated and active."""

    user = user or current_user

    return (
        user.is_authenticated
        and bool(user.is_active)
    )


def require_role(*allowed_roles):
    """Restrict a route to the specified user roles."""

    normalized_roles = {
        str(role).strip().upper()
        for role in allowed_roles
    }

    invalid_roles = normalized_roles - ALLOWED_ROLES

    if invalid_roles:
        raise ValueError(
            f"Invalid roles: {', '.join(sorted(invalid_roles))}"
        )

    def decorator(function):

        @wraps(function)
        def wrapped(*args, **kwargs):

            if not is_authenticated_active():
                abort(401)

            current_role = str(current_user.role).strip().upper()

            if current_role not in normalized_roles:
                abort(403)

            return function(*args, **kwargs)

        return wrapped

    return decorator


def can_access_case(connection, case_id, user=None):
    """Check whether a user can access a particular case."""

    user = user or current_user

    if not is_authenticated_active(user):
        return False

    try:
        case_id = int(case_id)
        user_id = int(user.id)
    except (TypeError, ValueError):
        return False

    if case_id <= 0 or user_id <= 0:
        return False

    role = str(user.role).strip().upper()

    if role not in ALLOWED_ROLES:
        return False

    exists = connection.execute(
        "SELECT 1 FROM cases WHERE id = ?",
        (case_id,),
    ).fetchone()

    if not exists:
        return False

    if role == "ADMIN":
        return True

    membership = connection.execute(
        """
        SELECT 1
        FROM case_memberships
        WHERE case_id = ? AND user_id = ?
        LIMIT 1
        """,
        (case_id, user_id),
    ).fetchone()

    return membership is not None


def require_case_access(connection, case_id, user=None):
    """Stop a request when the user cannot access the case."""

    if not can_access_case(connection, case_id, user):
        abort(404)


def can_access_evidence(connection, evidence_id, user=None):
    """
    Allow evidence access only when the user belongs to
    every case linked to that evidence.

    Unlinked evidence is ADMIN-only.
    """

    user = user or current_user

    if not is_authenticated_active(user):
        return False

    try:
        evidence_id = int(evidence_id)
        user_id = int(user.id)
    except (TypeError, ValueError):
        return False

    if evidence_id <= 0 or user_id <= 0:
        return False

    role = str(user.role).strip().upper()

    if role not in ALLOWED_ROLES:
        return False

    exists = connection.execute(
        "SELECT 1 FROM evidence WHERE id = ?",
        (evidence_id,),
    ).fetchone()

    if not exists:
        return False

    if role == "ADMIN":
        return True

    linked_case = connection.execute(
        """
        SELECT 1
        FROM case_evidence
        WHERE evidence_id = ?
        LIMIT 1
        """,
        (evidence_id,),
    ).fetchone()

    if not linked_case:
        return False

    inaccessible_case = connection.execute(
        """
        SELECT 1
        FROM case_evidence ce
        WHERE ce.evidence_id = ?
          AND NOT EXISTS (
              SELECT 1
              FROM case_memberships cm
              WHERE cm.case_id = ce.case_id
                AND cm.user_id = ?
          )
        LIMIT 1
        """,
        (evidence_id, user_id),
    ).fetchone()

    return inaccessible_case is None


def require_evidence_access(connection, evidence_id, user=None):
    """Stop a request when the user cannot access the evidence."""

    if not can_access_evidence(connection, evidence_id, user):
        abort(404)


def get_accessible_case_ids(connection, user=None):
    """Return case IDs visible to the specified user."""

    user = user or current_user

    if not is_authenticated_active(user):
        return []

    try:
        user_id = int(user.id)
    except (TypeError, ValueError):
        return []

    if user_id <= 0:
        return []

    role = str(user.role).strip().upper()

    if role not in ALLOWED_ROLES:
        return []

    if role == "ADMIN":
        rows = connection.execute(
            "SELECT id FROM cases ORDER BY id"
        ).fetchall()

    else:
        rows = connection.execute(
            """
            SELECT c.id
            FROM cases c
            INNER JOIN case_memberships cm
                ON cm.case_id = c.id
            WHERE cm.user_id = ?
            ORDER BY c.id
            """,
            (user_id,),
        ).fetchall()

    return [row["id"] for row in rows]
