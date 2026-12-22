"""Safe local CLI helper to seed or update AegisFIM team user accounts.

Reads passwords from environment variables (``AEGIS_PW_SUHAS``,
``AEGIS_PW_JANMANI``, ``AEGIS_PW_KUSHAL``, ``AEGIS_PW_SANAL``) or prompts
interactively via ``getpass.getpass()`` when an env var is unset. Never logs
or prints plaintext passwords or password hashes.
"""

import argparse
import getpass
import os
from pathlib import Path
import sys
from typing import Dict, List, Optional, Tuple
from uuid import uuid4

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from app.auth import hash_password
from app.database import (
    get_user_by_email,
    init_db,
    insert_user,
    update_user_password,
)

TEAM_USERS: Tuple[Tuple[str, str, str, str], ...] = (
    ("d.v.suhas@aegisfim.local", "D.V. Suhas", "ADMIN", "AEGIS_PW_SUHAS"),
    ("janmani.bp@aegisfim.local", "Janmani B.P.", "ANALYST", "AEGIS_PW_JANMANI"),
    ("kushal.shetty@aegisfim.local", "Kushal Shetty", "AUDITOR", "AEGIS_PW_KUSHAL"),
    ("sanal.sk@aegisfim.local", "Sanal SK", "READ_ONLY", "AEGIS_PW_SANAL"),
)


def _resolve_password(email: str, role: str, env_var: str) -> str:
    """Read password from environment variable or prompt interactively via getpass."""
    env_pw = os.getenv(env_var)
    if env_pw is not None and env_pw != "":
        return env_pw
    return getpass.getpass(f"Enter password for {email} ({role}): ")


def seed_team_users(
    *,
    db_path: Optional[str] = None,
    update_password: bool = False,
) -> List[Dict[str, str]]:
    """Seed the 4 team accounts into SQLite and return status summary rows."""
    init_db(db_path=db_path)
    results: List[Dict[str, str]] = []

    for email, full_name, role, env_var in TEAM_USERS:
        existing = get_user_by_email(email, db_path=db_path)
        if existing is not None and not update_password:
            results.append({"email": email, "role": role, "status": "skipped"})
            continue

        raw_password = _resolve_password(email, role, env_var)
        pw_hash = hash_password(raw_password)

        if existing is not None:
            update_user_password(str(existing["id"]), pw_hash, db_path=db_path)
            results.append({"email": email, "role": role, "status": "updated"})
        else:
            insert_user(
                {
                    "id": f"USR-{uuid4().hex[:12].upper()}",
                    "email": email,
                    "full_name": full_name,
                    "password_hash": pw_hash,
                    "role": role,
                    "is_active": True,
                },
                db_path=db_path,
            )
            results.append({"email": email, "role": role, "status": "created"})

    return results


def _print_summary(rows: List[Dict[str, str]]) -> None:
    """Print a clean summary table showing email, role, and status."""
    email_w = max(len("EMAIL"), *(len(r["email"]) for r in rows))
    role_w = max(len("ROLE"), *(len(r["role"]) for r in rows))
    status_w = max(len("STATUS"), *(len(r["status"]) for r in rows))

    header = f"{'EMAIL':<{email_w}}  {'ROLE':<{role_w}}  {'STATUS':<{status_w}}"
    divider = f"{'-' * email_w}  {'-' * role_w}  {'-' * status_w}"
    print(header)
    print(divider)
    for row in rows:
        print(
            f"{row['email']:<{email_w}}  {row['role']:<{role_w}}  {row['status']:<{status_w}}"
        )


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for seeding AegisFIM team accounts."""
    parser = argparse.ArgumentParser(
        description="Seed AegisFIM team user accounts without hardcoded passwords."
    )
    parser.add_argument(
        "--db-path",
        default=None,
        help="Optional SQLite database path (defaults to AEGIS DB_PATH / aegisfim.db).",
    )
    parser.add_argument(
        "--update-password",
        action="store_true",
        help="Reset passwords for accounts that already exist.",
    )
    args = parser.parse_args(argv)

    summary = seed_team_users(
        db_path=args.db_path,
        update_password=args.update_password,
    )
    _print_summary(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
