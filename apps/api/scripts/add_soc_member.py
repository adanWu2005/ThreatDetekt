"""Give an existing Supabase Auth user a SOC role so they can sign in to the War Room.

    python scripts/add_soc_member.py you@example.com SOC_ADMIN

Create the user first in the Supabase dashboard (Authentication -> Users -> Add user, tick
"Auto Confirm User"). The password is set there; this script never sees or prints it.
Re-running with another role changes the user's role.
"""

from __future__ import annotations

import asyncio
import sys
from typing import get_args

import asyncpg

from app.auth.deps import SocRole
from app.config import get_settings


async def main(email: str, role: str) -> int:
    if role not in get_args(SocRole):
        print(f"role must be one of: {', '.join(get_args(SocRole))}", file=sys.stderr)
        return 2
    settings = get_settings()
    conn = await asyncpg.connect(settings.database_url.get_secret_value(), statement_cache_size=0)
    try:
        user = await conn.fetchrow("SELECT id, email FROM auth.users WHERE lower(email) = lower($1)", email)
        if user is None:
            print(f"No Supabase user with email {email!r}. Create it in the dashboard first "
                  "(Authentication -> Users -> Add user).", file=sys.stderr)
            return 1
        await conn.execute(
            "INSERT INTO soc_members (user_id, email, role) VALUES ($1, $2, $3::soc_role) "
            "ON CONFLICT (user_id) DO UPDATE SET role = EXCLUDED.role, email = EXCLUDED.email",
            user["id"], user["email"], role)
        print(f"{user['email']} is now {role}")
        return 0
    finally:
        await conn.close()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(asyncio.run(main(sys.argv[1], sys.argv[2])))
