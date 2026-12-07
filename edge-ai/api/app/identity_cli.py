"""Manage EdgeGuard operator accounts (run inside the API container).

  python -m app.identity_cli create <username> --role analyst|responder|admin|viewer
  python -m app.identity_cli list
  python -m app.identity_cli set-role <username> <role>
  python -m app.identity_cli disable <username>      # also ends its sessions
  python -m app.identity_cli enable <username>
  python -m app.identity_cli reset-password <username>
  python -m app.identity_cli reset-mfa <username>    # new TOTP secret, ends sessions
  python -m app.identity_cli unlock <username>
  python -m app.identity_cli audit [--limit 50]

Passwords are read from the terminal (never from arguments, so they do not
end up in shell history). create/reset-mfa print the TOTP setup key ONCE:
add it to an authenticator app, then log in with the 6-digit code.
"""

import argparse
import asyncio
import getpass
import sys

from app import identity
from app.integrations import db


def read_password() -> str:
    first = getpass.getpass("New password (min 12 chars): ")
    if first != getpass.getpass("Repeat password: "):
        sys.exit("passwords do not match")
    return identity.check_password(first)


def show_totp(username: str, secret: str) -> None:
    print("\nTOTP setup key (shown once, add it to your authenticator app):")
    print(f"  key: {secret}")
    print(f"  uri: {identity.otpauth_uri(username, secret)}")
    print("Then log in with username + password + the 6-digit code.\n")


async def _one(sql: str, args: tuple) -> int:
    async with await db._connect() as conn:
        cur = await conn.execute(sql, args)
        await conn.commit()
        return cur.rowcount


async def end_sessions(username: str) -> int:
    return await _one(
        "UPDATE edgeguard_sessions SET revoked_at=now() WHERE revoked_at IS NULL AND user_id=(SELECT id FROM edgeguard_users WHERE username=%s)",
        (username,),
    )


async def main(argv: list[str]) -> None:
    ap = argparse.ArgumentParser(prog="python -m app.identity_cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("username")
    c.add_argument("--role", required=True, choices=identity.ROLES)
    sub.add_parser("list")
    r = sub.add_parser("set-role")
    r.add_argument("username")
    r.add_argument("role", choices=identity.ROLES)
    for name in ("disable", "enable", "reset-password", "reset-mfa", "unlock"):
        sub.add_parser(name).add_argument("username")
    a = sub.add_parser("audit")
    a.add_argument("--limit", type=int, default=50)
    args = ap.parse_args(argv)

    await identity.init_schema()
    name = getattr(args, "username", None)
    if name:
        name = identity.check_username(name)

    if args.cmd == "create":
        user = await identity.create_user(name, read_password(), args.role)
        print(f"created {user['username']} ({user['role']})")
        show_totp(user["username"], user["totp_secret"])
        return
    if args.cmd == "list":
        async with await db._connect() as conn:
            cur = await conn.execute(
                """SELECT u.username,u.role,u.disabled,u.locked_until,u.created_at,
                          (SELECT count(*) FROM edgeguard_sessions s WHERE s.user_id=u.id
                             AND s.revoked_at IS NULL AND s.expires_at>now())
                     FROM edgeguard_users u ORDER BY u.username"""
            )
            rows = await cur.fetchall()
        print(f"{'username':20} {'role':10} {'state':10} sessions  created")
        for u, role, disabled, locked, created, sessions in rows:
            state = "disabled" if disabled else "locked" if locked else "active"
            print(f"{u:20} {role:10} {state:10} {sessions:8}  {created:%Y-%m-%d}")
        return
    if args.cmd == "audit":
        async with await db._connect() as conn:
            cur = await conn.execute(
                "SELECT at,event,username,client_ip,detail FROM edgeguard_auth_audit ORDER BY id DESC LIMIT %s",
                (max(1, min(args.limit, 1000)),),
            )
            for at, event, user, ip, detail in await cur.fetchall():
                print(f"{at:%Y-%m-%d %H:%M:%S} {event:18} {user:16} {ip:16} {detail}")
        return

    if args.cmd == "set-role":
        n = await _one("UPDATE edgeguard_users SET role=%s, updated_at=now() WHERE username=%s", (args.role, name))
        detail = {"role": args.role}
    elif args.cmd == "disable":
        n = await _one("UPDATE edgeguard_users SET disabled=true, updated_at=now() WHERE username=%s", (name,))
        detail = {"sessions_ended": await end_sessions(name)}
    elif args.cmd == "enable":
        n = await _one("UPDATE edgeguard_users SET disabled=false, updated_at=now() WHERE username=%s", (name,))
        detail = {}
    elif args.cmd == "unlock":
        n = await _one(
            "UPDATE edgeguard_users SET locked_until=NULL, failed_attempts=0, updated_at=now() WHERE username=%s",
            (name,),
        )
        detail = {}
    elif args.cmd == "reset-password":
        n = await _one(
            "UPDATE edgeguard_users SET password_hash=%s, updated_at=now() WHERE username=%s",
            (identity.hash_password(read_password()), name),
        )
        detail = {"sessions_ended": await end_sessions(name)}
    else:  # reset-mfa
        secret = identity.new_totp_secret()
        n = await _one(
            "UPDATE edgeguard_users SET totp_secret=%s, last_totp_step=0, updated_at=now() WHERE username=%s",
            (secret, name),
        )
        detail = {"sessions_ended": await end_sessions(name)}
        if n:
            show_totp(name, secret)
    if not n:
        sys.exit(f"no such user: {name}")
    await identity.audit(args.cmd.replace("-", "_"), name, via="cli", **detail)
    print(f"{args.cmd}: {name} ok {detail or ''}")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
