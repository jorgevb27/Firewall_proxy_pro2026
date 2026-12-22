"""`fwpro-admin`: bootstrap tasks that must work before anyone can log in."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from ipaddress import IPv4Network

from sqlalchemy import select

from fwpro.core.config import get_settings
from fwpro.database import settings as settings_repo
from fwpro.database.models import User
from fwpro.database.session import make_engine, make_session_factory
from fwpro.security.passwords import hash_password
from fwpro.security.rbac import Role
from fwpro.state.models import FirewallSettings


def _session():
    return make_session_factory(make_engine(get_settings().database_url))()


def cmd_create_user(args: argparse.Namespace) -> None:
    password = os.environ.get("FWPRO_NEW_PASSWORD") or getpass.getpass("Password (min 12 chars): ")
    with _session() as s:
        if s.scalar(select(User).where(User.username == args.username)):
            sys.exit(f"user {args.username} already exists")
        s.add(User(username=args.username, full_name=args.full_name, role=args.role, password_hash=hash_password(password)))
        s.commit()
    print(f"user {args.username} created with role {args.role}")


def cmd_init_firewall(args: argparse.Namespace) -> None:
    with _session() as s:
        if settings_repo.get_raw(s, settings_repo.FIREWALL) is not None and not args.force:
            sys.exit("firewall settings already exist (use --force to overwrite)")
        fw = FirewallSettings(management_cidrs=[IPv4Network(c) for c in args.mgmt_cidr])
        settings_repo.put_model(s, settings_repo.FIREWALL, fw)
        s.commit()
    print("firewall settings initialised; management access from:", ", ".join(args.mgmt_cidr))


def cmd_seed_applications(_: argparse.Namespace) -> None:
    from sqlalchemy import func

    from fwpro.applications.catalog import BUILTIN
    from fwpro.database.models import ApplicationRow

    with _session() as s:
        existing = {r.spec.get("name") for r in s.scalars(select(ApplicationRow))}
        next_id = (s.scalar(select(func.max(ApplicationRow.id))) or 0) + 1
        added = []
        for app in BUILTIN:
            if app.name not in existing:
                s.add(ApplicationRow(id=next_id, spec=app.model_dump(mode="json")))
                next_id += 1
                added.append(app.name)
        s.commit()
    print("added:", ", ".join(added) or "nothing (all present)")


def cmd_rotate_secrets(_: argparse.Namespace) -> None:
    """Re-encrypt every stored credential with the first key of FWPRO_SECRETS_KEY(_FILE)."""
    from fwpro.core.secretbox import SecretBox, SecretBoxError
    from fwpro.database.models import NotificationChannelRow

    box = SecretBox.from_settings(get_settings())
    done = failed = 0
    with _session() as s:
        rows = [(r, "secret_enc") for r in s.scalars(select(NotificationChannelRow)) if r.secret_enc]
        rows += [(u, "mfa_secret_enc") for u in s.scalars(select(User)) if u.mfa_secret_enc]
        for obj, attr in rows:
            try:
                setattr(obj, attr, box.rotate(getattr(obj, attr)))
                done += 1
            except SecretBoxError:
                failed += 1
        s.commit()
    print(f"re-encrypted {done} credentials" + (f"; {failed} could not be decrypted with any key" if failed else ""))
    if failed:
        sys.exit(1)


def cmd_reset_mfa(args: argparse.Namespace) -> None:
    """Emergency access: remove a user's MFA (e.g. the only superadmin lost the authenticator)."""
    with _session() as s:
        u = s.scalar(select(User).where(User.username == args.username))
        if u is None:
            sys.exit(f"no user {args.username}")
        u.mfa_enabled, u.mfa_secret_enc, u.mfa_recovery, u.mfa_last_step = False, None, [], None
        u.token_version += 1
        from fwpro.audit import service as audit

        audit.record(s, username="fwpro-admin", action="user.mfa_reset", target=f"user:{u.username}", detail="console")
        s.commit()
    print(f"MFA removed for {args.username}; they must enroll again if the policy requires it")


def cmd_set_password(args: argparse.Namespace) -> None:
    """Emergency access: forgotten password. Ends the user's sessions and clears the lockout."""
    password = os.environ.get("FWPRO_NEW_PASSWORD") or getpass.getpass("New password (min 12 chars): ")
    with _session() as s:
        u = s.scalar(select(User).where(User.username == args.username))
        if u is None:
            sys.exit(f"no user {args.username}")
        try:
            u.password_hash = hash_password(password)
        except ValueError as exc:
            sys.exit(str(exc))
        u.failed_logins, u.locked_until = 0, None
        u.token_version += 1
        from fwpro.audit import service as audit

        audit.record(s, username="fwpro-admin", action="user.password_reset", target=f"user:{u.username}", detail="console")
        s.commit()
    print(f"password changed for {args.username}; their sessions were closed")


def cmd_migrate(_: argparse.Namespace) -> None:
    from alembic import command
    from alembic.config import Config

    cfg = Config(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "alembic.ini"))
    command.upgrade(cfg, "head")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="fwpro-admin")
    sub = parser.add_subparsers(required=True)

    p = sub.add_parser("create-user", help="create a user (password from prompt or FWPRO_NEW_PASSWORD)")
    p.add_argument("username")
    p.add_argument("--role", choices=[r.value for r in Role], default=Role.SUPERADMIN.value)
    p.add_argument("--full-name", default="")
    p.set_defaults(func=cmd_create_user)

    p = sub.add_parser("init-firewall", help="create the initial firewall settings")
    p.add_argument("--mgmt-cidr", action="append", required=True, help="network allowed to manage the gateway (repeatable)")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_init_firewall)

    p = sub.add_parser("seed-applications", help="load the built-in application signatures (keeps existing ones)")
    p.set_defaults(func=cmd_seed_applications)

    p = sub.add_parser("rotate-secrets", help="re-encrypt stored credentials with the first key of the secrets key file")
    p.set_defaults(func=cmd_rotate_secrets)

    p = sub.add_parser("reset-mfa", help="remove a user's MFA (console emergency access)")
    p.add_argument("username")
    p.set_defaults(func=cmd_reset_mfa)

    p = sub.add_parser("set-password", help="set a user's password (prompt or FWPRO_NEW_PASSWORD)")
    p.add_argument("username")
    p.set_defaults(func=cmd_set_password)

    p = sub.add_parser("migrate", help="apply database migrations")
    p.set_defaults(func=cmd_migrate)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
