"""python -m app.cli seed   -> idempotent RBAC seed"""
import sys

from app.core.db import SessionLocal
from app.core.rbac import seed_rbac


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "seed":
        with SessionLocal() as db:
            seed_rbac(db)
        print("RBAC seeded")
    else:
        sys.exit("usage: python -m app.cli seed")


if __name__ == "__main__":
    main()
