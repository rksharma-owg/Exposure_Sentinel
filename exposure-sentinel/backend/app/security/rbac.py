"""Role-based access control.

Three roles:
- ``admin``   – can configure / replace / remove API keys, register domains,
                run scans, view everything.
- ``analyst`` – can run scans, view results, create incidents, but cannot
                manage API keys.
- ``viewer``  – read-only access to dashboards and historical scan results.

The principal is extracted from the JWT. A FastAPI dependency
``require_roles(...)`` returns 403 if the caller lacks one of the required
roles.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Iterable, Optional

from fastapi import HTTPException, status


class Role(str, enum.Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


@dataclass(frozen=True)
class Principal:
    user_id: str
    org_id: str
    email: str
    roles: frozenset[Role]

    def has_any(self, roles: Iterable[Role]) -> bool:
        return any(r in self.roles for r in roles)


def require_roles(*roles: Role):
    """FastAPI dependency that enforces RBAC."""
    required = set(roles)

    def _dep(principal: Principal) -> Principal:
        if not principal.has_any(required):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role",
            )
        return principal

    _dep.__name__ = f"require_roles_{'_'.join(r.value for r in roles)}"
    return _dep


def is_admin(principal: Optional[Principal]) -> bool:
    return bool(principal and Role.ADMIN in principal.roles)
