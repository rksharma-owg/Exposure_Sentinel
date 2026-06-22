"""User & Organization models.

We use passlib bcrypt for password hashing. Passwords are stored as bcrypt
hashes; we never log them, never return them via the API, and the redaction
layer masks them in any audit output.
"""
from __future__ import annotations

import enum
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum as SAEnum,
    ForeignKey,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.security.rbac import Role


class _RoleEnum(str, enum.Enum):
    ADMIN = Role.ADMIN.value
    ANALYST = Role.ANALYST.value
    VIEWER = Role.VIEWER.value


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    retention_days: Mapped[int] = mapped_column(default=30)
    scan_quota_per_week: Mapped[int] = mapped_column(default=10)

    users: Mapped[list["UserOrganization"]] = relationship(back_populates="org")


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))  # bcrypt
    full_name: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    is_superadmin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    orgs: Mapped[list["UserOrganization"]] = relationship(back_populates="user")


class UserOrganization(Base):
    __tablename__ = "user_organizations"
    __table_args__ = (UniqueConstraint("user_id", "org_id", name="uq_user_org"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    role: Mapped[_RoleEnum] = mapped_column(SAEnum(_RoleEnum, name="user_role"))

    user: Mapped[User] = relationship(back_populates="orgs")
    org: Mapped[Organization] = relationship(back_populates="users")
