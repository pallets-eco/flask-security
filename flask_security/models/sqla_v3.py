"""
Copyright 2026-2026 by J. Christopher Wagner (jwag). All rights reserved.
:license: MIT, see LICENSE for more details.


Complete models for all features when using SqlAlchemy.
These are pure sqlalchemy declarative models - so should work with Flask-SQLAlchemy-Lite
as well as just sqlalchemy (such as using a scoped session).

You can change the table names by passing them in to the set_db_info() method.

BE AWARE: Once any version of this is shipped no changes can be made - instead
a new version needs to be created.

This is Version 3:
    - Add support for session protection/tracking
"""

# mypy: disable-error-code="assignment"
# pyright: reportAssignmentType = false, reportIncompatibleVariableOverride=false

from __future__ import annotations

import datetime

from sqlalchemy import (
    String,
    ForeignKey,
    func,
)
from sqlalchemy.ext.declarative import declared_attr
from sqlalchemy.orm import Mapped, mapped_column, relationship

from flask_security import SessionTrackerMixin

from .sqla import FsModels
from .sqla_v2 import (
    FsUserMixin as FsUserMixinV2,
    FsRoleMixin as FsRoleMixinV2,
    FsRefreshTrackerMixin as FsRefreshTrackerMixinV2,
    FsWebAuthnMixin as FsWebauthnMixinV2,
)

FsModels.fs_model_version = 3


class FsRoleMixin(FsRoleMixinV2):
    pass


class FsUserMixin(FsUserMixinV2):
    """User information"""

    # List of current sessions
    @declared_attr
    def session_trackers(cls):
        return relationship("FsSessionTracker", cascade="all, delete, delete-orphan")


class FsWebAuthnMixin(FsWebauthnMixinV2):
    pass


class FsRefreshTrackerMixin(FsRefreshTrackerMixinV2):
    pass


class FsSessionTrackerMixin(SessionTrackerMixin):
    """Session protection/tracking"""

    id: Mapped[int] = mapped_column(primary_key=True)
    fs_uniquifier = mapped_column(String(64), nullable=False)
    session_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    expires_at: Mapped[datetime.datetime] = mapped_column()
    prev_session_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=True, index=True
    )
    prev_expires_at: Mapped[datetime.datetime] = mapped_column(nullable=True)
    create_datetime: Mapped[datetime.datetime] = mapped_column(
        server_default=func.now()
    )
    paa: Mapped[int] = mapped_column(nullable=True)

    @declared_attr
    def user_id(cls) -> Mapped[int]:
        return mapped_column(
            ForeignKey(f"{FsModels.user_table_name}.id", ondelete="CASCADE")
        )
