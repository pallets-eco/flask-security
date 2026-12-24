"""
Copyright 2026-2026 by J. Christopher Wagner (jwag). All rights reserved.
:license: MIT, see LICENSE for more details.


Complete models for all features when using Flask-SqlAlchemy

BE AWARE: Once any version of this is shipped no changes can be made - instead
a new version needs to be created.

This is Version 5:
    - Add support for session protection
"""

import datetime

# mypy: disable-error-code="assignment"
# pyright: reportAssignmentType = false, reportIncompatibleVariableOverride=false

from sqlalchemy import (
    ForeignKey,
    String,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.ext.declarative import declared_attr

from flask_security import SessionTrackerMixin

from .fsqla import FsModels
from .fsqla_v4 import (
    FsUserMixin as FsUserMixinV4,
    FsRoleMixin as FsRoleMixinV4,
    FsWebAuthnMixin as FsWebAuthnMixinV4,
    FsRefreshTrackerMixin as FsRefreshTrackerMixinV4,
)

FsModels.fs_model_version = 5


class FsRoleMixin(FsRoleMixinV4):
    pass


class FsWebAuthnMixin(FsWebAuthnMixinV4):
    pass


class FsUserMixin(FsUserMixinV4):
    """User information"""

    @declared_attr
    def session_trackers(cls):
        return relationship("FsSessionTracker", cascade="all, delete, delete-orphan")


class FsRefreshTrackerMixin(FsRefreshTrackerMixinV4):
    pass


class FsSessionTrackerMixin(SessionTrackerMixin):
    """Session protection/tracking"""

    id: Mapped[int] = mapped_column(primary_key=True)
    fs_uniquifier = mapped_column(String(64), nullable=False)
    session_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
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
