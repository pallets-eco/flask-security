"""
flask_security.session
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Flask-Security session protection feature

:copyright: (c) 2026-2026 by J. Christopher Wagner (jwag).
:license: MIT, see LICENSE for more details.

Sessions to do:
- provide way to delete all but callers session
- CLI support to list sessions?
- signal on delete?
- possible mark all sessions as non-fresh on certain acct changes such as two-factor etc
- SID on pre-two-factor then change?
- regenerate SID on second factor setup?
- some built-in checks? same user-agent? same IP?
- Idle timeout (watch for too many Db writes)
- Max active sessions?
- General: do a try/except in _view_commit and raise Conflict...
"""

from __future__ import annotations

import hashlib

from flask import session, after_this_request, current_app

from .signals import session_tracker_created, session_regenerated
from .model_mixins import SessionTrackerMixin, UserMixin
from .proxies import _security, _datastore
from .utils import (
    _config_value as cv,
    get_request_attr,
    set_request_attr,
    _view_commit,
)


def session_regenerate(
    user: UserMixin,
    sess_tracker: SessionTrackerMixin | None = None,
    paa: int | float = 0,
) -> bool:
    """Change session id leaving other session tracking info intact.
    Caller must commit datastore if necessary
    """
    if not sess_tracker:
        sess_tracker = get_request_attr("fs_session_tracker")
    if not sess_tracker:
        return False

    if cv("SESSION_GRACE_AGE").total_seconds() > 0:
        grace_expires_at = _security.datetime_factory() + cv("SESSION_GRACE_AGE")
        if grace_expires_at > sess_tracker.expires_at:
            grace_expires_at = sess_tracker.expires_at
        new_session_id = _datastore.regenerate_session_tracker(
            user,
            sess_tracker,
            prev_session_id=sess_tracker.session_id,
            prev_expires_at=grace_expires_at,
            paa=int(paa),
        )
    else:
        new_session_id = _datastore.regenerate_session_tracker(user, sess_tracker, paa)
    if new_session_id:
        session[cv("SESSION_ID_NAME")] = new_session_id

        session_regenerated.send(
            current_app._get_current_object(),  # type: ignore
            _async_wrapper=current_app.ensure_sync,
            session_tracker=sess_tracker,
        )
        return True
    # this can only be false if we lost a race to regenerate - and so we
    # just don't set a new session id - user will still be able to use old cookie
    # during grace period.
    return False


def _loaded_from_remember(app, user, **data):
    # In the case of Flask-Login automatically re-loading a user from
    # the remember cookie - we want to setup a new session just as login does
    # This is called from Flask-Login signal
    setup_new_session_tracker(user)


def setup_new_session_tracker(
    user: UserMixin, paa: int | float = 0
) -> SessionTrackerMixin:
    # Create a new session tracker and install it in request context and
    # session

    # cleanup expired session trackers
    _datastore.cleanup_session_trackers(user)

    expires_at = _security.datetime_factory() + cv("SESSION_MAX_AGE")
    sess_tracker, session_id = _datastore.create_session_tracker(user, expires_at, paa)
    set_request_attr("fs_session_tracker", sess_tracker)
    session[cv("SESSION_ID_NAME")] = session_id
    after_this_request(_view_commit)

    session_tracker_created.send(
        current_app._get_current_object(),  # type: ignore
        _async_wrapper=current_app.ensure_sync,
        user=user,
        session_tracker=sess_tracker,
    )
    return sess_tracker


def hash_session_id(sid: str) -> str:
    # hash using a fast non-salted hash. The session ID has plenty of entropy.
    # The benefit of hashing is that if the DB gets exposed - there won't be
    # all the valid session IDs.
    return hashlib.sha256(sid.encode()).hexdigest()
