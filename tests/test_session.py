"""
test_session
~~~~~~~~~~~~~~~~

Session protection functionality tests

:copyright: (c) 2026-2026 by J. Christopher Wagner (jwag).
:license: MIT, see LICENSE for more details.

"""

import threading
import time
from datetime import datetime, timedelta, timezone
import json
from unittest import skip

import pytest
from flask_security.forms import ChangePasswordForm
from freezegun import freeze_time
from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column

from flask_security import session_tracker_created
from flask_security.utils import naive_utcnow
from tests.conftest import db_isolation, fake_db_errors, FakeOtherDBError
from tests.test_oauthglue import MockAuthlibFlaskClient
from tests.test_utils import (
    check_signals,
    authenticate,
    init_app_with_options,
    is_authenticated,
)
from tests.test_webauthn import HackWebauthnUtil, reg_first_key

pytestmark = pytest.mark.session_protection()


def test_userdatastore(app, clients):
    datastore = app.security.datastore
    with app.app_context():
        user = datastore.create_user(email="user@example.com", password="password")
        datastore.commit()
        assert user is not None

        expires_at = naive_utcnow() + timedelta(days=1)
        session_tracker, session_id = datastore.create_session_tracker(
            user, expires_at, time.time()
        )
        datastore.commit()
        assert session_tracker is not None
        assert session_id != session_tracker.session_id  # should be hashed value

        sess, user2 = datastore.find_session_tracker(session_id)
        assert sess is not None
        assert user2.fs_uniquifier == user.fs_uniquifier

        datastore.delete_session_tracker(user, session_tracker)
        # datastore.commit()
        # datastore.reload(user)
        assert len(user.session_trackers) == 0


def test_login_logout(app, clients, signals):
    client = clients
    client.post("/login", data={"email": "matt@lp.com", "password": "password"})
    with client.session_transaction() as session:
        sid = session["_sid"]
    check_signals(signals, ["session_tracker_created"])
    assert signals["session_tracker_created"][0]["session_tracker"]
    client.post("/logout")
    with client.session_transaction() as session:
        assert "_sid" not in session
        assert "fs_paa" not in session

    with app.app_context():
        sess, user2 = app.security.datastore.find_session_tracker(sid)
        assert not sess


def test_verify(app, client, signals):
    client.post("/login", data={"email": "matt@lp.com", "password": "password"})
    with client.session_transaction() as session:
        sid = session["_sid"]

    response = client.post("/verify", json=dict(password="password"))
    assert response.status_code == 200
    with client.session_transaction() as session:
        assert session["_sid"]
        assert sid != session["_sid"]
    # should not have created a new session tracker
    check_signals(signals, ["session_regenerated", "session_tracker_created"])


@pytest.mark.unified_signin()
def test_us_verify(app, client, signals):
    client.post("/us-signin", data={"identity": "matt@lp.com", "passcode": "password"})
    with client.session_transaction() as session:
        sid = session["_sid"]

    response = client.post("/us-verify", json=dict(passcode="password"))
    assert response.status_code == 200
    with client.session_transaction() as session:
        assert session["_sid"]
        assert sid != session["_sid"]
    check_signals(signals, ["session_regenerated", "session_tracker_created"])


@pytest.mark.webauthn(webauthn_util_cls=HackWebauthnUtil)
def test_wan_verify(app, client, signals):
    authenticate(client)
    with client.session_transaction() as session:
        sid = session["_sid"]

    passkey = reg_first_key(client)
    response = client.post("wan-verify", json=dict())
    response_url = f'wan-verify/{response.json["response"]["wan_state"]}'
    response = client.post(
        response_url,
        json=dict(credential=json.dumps(passkey["signin"])),
    )
    assert response.status_code == 200
    with client.session_transaction() as session:
        assert session["_sid"]
        assert sid != session["_sid"]
    check_signals(
        signals, ["session_regenerated", "session_tracker_created", "wan_registered"]
    )


@pytest.mark.oauth(oauth=MockAuthlibFlaskClient())
@pytest.mark.settings(oauth_enable=True, freshness=timedelta(hours=1))
def test_oauth_verify(app, client, signals):
    with freeze_time(datetime.now(timezone.utc) + timedelta(hours=-2)):
        authenticate(client)
    with client.session_transaction() as session:
        sid = session["_sid"]
        assert "fs_paa" not in session

    response = client.get("/login/oauth-verify-response/github", follow_redirects=False)
    assert response.status_code == 302
    with client.session_transaction() as session:
        assert session["_sid"]
        assert sid != session["_sid"]
    check_signals(signals, ["session_regenerated", "session_tracker_created"])


@pytest.mark.settings(session_max_age=timedelta(hours=1))
def test_expire(app, clients):
    client = clients
    with freeze_time(datetime.now(timezone.utc) + timedelta(days=-1)):
        response = client.post(
            "/login", json={"email": "matt@lp.com", "password": "password"}
        )
        assert response.status_code == 200
        response = client.get("/profile", json=dict())
        assert response.status_code == 200

    response = client.get("/profile", json=dict())
    assert response.status_code == 401


def test_remember(app, client):
    # Ensure Flask-Login remember cookie still works with session feature
    response = authenticate(client, follow_redirects=False, remember=True)
    client.delete_cookie("session")
    assert not client.get_cookie("session")
    assert client.get_cookie("remember_token")

    # this should magically log us in
    response = client.get("/profile", follow_redirects=True)
    assert b"Profile Page" in response.data

    # Upon magic login - we should have been called and generated a new session tracker
    with client.session_transaction() as session:
        assert session["_sid"]

    # user should have 2 session trackers since they didn't really logout
    with app.app_context():
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert len(user.session_trackers) == 2


@pytest.mark.settings(session_max_age=timedelta(hours=1))
def test_cleanup_expire(app, clients):
    client = clients
    with freeze_time(datetime.now(timezone.utc) + timedelta(days=-1)):
        response = client.post(
            "/login", json={"email": "matt@lp.com", "password": "password"}
        )
        assert response.status_code == 200
        response = client.get("/profile", json=dict())
        assert response.status_code == 200
        with client.session_transaction() as session:
            sid = session["_sid"]

    response = client.get("/profile", json=dict())
    assert response.status_code == 401

    # log in again - expired session tracker should have been deleted
    client.post("/login", json={"email": "matt@lp.com", "password": "password"})
    with client.session_transaction() as session:
        assert sid != session["_sid"]
    with app.app_context():
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert len(user.session_trackers) == 1


def test_session_tracker_cascade(app, datastore):
    if not datastore.session_tracker_model:
        skip(
            f"No SessionTracker model defined for datastore:"
            f" {datastore.__class__.__name__}"
        )
    init_app_with_options(app, datastore)

    with app.app_context():
        user = datastore.find_user(email="matt@lp.com")
        expires_at = app.security.datetime_factory() - timedelta(days=1)
        sess_tracker, session_id = datastore.create_session_tracker(
            user=user, expires_at=expires_at, paa=time.time()
        )
        datastore.commit()
        assert len(user.session_trackers) == 1
        assert datastore.find_session_tracker(session_id, load_user=False)

        # delete user
        datastore.delete_user(user)
        datastore.commit()
        user = datastore.find_user(email="matt@lp.com")
        assert not user

        sess_tracker, _ = datastore.find_session_tracker(session_id, load_user=False)
        assert not sess_tracker


class _T1SessionTrackerMixin:
    locale: Mapped[str] = mapped_column(String(64))

    def check_session(self, user):
        if self.locale == "south pole":
            return "too cold"
        return None


@pytest.mark.app_settings(TESTING_SESSION_MIXIN=_T1SessionTrackerMixin)
def test_session_extend(app, client, get_message):
    # Test adding field to session and checking it at auth time
    @session_tracker_created.connect_via(app)
    def on(app, user, session_tracker):
        if user.has_role("admin"):
            session_tracker.locale = "home"
        else:
            session_tracker.locale = "south pole"

    client.post("/login", data={"email": "matt@lp.com", "password": "password"})
    assert is_authenticated(client, get_message)
    client.post("/logout")

    client.post("/login", data={"email": "joe@lp.com", "password": "password"})
    assert not is_authenticated(client, get_message)


@pytest.mark.changeable()
@pytest.mark.settings(session_strict=True)
def test_grace(app, clients, get_message, signals):
    # Test that after change password can use either new or old session_id
    authenticate(clients, follow_redirects=False, remember=False)
    assert not clients.get_cookie("remember_token")

    with clients.session_transaction() as sess:
        orig_sid = sess.get("_sid")

    clients.post(
        "/change",
        data={
            "password": "password",
            "new_password": "new strong password",
            "new_password_confirm": "new strong password",
        },
        follow_redirects=True,
    )
    with clients.session_transaction() as sess:
        assert orig_sid != sess.get("_sid")

    assert is_authenticated(clients, get_message)
    headers = {"Accept": "application/json"}
    response = clients.get("/fresh", headers=headers)
    assert response.status_code == 200

    # old session id should also work - but not be 'fresh'
    with clients.session_transaction() as sess:
        sess["_sid"] = orig_sid
    assert is_authenticated(clients, get_message)
    headers = {"Accept": "application/json"}
    response = clients.get("/fresh", headers=headers)
    assert response.status_code == 401


@pytest.mark.changeable()
@pytest.mark.settings(session_strict=True, session_grace_age=timedelta(seconds=10))
def test_grace_expire(app, client, get_message):
    # Test that after change password old session_id only usable for a short while
    with freeze_time(datetime.now(timezone.utc) + timedelta(days=-1)):
        authenticate(client, follow_redirects=False, remember=False)
        assert not client.get_cookie("remember_token")

    with client.session_transaction() as sess:
        orig_sid = sess.get("_sid")

    with freeze_time(datetime.now(timezone.utc) + timedelta(seconds=-20)):
        client.post(
            "/change",
            data={
                "password": "password",
                "new_password": "new strong password",
                "new_password_confirm": "new strong password",
            },
            follow_redirects=True,
        )
        with client.session_transaction() as sess:
            assert orig_sid != sess.get("_sid")

        assert is_authenticated(client, get_message)

    # old session id should no longer work
    with client.session_transaction() as sess:
        sess["_sid"] = orig_sid
    assert not is_authenticated(client, get_message)


@pytest.mark.changeable()
@pytest.mark.settings(
    session_strict=True,
    session_grace_age=timedelta(days=1),
    session_max_age=timedelta(hours=12),
)
def test_grace_expire_min(app, client, get_message):
    # Test that if grace period would be longer than current expiration that
    # we clamp it to the current expiration. Not likely given default config times
    # but possible

    # generate session with about 6 hours until expire
    # which should limit grace to also 6 hours (rather than a day)
    with freeze_time(datetime.now(timezone.utc) + timedelta(hours=-6)):
        authenticate(client, follow_redirects=False, remember=False)
        with client.session_transaction() as sess:
            orig_sid = sess.get("_sid")
        assert not client.get_cookie("remember_token")
        client.post(
            "/change",
            data={
                "password": "password",
                "new_password": "new strong password",
                "new_password_confirm": "new strong password",
            },
            follow_redirects=True,
        )
        assert is_authenticated(client, get_message)

    # now run with time 9 hours in future
    with freeze_time(datetime.now(timezone.utc) + timedelta(hours=9)):
        # old session id should no longer work
        with client.session_transaction() as sess:
            sess["_sid"] = orig_sid
        assert not is_authenticated(client, get_message)


def test_old_session(app, client, get_message):
    # old sessions (w/o our session ID) and not-strict should succeed
    authenticate(client, follow_redirects=False, remember=False)
    with client.session_transaction() as sess:
        sess.pop("_sid", None)
    assert is_authenticated(client, get_message)


@pytest.mark.settings(session_strict=True)
def test_old_session_strict(app, client, get_message):
    # old sessions (w/o our session ID) and strict should fail
    authenticate(client, follow_redirects=False, remember=False)
    with client.session_transaction() as sess:
        sess.pop("_sid", None)
    assert not is_authenticated(client, get_message)


def test_user_reset(app, client, get_message):
    authenticate(client, email="gal@lp.com")
    with app.app_context():
        user = app.security.datastore.find_user(email="gal@lp.com")
        app.security.datastore.reset_user_access(user)
        app.security.datastore.commit()
    assert not is_authenticated(client, get_message)


class MyChangeForm(ChangePasswordForm):
    test_barrier = threading.Barrier(2)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

    def validate(self, **kwargs):
        res = super().validate(**kwargs)
        MyChangeForm.test_barrier.wait(5)
        return res


@pytest.mark.changeable()
@pytest.mark.parametrize("app", db_isolation, indirect=True)
@pytest.mark.app_settings(
    sqlite_use_tempfile=True,
)
@pytest.mark.settings(change_password_form=MyChangeForm)
def test_racing_session(app, clients):
    """
    Test the atomic increment of session ID.
    This is done using an atomic update at the datastore level.
    In the case the loser should NOT get a new cookie - but its old
    session cookie should still work (due to grace period)
    """
    from concurrent.futures import ThreadPoolExecutor

    def change(client):
        data = {
            "password": "password",
            "new_password": "awesome password",
            "new_password_confirm": "awesome password",
        }
        return client.post("/change", json=data)

    clients.post("/login", data={"email": "matt@lp.com", "password": "password"})
    session_cookie = clients.get_cookie("session")
    with clients.session_transaction() as sess:
        orig_sid = sess.get("_sid")

    def race_request():
        with app.test_client() as client:
            client.set_cookie(session_cookie.key, session_cookie.value)
            response = change(client)
            with client.session_transaction() as sess:
                rsid = sess.get("_sid")
            assert response.status_code in [200, 409]
            return response.status_code, response.get_json(), rsid

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(race_request) for _ in range(2)]
        raced = [future.result(timeout=25) for future in futures]

    """
    with app.test_request_context("/"):
        import sqlite3
        from contextlib import closing
        db = app.security.datastore.db
        with closing(sqlite3.connect(db.database.database)) as con:
            print(f"SQLITE direct {con.execute(
            "select session_id from FsSessionTracker").fetchall()}")
    """

    # one sid should be equal to old and one shouldn't
    sids = [sid for _, _, sid in raced]
    assert orig_sid in sids
    assert not all(s == orig_sid for s in sids)

    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert len(user.session_trackers) == 1


@pytest.mark.parametrize("exc", fake_db_errors)
@pytest.mark.changeable()
@pytest.mark.app_settings(propagate_exceptions=False)
def test_conflict_returns_409(app, client, monkeypatch, exc):
    from sqlalchemy.exc import OperationalError

    ds = app.security.datastore
    real_flush = ds.db.session.flush
    armed = {"on": False}

    def flaky_flush():
        if armed["on"]:
            armed["on"] = False  # fail once, then behave normally
            raise OperationalError("FLUSH", None, exc("could not serialize access"))
        return real_flush()

    monkeypatch.setattr(ds.db.session, "flush", flaky_flush)

    authenticate(client)
    armed["on"] = True

    data = {
        "password": "password",
        "new_password": "awesome password",
        "new_password_confirm": "awesome password",
    }
    code = 500 if exc is FakeOtherDBError else 409
    desc = b"Internal" if exc is FakeOtherDBError else b"Conflict"

    response = client.post("/change", data=data)
    assert response.status_code == code
    assert desc in response.data

    # JSON client
    armed["on"] = True
    response = client.post("/change", json=data)
    assert response.status_code == code
    # internal server errors aren't JSON by default
    assert response.is_json if exc is not FakeOtherDBError else True

    # the session must still be usable (no PendingRollbackError leaking out)
    resp = client.get("/profile")
    assert resp.status_code == 200
