"""
flask_security.datastore
~~~~~~~~~~~~~~~~~~~~~~~~

This module contains an user datastore classes.

:copyright: (c) 2012 by Matt Wright.
:copyright: (c) 2019-2026 by J. Christopher Wagner (jwag).
:license: MIT, see LICENSE for more details.
"""

from __future__ import annotations

import secrets
from datetime import datetime
import json
import typing as t
import uuid
from copy import copy

from .session import hash_session_id

from .model_mixins import (
    UserMixin,
    RoleMixin,
    WebAuthnMixin,
    RefreshTrackerMixin,
    SessionTrackerMixin,
)
from .utils import DatastoreConflict, _config_value as cv

if t.TYPE_CHECKING:  # pragma: no cover
    import flask_sqlalchemy
    import flask_sqlalchemy_lite
    import mongoengine
    import sqlalchemy.orm.scoping


class Datastore:
    def __init__(self, db):
        self.db = db

    def commit(self):
        pass

    def put(self, model):
        raise NotImplementedError

    def delete(self, model):
        raise NotImplementedError

    def reload(self, model):
        # Some ORMs (mongoengine, sqlalchemy, peewee) don't update in-memory objects if
        # referenced fields are deleted/modified. Code must reload() explicitly.
        pass


try:
    import sqlalchemy.types as types

    class AsaList(types.TypeDecorator):
        """
        SQL-like DBs don't have a List type - so do that here by converting to a comma
        separate string.
        For SQLAlchemy-based datastores, this can be used as::

            Column(MutableList.as_mutable(AsaList()), nullable=True)
        """

        impl = types.UnicodeText

        def process_bind_param(self, value, dialect):
            # produce a string from an iterable
            try:
                return ",".join(value)
            except TypeError:
                return value

        def process_result_value(self, value, dialect):
            if value:
                return value.split(",")
            return []

except ImportError:  # pragma: no cover

    class AsaList:  # type: ignore
        """
        SQL-like DBs don't have a List type - so do that here by converting to a comma
        separate string.
        For SQLAlchemy-based datastores, this can be used as::

            Column(MutableList.as_mutable(AsaList()), nullable=True)
        """

        pass


class SQLAlchemyDatastore(Datastore):
    def commit(self):
        self.db.session.commit()

    def put(self, model):
        self.db.session.add(model)
        return model

    def delete(self, model):
        self.db.session.delete(model)

    def reload(self, model):
        self.db.session.flush()
        self.db.session.refresh(model)


class MongoEngineDatastore(Datastore):
    def put(self, model):
        model.save()
        return model

    def delete(self, model):
        model.delete()

    def reload(self, model):
        model.reload()


class PeeweeDatastore(Datastore):
    def put(self, model):
        model.save()
        return model

    def delete(self, model):
        model.delete_instance(recursive=True)

    def reload(self, model):
        if isinstance(model, UserMixin):
            pkid = getattr(model, model.get_pk_name())
        else:
            pkid = model.get_id()
        return type(model).get_by_id(pkid)


class UserDatastore:
    """Abstracted user datastore.

    :param user_model: A user model class definition
    :param role_model: A role model class definition
    :param webauthn_model: A model used to store webauthn registrations
    :param refresh_tracker_model: A model used to track refresh tokens
    :param session_tracker_model: A model used to track sessions

    .. important::
        For mutating operations, the user/role will be added to the
        datastore (by calling self.put(<object>). If the datastore is session based
        (such as for SQLAlchemyDatastore) it is up to caller to actually
        commit the transaction by calling datastore.commit().


    .. note::
        You must implement get_user_mapping in your WebAuthn model
        if your User model doesn't have a primary key Column called 'id'
    """

    def __init__(
        self,
        user_model: t.Type[UserMixin],
        role_model: t.Type[RoleMixin],
        webauthn_model: t.Type[WebAuthnMixin] | None = None,
        refresh_tracker_model: t.Type[RefreshTrackerMixin] | None = None,
        session_tracker_model: t.Type[SessionTrackerMixin] | None = None,
    ):
        self.user_model = user_model
        self.role_model = role_model
        self.webauthn_model = webauthn_model
        self.refresh_tracker_model = refresh_tracker_model
        self.session_tracker_model = session_tracker_model

    if t.TYPE_CHECKING:  # pragma: no cover
        # These are available from a DataStore implementation
        def delete(self, model):
            pass

        def put(self, model):
            pass

        def commit(self):
            pass

        def reload(self, model):
            pass

    def _prepare_role_modify_args(self, role: str | RoleMixin) -> RoleMixin | None:
        if isinstance(role, str):
            return self.find_role(role)
        return role

    def _prepare_create_user_args(self, **kwargs):
        kwargs.setdefault("active", True)
        roles = copy(kwargs.get("roles", []))
        for i, role in enumerate(roles):
            rn = role.name if isinstance(role, self.role_model) else role
            # see if the role exists
            roles[i] = self.find_role(rn)
        kwargs["roles"] = roles
        kwargs.setdefault("fs_uniquifier", uuid.uuid4().hex)
        if hasattr(self.user_model, "fs_token_uniquifier"):
            kwargs.setdefault("fs_token_uniquifier", uuid.uuid4().hex)
        if hasattr(self.user_model, "fs_webauthn_user_handle"):
            kwargs.setdefault("fs_webauthn_user_handle", uuid.uuid4().hex)

        return kwargs

    def get_token_uniquifier_name(self) -> str:
        """Returns the user's token uniquifier attribute name."""
        if hasattr(self.user_model, "fs_token_uniquifier"):
            return "fs_token_uniquifier"
        else:
            return "fs_uniquifier"

    def find_user(
        self, case_insensitive: bool = False, **kwargs: t.Any
    ) -> UserMixin | None:
        """Returns a user matching the provided parameters.
        A single kwarg will be popped and used to filter results. This should
        be a unique/primary key in the User model since only a single result is
        returned.
        """
        raise NotImplementedError

    def find_role(self, role: str) -> RoleMixin | None:
        """Returns a role matching the provided name."""
        raise NotImplementedError

    def add_role_to_user(self, user: UserMixin, role: RoleMixin | str) -> bool:
        """Adds a role to a user.

        :param user: The user to manipulate.
        :param role: The role to add to the user. Can be a Role object or
            string role name
        :return: True if role was added, False if role already existed.
        """
        if not (role_obj := self._prepare_role_modify_args(role)):
            raise ValueError(f"Role: {role} doesn't exist")
        if role_obj not in user.roles:
            user.roles.append(role_obj)
            self.put(user)
            return True
        return False

    def remove_role_from_user(self, user: UserMixin, role: RoleMixin | str) -> bool:
        """Removes a role from a user.

        :param user: The user to manipulate. Can be an User object or email
        :param role: The role to remove from the user. Can be a Role object or
            string role name
        :return: True if role was removed, False if role doesn't exist or user didn't
            have role.
        """
        rv = False
        role_obj = self._prepare_role_modify_args(role)
        if role_obj in user.roles:
            rv = True
            user.roles.remove(role_obj)
            self.put(user)
        return rv

    def add_permissions_to_role(
        self, role: RoleMixin | str, permissions: set | list | tuple | str
    ) -> bool:
        """Add one or more permissions to role.

        :param role: The role to modify. Can be a Role object or
            string role name
        :param permissions: a set, list, tuple or comma separated string.
        :return: True if permissions added, False if role doesn't exist.

        Caller must commit to DB.

        .. versionadded:: 4.0.0
        """

        rv = False
        if role_obj := self._prepare_role_modify_args(role):
            rv = True
            current_perms = role_obj.get_permissions()
            if isinstance(permissions, set) or isinstance(permissions, tuple):
                permissions = list(permissions)
            elif isinstance(permissions, str):
                permissions = [p.strip() for p in permissions.split(",")]
            # always give a list to DB - some (e.g. Mongo) only take list/tuple
            role_obj.permissions = list(current_perms.union(set(permissions)))
            self.put(role_obj)
        return rv

    def remove_permissions_from_role(
        self, role: RoleMixin | str, permissions: set | list | tuple | str
    ) -> bool:
        """Remove one or more permissions from a role.

        :param role: The role to modify. Can be a Role object or
            string role name
        :param permissions: a set, list, tuple or a comma separated string.
        :return: True if permissions removed, False if role doesn't exist.

        Caller must commit to DB.

        .. versionadded:: 4.0.0
        """

        rv = False
        if role_obj := self._prepare_role_modify_args(role):
            rv = True
            current_perms = role_obj.get_permissions()
            if isinstance(permissions, set) or isinstance(permissions, tuple):
                permissions = list(permissions)
            elif isinstance(permissions, str):
                permissions = [p.strip() for p in permissions.split(",")]
            role_obj.permissions = list(current_perms.difference(set(permissions)))
            self.put(role_obj)
        return rv

    def toggle_active(self, user: UserMixin) -> bool:
        """Toggles a user's active status. Always returns True."""
        user.active = not user.active
        self.put(user)
        return True

    def deactivate_user(self, user: UserMixin) -> bool:
        """Deactivates a specified user. Returns `True` if a change was made.

        This will immediately disallow access to all endpoints that require
        authentication either via session or tokens.
        The user will not be able to log in again.

        Deactivation flips the ``active`` flag, which the request-time
        ``is_active`` check rejects; it does **not** revoke or delete any
        authentication mechanism (sessions, auth tokens, refresh tokens,
        OAuth identities, WebAuthn credentials, two-factor secrets, etc.).
        To invalidate those in the case of a compromised account, call
        :meth:`.UserDatastore.reset_user_access` after deactivating.

        :param user: The user to deactivate
        """
        if user.active:
            user.active = False
            self.put(user)
            return True
        return False

    def activate_user(self, user: UserMixin) -> bool:
        """Activates a specified user. Returns `True` if a change was made.

        :param user: The user to activate
        """
        if not user.active:
            user.active = True
            self.put(user)
            return True
        return False

    def set_uniquifier(self, user: UserMixin, uniquifier: str | None = None) -> None:
        """Set user's Flask-Security identity key.
        This will immediately render outstanding auth tokens,
        session cookies and remember cookies invalid.

        :param user: User to modify
        :param uniquifier: Unique value - if none then uuid.uuid4().hex is used

        .. versionadded:: 3.3.0
        """
        if not uniquifier:
            uniquifier = uuid.uuid4().hex
        user.fs_uniquifier = uniquifier
        self.put(user)

    def set_token_uniquifier(
        self, user: UserMixin, uniquifier: str | None = None
    ) -> None:
        """Set user's auth token identity key.
        This will immediately render outstanding auth tokens invalid.

        :param user: User to modify
        :param uniquifier: Unique value - if none then uuid.uuid4().hex is used

        This method is a no-op if the user model doesn't contain the attribute
        ``fs_token_uniquifier``

        .. versionadded:: 4.0.0
        """
        if not uniquifier:
            uniquifier = uuid.uuid4().hex
        if hasattr(user, "fs_token_uniquifier"):
            user.fs_token_uniquifier = uniquifier
            self.put(user)

    def create_role(self, **kwargs: t.Any) -> RoleMixin:
        """
        Creates and returns a new role from the given parameters.
        Supported params (depending on RoleModel):

        :kwparam name: Role name
        :kwparam permissions: a list, set, tuple or comma separated string.
            These are user-defined strings that correspond to args used with
            @permissions_required()

            .. versionadded:: 3.3.0

        """

        # Usually we just use raw DB model create - for permissions we want to
        # be nicer and allow sending in a list or set or a single string.
        if "permissions" in kwargs and hasattr(self.role_model, "permissions"):
            perms = kwargs["permissions"]
            if isinstance(perms, set) or isinstance(perms, tuple):
                perms = list(perms)
            elif isinstance(perms, str):
                perms = [p.strip() for p in perms.split(",")]
            kwargs["permissions"] = perms

        role = self.role_model(**kwargs)
        return self.put(role)

    def find_or_create_role(self, name: str, **kwargs: t.Any) -> RoleMixin:
        """Returns a role matching the given name or creates it with any
        additionally provided parameters.
        """
        return self.find_role(name) or self.create_role(name=name, **kwargs)

    def create_user(self, **kwargs: t.Any) -> UserMixin:
        """Creates and returns a new user from the given parameters.

        :kwparam email: required.
        :kwparam password:  Hashed password.
        :kwparam roles: list of roles to be added to user.
            Can be Role objects or strings

        Any other element of the User data model may be supplied as well.

        .. note::
            No normalization is done on email - it is assumed the caller has already
            done that.

            Best practice is::

                try:
                    enorm = app.security.mail_util.validate(email)
                except ValueError:

        .. danger::
           Be aware that whatever `password` is passed in will
           be stored directly in the DB. Do NOT pass in a plaintext password!
           Best practice is to pass in ``hash_password(plaintext_password)``.

           Furthermore, no validation nor normalization is done on the password
           (e.g for minimum length).

           Best practice is::

            pbad, pnorm = app.security.password_util.validate(password, True)

           Look for `pbad` being None. Pass the normalized password `pnorm` to this
           method.

        The new user's ``active`` property will be set to ``True``
        unless explicitly set to ``False`` in `kwargs` (e.g. active = False)
        """
        kwargs = self._prepare_create_user_args(**kwargs)
        user = self.user_model(**kwargs)
        return self.put(user)

    def delete_user(self, user: UserMixin) -> None:
        """Deletes the specified user.

        :param user: The user to delete
        """
        self.delete(user)  # type: ignore

    def reset_user_access(self, user: UserMixin) -> None:
        """
        Use this method to reset user authentication methods in the case of compromise.
        This will:

            * reset fs_uniquifier - which causes session cookie, session_trackers,
              remember cookie, auth tokens to be unusable.
            * reset fs_token_uniquifier (if present) - cause auth tokens to be unusable
            * remove all unified signin TOTP secrets so those can't be used
            * remove all two-factor secrets so those can't be used
            * remove all registered webauthn credentials
            * remove all one-time recovery codes
            * revoke all refresh tokens/trackers
            * delete all session trackers
            * will NOT affect password

        Note that if using unified sign in and allow 'email' as a way to receive a code;
        this will also get reset. If the user registered w/o a password then they likely
        will have no way to authenticate.

        Note - this method isn't used directly by Flask-Security - it is provided
        as a helper for an application's administrative needs.

        Remember to call commit on DB if needed.

        .. versionadded:: 3.4.1

        .. versionchanged:: 5.0.0
            Added webauthn and recovery codes reset.

        .. versionchanged:: 5.9.0
            Added refresh tracker reset.
        """
        self.set_uniquifier(user)
        self.set_token_uniquifier(user)
        if hasattr(user, "us_totp_secrets"):
            self.us_reset(user)
        if hasattr(user, "tf_primary_method"):
            self.tf_reset(user)
        if hasattr(user, "webauthn"):
            self.webauthn_reset(user)
        if hasattr(user, "mf_recovery_codes"):
            self.mf_set_recovery_codes(user, None)
        if hasattr(user, "refresh_trackers"):
            self.refresh_tracker_reset(user)
        if hasattr(user, "session_trackers"):
            self.session_tracker_reset(user)

    def tf_set(
        self,
        user: UserMixin,
        primary_method: str,
        totp_secret: str | None = None,
        phone: str | None = None,
    ) -> None:
        """Set two-factor info into user record.
        This carefully only changes things if different.

        If totp_secret isn't provided - existing one won't be changed.
        If phone isn't provided, the existing phone number won't be changed.

        This could be called from an application to apiori setup a user for two factor
        without the user having to go through the setup process.

        To get a totp_secret - use ``app.security.totp_factory.generate_totp_secret()``

        .. versionadded:: 3.4.1
        """

        changed = False
        if user.tf_primary_method != primary_method:
            user.tf_primary_method = primary_method
            changed = True
        if totp_secret and user.tf_totp_secret != totp_secret:
            user.tf_totp_secret = totp_secret
            changed = True
        if phone and user.tf_phone_number != phone:
            user.tf_phone_number = phone
            changed = True
        if changed:
            self.put(user)

    def tf_reset(self, user: UserMixin) -> None:
        """Disable two-factor auth for user.

        .. versionadded:: 3.4.1
        """
        user.tf_primary_method = None
        user.tf_totp_secret = None
        user.tf_phone_number = None
        self.put(user)

    def mf_set_recovery_codes(self, user: UserMixin, rcs: list[str] | None) -> None:
        """Set MF recovery codes into user record.
        Any existing codes will be erased.

        .. versionadded:: 5.0.0
        """
        user.mf_recovery_codes = rcs
        self.put(user)

    def mf_get_recovery_codes(self, user: UserMixin) -> list[str]:
        codes = getattr(user, "mf_recovery_codes", [])
        return codes if codes else []

    def mf_delete_recovery_code(self, user: UserMixin, idx: int) -> bool:
        """Delete a single recovery code.
        Recovery codes are single-use - so delete after using!

        Return True if code found and deleted, False otherwise.

        .. versionadded:: 5.0.0
        """
        if not user.mf_recovery_codes:
            return False
        try:
            user.mf_recovery_codes.pop(idx)
            self.put(user)
            return True
        except IndexError:
            return False

    def us_get_totp_secrets(self, user: UserMixin) -> dict[str, str]:
        """Return totp secrets.
        These are json encoded in the DB.

        Returns a dict with methods as keys and secrets as values.

        .. versionadded:: 3.4.0
        """
        if not user.us_totp_secrets:
            return {}
        return json.loads(user.us_totp_secrets)

    def us_put_totp_secrets(
        self, user: UserMixin, secrets: dict[str, str] | None
    ) -> None:
        """Save secrets. Assume to be a dict (or None)
        with keys as methods, and values as (encrypted) secrets.

        .. versionadded:: 3.4.0
        """
        user.us_totp_secrets = json.dumps(secrets) if secrets else None
        self.put(user)  # type: ignore

    def us_set(
        self,
        user: UserMixin,
        method: str,
        totp_secret: str | None = None,
        phone: str | None = None,
    ) -> None:
        """Set unified sign in info into user record.

        If totp_secret isn't provided - existing one won't be changed.
        If phone isn't provided, the existing phone number won't be changed.

        This could be called from an application to apiori setup a user for unified
        sign in without the user having to go through the setup process.

        To get a totp_secret - use ``app.security.totp_factory.generate_totp_secret()``

        .. versionadded:: 3.4.1
        """

        if totp_secret:
            totp_secrets = self.us_get_totp_secrets(user)
            totp_secrets[method] = totp_secret
            self.us_put_totp_secrets(user, totp_secrets)
        if phone and user.us_phone_number != phone:
            user.us_phone_number = phone
            self.put(user)

    def us_reset(self, user: UserMixin, method: str | None = None) -> None:
        """Disable unified sign in for user.
        This will disable authenticator app and SMS, and email.
        N.B. if user has no password they may not be able to authenticate at all.

        .. versionadded:: 3.4.1

        .. versionchanged:: 5.0.0
            Added optional method argument to delete just a single method

        """
        if not method:
            # delete all
            self.us_put_totp_secrets(user, None)
            user.us_phone_number = None
            self.put(user)
        else:
            totp_secrets = self.us_get_totp_secrets(user)
            del totp_secrets[method]
            self.us_put_totp_secrets(user, totp_secrets)
            if method == "sms":
                user.us_phone_number = None
                self.put(user)

    def us_setup_email(self, user: UserMixin) -> bool:
        # setup email (if allowed) for user for unified sign in.
        from .proxies import _security

        if not cv("UNIFIED_SIGNIN") or "email" not in cv("US_ENABLED_METHODS"):
            return False
        totp_secrets = self.us_get_totp_secrets(user)
        totp_secrets["email"] = _security.totp_factory.generate_totp_secret()
        self.us_put_totp_secrets(user, totp_secrets)
        return True

    def set_webauthn_user_handle(
        self, user: UserMixin, user_handle: str | None = None
    ) -> None:
        """Set the value for the Relaying Party's (that's us)
        UserHandle (user.id)
        If no value is passed in, a UUID is generated.
        """
        if not user_handle:
            user_handle = uuid.uuid4().hex
        user.fs_webauthn_user_handle = user_handle
        self.put(user)

    def create_webauthn(
        self,
        user: UserMixin,
        credential_id: bytes,
        public_key: bytes,
        name: str,
        sign_count: int,
        usage: str,
        device_type: str,
        backup_state: bool,
        transports: list[str] | None = None,
        extensions: str | None = None,
        **kwargs: t.Any,
    ) -> None:
        """
        Create a new webauthn registration record.
        Note that we need to find webauthn records per user as well as
        find a user from a given webauthn (credential_id) record.

        .. versionadded:: 5.0.0
        """
        raise NotImplementedError

    def delete_webauthn(self, user: UserMixin, webauthn: WebAuthnMixin) -> None:
        """
        .. versionadded:: 5.0.0

        .. versionchanged:: 5.10.0
           Added user argument and datastore specific implementations.
        """
        self.delete(webauthn)

    def find_webauthn(self, credential_id: bytes) -> WebAuthnMixin | None:
        """Returns a credential matching the id.

        .. versionadded:: 5.0.0
        """
        raise NotImplementedError

    def find_user_from_webauthn(self, webauthn: WebAuthnMixin) -> UserMixin | None:
        """Returns user associated with this webauthn credential

        .. versionadded:: 5.0.0
        """
        if not self.webauthn_model:
            raise NotImplementedError
        user_filter = webauthn.get_user_mapping()
        return self.find_user(**user_filter)

    def webauthn_reset(self, user: UserMixin) -> None:
        """Reset access via webauthn credentials.
        This will DELETE all registered credentials.
        There doesn't appear to be any reason to change the user's
        fs_webauthn_user_handle.

        .. versionadded:: 5.0.0
        """
        for cred in user.webauthn:
            self.delete(cred)
        self.put(user)
        self.reload(user)

    def create_refresh_tracker(
        self,
        user: UserMixin,
        name: str,
        expires_at: datetime,
        **kwargs: t.Any,
    ) -> RefreshTrackerMixin:
        """Create a new refresh token tracker object in DB
        .. versionadded:: 5.9.0
        """
        raise NotImplementedError  # pragma: no cover

    def find_refresh_tracker(self, refresh_family: str) -> RefreshTrackerMixin | None:
        """Returns a refresh tracker matching the id.

        .. versionadded:: 5.9.0
        """
        raise NotImplementedError  # pragma: no cover

    def exchange_refresh_tracker(
        self, refresh_tracker: RefreshTrackerMixin
    ) -> tuple[bool, RefreshTrackerMixin | None]:
        """
        Bump the generation #. Expiration Time is NOT changed.
        This must be an atomic operation - if generation #'s don't match the
        tracker shouldn't be updated and we return False.
        We also return an updated refresh tracker (since some implementations
        bypass the ORM layer - so callers should use the newly returned tracker).

        :param refresh_tracker: The refresh tracker to exchange.

        .. versionadded:: 5.9.0
        """
        raise NotImplementedError  # pragma: no cover

    def revoke_refresh_tracker(self, refresh_tracker: RefreshTrackerMixin) -> None:
        """Mark tracker as revoked.

        .. versionadded:: 5.9.0
        """
        from .proxies import _security

        refresh_tracker.revoked_at = _security.datetime_factory()
        self.put(refresh_tracker)

    def cleanup_refresh_trackers(
        self, user: UserMixin, expired: bool = True, revoked: bool = False
    ) -> None:
        """Remove expired/revoked refresh trackers for a user

        .. versionadded:: 5.9.0
        """
        from .proxies import _security

        for rt in user.refresh_trackers:
            if expired and (rt.expires_at < _security.datetime_factory()):
                self.delete(rt)
            if revoked and rt.revoked_at is not None:
                self.delete(rt)
        self.put(user)
        self.reload(user)

    def refresh_tracker_reset(self, user: UserMixin) -> None:
        """Reset access via refresh tokens/trackers.
        This will mark all refresh trackers for the specified user as revoked.

        .. versionadded:: 5.9.0
        """
        for rt in user.refresh_trackers:
            self.revoke_refresh_tracker(rt)

    def create_session_tracker(
        self,
        user: UserMixin,
        expires_at: datetime,
        **kwargs: t.Any,
    ) -> tuple[SessionTrackerMixin, str]:
        """Create a new session tracker and append to list of sessions for user
        kwargs are sent to ORM. The session_id hash is stored in the DB as a defense
        against an exposed DB.
        Returns the tracker AND the session ID (tracker has a hashed version)

        .. versionadded:: 5.10.0
        """

        assert self.session_tracker_model

        session_id = secrets.token_urlsafe()
        session_tracker = self.session_tracker_model(
            fs_uniquifier=user.fs_uniquifier,
            session_id=hash_session_id(session_id),
            expires_at=expires_at,
            prev_session_id=None,
            prev_expires_at=None,
            **kwargs,
        )
        user.session_trackers.append(session_tracker)
        self.put(session_tracker)
        self.put(user)
        return session_tracker, session_id

    def find_session_tracker(
        self, sid: str, load_user: bool = True, find_prev: bool = False
    ) -> tuple[SessionTrackerMixin | None, UserMixin | None]:
        """Find a session by its session ID.
        If load_user is True, perform a single query that returns the User as well.

        .. versionadded:: 5.10.0
        """
        raise NotImplementedError  # pragma: no cover

    def delete_session_tracker(
        self, user: UserMixin, sess_tracker: SessionTrackerMixin
    ) -> None:
        """Delete a session tracker.

        .. versionadded:: 5.10.0
        """
        self.delete(sess_tracker)

    def cleanup_session_trackers(self, user: UserMixin) -> None:
        """Remove expired/invalid session trackers for a user

        .. versionadded:: 5.10.0
        """
        for st in user.session_trackers:
            if st.check_session(user):
                self.delete(st)
        self.put(user)
        self.reload(user)

    def session_tracker_reset(self, user: UserMixin) -> None:
        """Delete all session trackers.

        .. versionadded:: 5.10.0
        """
        for st in user.session_trackers:
            self.delete(st)
        self.put(user)
        self.reload(user)

    def session_regenerate(
        self,
        user: UserMixin,
        session_tracker: SessionTrackerMixin,
        prev_session_id: str | None = None,
        prev_expires_at: datetime | None = None,
    ) -> str | None:
        """Given an existing session_tracker -
        generate a new session ID, and update atomically. It is possible but unlikely
        that there are 2 requests racing - if we 'lose' we just return None and the
        request won't set a new session ID. That should be OK since the existing
        cookie that came with the request will still work for a short period due to
        matching on prev_session_id.
        Depending on DB and isolation level we can also get an exception due to
        concurrent update of the user record. There isn't much we can do here - so
        this can raise werkzeug.exceptions.Conflict.

        This method also updates fs_uniquifier in the session_tracker - since it might
        have changed (e.g. change password)

        .. versionadded:: 5.10.0
        """
        raise NotImplementedError  # pragma: no cover


class SQLAlchemyUserDatastore(SQLAlchemyDatastore, UserDatastore):
    """A UserDatastore implementation that assumes the
    use of
    `Flask-SQLAlchemy <https://pypi.python.org/pypi/flask-sqlalchemy/>`_
    for datastore transactions.

    :param db:
    :param user_model: See :ref:`Models <models_topic>`.
    :param role_model: See :ref:`Models <models_topic>`.
    :param webauthn_model: See :ref:`Models <models_topic>`.
    :param refresh_tracker_model: See :ref:`Models <models_topic>`.
    :param session_tracker_model: See :ref:`Models <models_topic>`.
    """

    from sqlalchemy.exc import OperationalError

    def __init__(
        self,
        db: flask_sqlalchemy.SQLAlchemy,
        user_model: t.Type[UserMixin],
        role_model: t.Type[RoleMixin],
        webauthn_model: t.Type[WebAuthnMixin] | None = None,
        refresh_tracker_model: t.Type[RefreshTrackerMixin] | None = None,
        session_tracker_model: t.Type[SessionTrackerMixin] | None = None,
    ):
        SQLAlchemyDatastore.__init__(self, db)
        UserDatastore.__init__(
            self,
            user_model,
            role_model,
            webauthn_model,
            refresh_tracker_model,
            session_tracker_model,
        )

    def find_user(
        self, case_insensitive: bool = False, **kwargs: t.Any
    ) -> UserMixin | None:
        from sqlalchemy import func, select
        from sqlalchemy.orm import joinedload

        attr, value = kwargs.popitem()  # only a single query attribute accepted
        val = getattr(self.user_model, attr)
        stmt = select(self.user_model)

        if cv("JOIN_USER_ROLES") and hasattr(self.user_model, "roles"):
            stmt = stmt.options(joinedload(self.user_model.roles))  # type: ignore
        if case_insensitive:
            stmt = stmt.where(
                func.lower(val) == func.lower(value)  # type: ignore[arg-type]
            )
        else:
            stmt = stmt.where(val == value)  # type: ignore[arg-type]
        return self.db.session.scalar(stmt)

    def find_role(self, role: str) -> RoleMixin | None:
        from sqlalchemy import select

        return self.db.session.scalar(
            select(self.role_model).where(self.role_model.name == role)  # type: ignore
        )

    def find_webauthn(self, credential_id: bytes) -> WebAuthnMixin | None:
        from sqlalchemy import select

        if not self.webauthn_model:  # pragma: no cover
            raise NotImplementedError

        return self.db.session.scalar(
            select(self.webauthn_model).where(
                self.webauthn_model.credential_id == credential_id  # type: ignore
            )
        )

    def create_webauthn(
        self,
        user: UserMixin,
        credential_id: bytes,
        public_key: bytes,
        name: str,
        sign_count: int,
        usage: str,
        device_type: str,
        backup_state: bool,
        transports: list[str] | None = None,
        extensions: str | None = None,
        **kwargs: t.Any,
    ) -> None:
        from .proxies import _security

        if not hasattr(self, "webauthn_model") or not self.webauthn_model:
            raise NotImplementedError

        webauthn = self.webauthn_model(
            credential_id=credential_id,
            public_key=public_key,
            name=name,
            sign_count=sign_count,
            usage=usage,
            device_type=device_type,
            backup_state=backup_state,
            transports=transports,
            extensions=extensions,
            lastuse_datetime=_security.datetime_factory(),
            **kwargs,
        )
        user.webauthn.append(webauthn)
        self.put(webauthn)
        self.put(user)

    def delete_webauthn(self, user: UserMixin, webauthn: WebAuthnMixin) -> None:
        # in-memory user model will have webauthn removed AND with delete-orphan will
        # have webauthn row deleted once committed.
        user.webauthn.remove(webauthn)
        self.put(user)

    def create_refresh_tracker(
        self,
        user: UserMixin,
        name: str,
        expires_at: datetime,
        **kwargs: t.Any,
    ) -> RefreshTrackerMixin:
        from .proxies import _security

        if not hasattr(self, "refresh_tracker_model") or not self.refresh_tracker_model:
            raise NotImplementedError

        refresh_tracker = self.refresh_tracker_model(
            gen=1,
            name=name,
            expires_at=expires_at,
            refresh_family=uuid.uuid4().hex,
            last_used_at=_security.datetime_factory(),
            **kwargs,
        )
        user.refresh_trackers.append(refresh_tracker)
        self.put(refresh_tracker)
        self.put(user)
        return refresh_tracker

    def find_refresh_tracker(self, refresh_family: str) -> RefreshTrackerMixin | None:
        from sqlalchemy import select

        rtm = self.refresh_tracker_model
        if not rtm:  # pragma: no cover
            raise NotImplementedError

        return self.db.session.scalar(
            select(rtm).where(rtm.refresh_family == refresh_family)  # type: ignore
        )

    @staticmethod
    def _is_conflict(exc: OperationalError) -> bool:
        # psycopg3 (sqlstate), psycopg2 (pgcode)
        # pymysql/mariadb - sqlstate (HY000) and
        #  e.orig.args[0] == 1020 (serialization failure) 1213 (deadlock)
        if not exc.orig:  # pragma: no cover
            return False
        mysql_cas = False
        if getattr(exc.orig, "sqlstate", None) in ["HY000"]:
            if hasattr(exc.orig, "args") and len(exc.orig.args) > 0:
                mysql_cas = exc.orig.args[0] in [1020, 1213]
        postgres_cas = False
        if getattr(exc.orig, "sqlstate", getattr(exc.orig, "pgcode", None)) in [
            "40001",
            "40P01",
        ]:
            postgres_cas = True
        if not mysql_cas and not postgres_cas:
            return False
        return True

    def exchange_refresh_tracker(
        self, refresh_tracker: RefreshTrackerMixin
    ) -> tuple[bool, RefreshTrackerMixin | None]:
        from sqlalchemy import update
        from sqlalchemy.exc import OperationalError
        from .proxies import _security

        rtm = self.refresh_tracker_model
        if not rtm:  # pragma: no cover
            raise NotImplementedError

        session = self.db.session
        """
        Things to consider:
        - For some isolation levels (e.g. SERIALIZABLE/REPEATABLE READ) the DBAPI will
          throw an exception which SQLAlchemy will throws as OperationalError.
          This will cause all further commands to be ignored and the transaction to be
          aborted.
        - Ensuring the revoke completes successfully is important.
        - According to Claude - these DBAPI errors can surface at commit time as well

        Alternative approach would be to create/use a new session. This is slightly
        more awkward due to our 3 different supported interfaces to SQLAlchemy.
        """
        try:
            res = session.execute(
                update(rtm)
                .where(
                    rtm.refresh_family
                    == refresh_tracker.refresh_family,  # type: ignore[arg-type]
                    rtm.gen == refresh_tracker.gen,  # type: ignore[arg-type]
                )
                .values(
                    gen=refresh_tracker.gen + 1,
                    last_used_at=_security.datetime_factory(),
                )
                .execution_options(synchronize_session=False, populate_existing=True)
            )
            # If we won commit now else revoke
            if res.rowcount == 1:
                self.commit()
                return True, refresh_tracker
            else:
                refresh_tracker.revoked_at = _security.datetime_factory()
                self.put(refresh_tracker)
                self.commit()
                return False, refresh_tracker
        except OperationalError as e:  # pragma: no cover
            # psycopg3 (sqlstate), psycopg2 (pgcode)
            # pymysql/mariadb - sqlstate (HY000) and
            #  e.orig.args[0] == 1020 (serialization failure) 1213 (deadlock)
            if not e.orig:  # pragma: no cover
                raise
            mysql_cas = False
            if getattr(e.orig, "sqlstate", None) in ["HY000"]:
                if hasattr(e.orig, "args") and len(e.orig.args) > 0:
                    mysql_cas = e.orig.args[0] in [1020, 1213]
            postgres_cas = False
            if getattr(e.orig, "sqlstate", getattr(e.orig, "pgcode", None)) in [
                "40001",
                "40P01",
            ]:
                postgres_cas = True
            if not mysql_cas and not postgres_cas:
                raise
            session.rollback()
            if not (
                upd_tracker := self.find_refresh_tracker(refresh_tracker.refresh_family)
            ):
                return False, None
            upd_tracker.revoked_at = _security.datetime_factory()
            self.put(upd_tracker)
            self.commit()
            return False, upd_tracker

    def delete_session_tracker(
        self, user: UserMixin, sess_tracker: SessionTrackerMixin
    ) -> None:
        # in-memory user model will have sess_tracker removed AND with delete-orphan
        # will have webauthn row deleted once committed.
        user.session_trackers.remove(sess_tracker)
        self.put(user)

    def find_session_tracker(
        self, sid: str, load_user: bool = True, find_prev: bool = False
    ) -> tuple[SessionTrackerMixin | None, UserMixin | None]:
        from sqlalchemy import select

        assert self.session_tracker_model
        if not sid:  # pragma: no cover
            return None, None

        sid_column = (
            self.session_tracker_model.prev_session_id
            if find_prev
            else self.session_tracker_model.session_id
        )

        if load_user:
            pk_name = self.user_model.get_pk_name()
            stmt = (
                select(self.session_tracker_model, self.user_model)
                .join(
                    self.user_model,
                    self.session_tracker_model.user_id
                    == getattr(self.user_model, pk_name),
                )
                .where(sid_column == hash_session_id(sid))  # type: ignore
            )
            if row := self.db.session.execute(stmt).first():  # None if no match
                return row
        else:
            stmt = select(self.session_tracker_model).where(
                sid_column == hash_session_id(sid)  # type: ignore
            )
            if row := self.db.session.execute(stmt).first():
                return row[0], None

        return None, None

    def session_regenerate(
        self,
        user: UserMixin,
        session_tracker: SessionTrackerMixin,
        prev_session_id: str | None = None,
        prev_expires_at: datetime | None = None,
    ) -> str | None:
        from sqlalchemy import update
        from sqlalchemy.exc import OperationalError

        assert self.session_tracker_model
        stm = self.session_tracker_model

        session = self.db.session
        new_session_id = secrets.token_urlsafe()
        # Note that prev_session_id should already have been hashed since it usually
        # is just the current session id.
        stmt = (
            update(stm)
            .where(
                stm.session_id == session_tracker.session_id,  # type: ignore[arg-type]
            )
            .values(
                session_id=hash_session_id(new_session_id),
                prev_session_id=prev_session_id if prev_session_id else None,
                prev_expires_at=prev_expires_at,
                fs_uniquifier=user.fs_uniquifier,
            )
        )

        # This update can fail due to concurrent update operations and DB isolation
        # level of READ REPEATABLE/SERIALIZABLE. In some cases this will poison the
        # transaction so we have no choice but to roll back the ENTIRE operation and
        # return an error to the client
        try:
            session.flush()
            res = session.execute(
                stmt.execution_options(
                    synchronize_session=False, populate_existing=True
                )
            )
            if res.rowcount == 1:
                session.expire(session_tracker)
                return new_session_id
        except OperationalError as e:
            session.rollback()
            if self._is_conflict(e):
                raise DatastoreConflict
            # Some other DBAPI error
            raise

        return None


class SQLAlchemySessionUserDatastore(SQLAlchemyUserDatastore, SQLAlchemyDatastore):
    """A UserDatastore implementation that directly uses
    `SQLAlchemy's <https://docs.sqlalchemy.org/en/14/orm/session_basics.html>`_
    session API.

    :param session:
    :param user_model: See :ref:`Models <models_topic>`.
    :param role_model: See :ref:`Models <models_topic>`.
    :param webauthn_model: See :ref:`Models <models_topic>`.
    :param refresh_tracker_model: See :ref:`Models <models_topic>`.
    :param session_tracker_model: See :ref:`Models <models_topic>`.
    """

    def __init__(
        self,
        session: sqlalchemy.orm.scoping.scoped_session,
        user_model: t.Type[UserMixin],
        role_model: t.Type[RoleMixin],
        webauthn_model: t.Type[WebAuthnMixin] | None = None,
        refresh_tracker_model: t.Type[RefreshTrackerMixin] | None = None,
        session_tracker_model: t.Type[SessionTrackerMixin] | None = None,
    ):
        class PretendFlaskSQLAlchemyDb:
            """This is a pretend db object, so we can just pass in a session."""

            def __init__(self, session):
                self.session = session

        SQLAlchemyUserDatastore.__init__(
            self,
            PretendFlaskSQLAlchemyDb(session),  # type: ignore
            user_model,
            role_model,
            webauthn_model,
            refresh_tracker_model,
            session_tracker_model,
        )


class FSQLALiteUserDatastore(SQLAlchemyUserDatastore, UserDatastore):
    """A UserDatastore implementation that assumes the use of
    `Flask-SQLAlchemy-Lite <https://pypi.python.org/pypi/flask-sqlalchemy-lite/>`_
    for datastore transactions.

    :param db:
    :param user_model: See :ref:`Models <models_topic>`.
    :param role_model: See :ref:`Models <models_topic>`.
    :param webauthn_model: See :ref:`Models <models_topic>`.
    :param refresh_tracker_model: See :ref:`Models <models_topic>`.
    :param session_tracker_model: See :ref:`Models <models_topic>`.
    """

    if t.TYPE_CHECKING:  # pragma: no cover
        from flask_sqlalchemy_lite import SQLAlchemy

    def __init__(
        self,
        db: flask_sqlalchemy_lite.SQLAlchemy,
        user_model: t.Type[UserMixin],
        role_model: t.Type[RoleMixin],
        webauthn_model: t.Type[WebAuthnMixin] | None = None,
        refresh_tracker_model: t.Type[RefreshTrackerMixin] | None = None,
        session_tracker_model: t.Type[SessionTrackerMixin] | None = None,
    ):
        SQLAlchemyUserDatastore.__init__(
            self,
            db,  # type: ignore
            user_model,
            role_model,
            webauthn_model,
            refresh_tracker_model,
            session_tracker_model,
        )


class MongoEngineUserDatastore(MongoEngineDatastore, UserDatastore):
    """A UserDatastore implementation that assumes the
    use of
    `MongoEngine <https://pypi.org/project/mongoengine/>`_
    for datastore transactions.

    :param db:
    :param user_model: See :ref:`Models <models_topic>`.
    :param role_model: See :ref:`Models <models_topic>`.
    :param webauthn_model: See :ref:`Models <models_topic>`.
    :param refresh_tracker_model: See :ref:`Models <models_topic>`.
    :param session_tracker_model: See :ref:`Models <models_topic>`.
    """

    def __init__(
        self,
        db: mongoengine.connection,
        user_model: t.Type[UserMixin],
        role_model: t.Type[RoleMixin],
        webauthn_model: t.Type[WebAuthnMixin] | None = None,
        refresh_tracker_model: t.Type[RefreshTrackerMixin] | None = None,
        session_tracker_model: t.Type[SessionTrackerMixin] | None = None,
    ):
        MongoEngineDatastore.__init__(self, db)
        UserDatastore.__init__(
            self,
            user_model,
            role_model,
            webauthn_model,
            refresh_tracker_model,
            session_tracker_model,
        )

    def find_user(self, case_insensitive=False, **kwargs):
        from mongoengine.queryset.visitor import Q, QCombination
        from mongoengine.errors import ValidationError

        try:
            if case_insensitive:
                # While it is of course possible to pass in multiple keys to filter on
                # that isn't the normal use case. If caller asks for case_insensitive
                # AND gives multiple keys - throw an error.
                if len(kwargs) > 1:
                    raise ValueError("Case insensitive option only supports single key")
                attr, identifier = kwargs.popitem()
                # Mongo doesn't like __iexact compares with None
                if identifier is None:
                    return None
                query = {f"{attr}__iexact": identifier}
                obj = self.user_model.objects(**query).first()
            else:
                queries = map(lambda i: Q(**{i[0]: i[1]}), kwargs.items())
                query = QCombination(QCombination.AND, queries)
                obj = self.user_model.objects(query).first()
        except ValidationError:  # pragma: no cover
            return None
        return obj

    def find_role(self, role):
        return self.role_model.objects(name=role).first()

    def find_webauthn(self, credential_id: bytes) -> WebAuthnMixin | None:
        if not self.webauthn_model:  # pragma: no cover
            raise NotImplementedError

        obj = self.webauthn_model.objects(  # type: ignore
            credential_id=credential_id
        ).first()
        return obj

    def create_webauthn(
        self,
        user: UserMixin,
        credential_id: bytes,
        public_key: bytes,
        name: str,
        sign_count: int,
        usage: str,
        device_type: str,
        backup_state: bool,
        transports: list[str] | None = None,
        extensions: str | None = None,
        **kwargs: t.Any,
    ) -> None:
        from .proxies import _security

        if not hasattr(self, "webauthn_model") or not self.webauthn_model:
            raise NotImplementedError
        webauthn = self.webauthn_model(
            user=user,
            credential_id=credential_id,
            public_key=public_key,
            name=name,
            sign_count=sign_count,
            usage=usage,
            device_type=device_type,
            backup_state=backup_state,
            transports=transports,
            extensions=extensions,
            lastuse_datetime=_security.datetime_factory(),
            **kwargs,
        )
        user.webauthn.append(webauthn)
        self.put(webauthn)  # type: ignore
        self.put(user)  # type: ignore

    def delete_webauthn(self, user: UserMixin, webauthn: WebAuthnMixin) -> None:
        self.delete(webauthn)
        self.put(user)
        self.reload(user)

    def create_refresh_tracker(
        self,
        user: UserMixin,
        name: str,
        expires_at: datetime,
        **kwargs: t.Any,
    ) -> RefreshTrackerMixin:
        from .proxies import _security

        if (
            not hasattr(self, "refresh_tracker_model") or not self.refresh_tracker_model
        ):  # pragma: no cover
            raise NotImplementedError

        refresh_tracker = self.refresh_tracker_model(
            gen=1,
            user=user,
            name=name,
            expires_at=expires_at,
            last_used_at=_security.datetime_factory(),
            refresh_family=uuid.uuid4().hex,
            **kwargs,
        )
        user.refresh_trackers.append(refresh_tracker)
        self.put(refresh_tracker)  # type: ignore
        self.put(user)  # type: ignore
        return refresh_tracker

    def find_refresh_tracker(self, refresh_family: str) -> RefreshTrackerMixin | None:
        if not self.refresh_tracker_model:  # pragma: no cover
            raise NotImplementedError
        obj = self.refresh_tracker_model.objects(  # type: ignore
            refresh_family=refresh_family
        ).first()
        return obj

    def exchange_refresh_tracker(
        self, refresh_tracker: RefreshTrackerMixin
    ) -> tuple[bool, RefreshTrackerMixin | None]:
        from .proxies import _security

        if not self.refresh_tracker_model:  # pragma: no cover
            raise NotImplementedError

        won = self.refresh_tracker_model.objects(  # type: ignore[attr-defined]
            refresh_family=refresh_tracker.refresh_family, gen=refresh_tracker.gen
        ).update_one(inc__gen=1, last_used_at=_security.datetime_factory())
        self.commit()
        self.reload(refresh_tracker)
        if not won:
            refresh_tracker.revoked_at = _security.datetime_factory()
            self.put(refresh_tracker)
            self.commit()
        return won, refresh_tracker

    def create_session_tracker(
        self,
        user: UserMixin,
        expires_at: datetime,
        **kwargs: t.Any,
    ) -> tuple[SessionTrackerMixin, str]:

        assert self.session_tracker_model

        session_id = secrets.token_urlsafe()
        sess_tracker = self.session_tracker_model(
            user=user,
            fs_uniquifier=user.fs_uniquifier,
            session_id=hash_session_id(session_id),
            expires_at=expires_at,
            prev_session_id=None,
            prev_expires_at=None,
            **kwargs,
        )
        user.session_trackers.append(sess_tracker)
        self.put(sess_tracker)  # type: ignore
        self.put(user)  # type: ignore
        return sess_tracker, session_id

    def delete_session_tracker(
        self, user: UserMixin, sess_tracker: SessionTrackerMixin
    ) -> None:
        self.delete(sess_tracker)
        self.put(user)
        self.reload(user)

    def find_session_tracker(
        self, sid: str, load_user: bool = True, find_prev: bool = False
    ) -> tuple[SessionTrackerMixin | None, UserMixin | None]:
        assert self.session_tracker_model
        stm = self.session_tracker_model

        if not sid:  # pragma: no cover
            return None, None

        sid_column = "prev_session_id" if find_prev else "session_id"
        query = {f"{sid_column}": hash_session_id(sid)}

        sess_tracker = stm.objects(**query).first()  # type: ignore
        if sess_tracker and load_user:
            return sess_tracker, sess_tracker.user

        return sess_tracker, None

    def session_regenerate(
        self,
        user: UserMixin,
        session_tracker: SessionTrackerMixin,
        prev_session_id: str | None = None,
        prev_expires_at: datetime | None = None,
    ) -> str | None:
        assert self.session_tracker_model
        stm = self.session_tracker_model

        new_session_id = secrets.token_urlsafe()
        won = stm.objects(  # type: ignore[attr-defined]
            session_id=session_tracker.session_id
        ).update_one(
            session_id=hash_session_id(new_session_id),
            prev_session_id=prev_session_id if prev_session_id else None,
            prev_expires_at=prev_expires_at,
            fs_uniquifier=user.fs_uniquifier,
        )
        self.commit()
        self.reload(session_tracker)
        return new_session_id if won else None


class PeeweeUserDatastore(PeeweeDatastore, UserDatastore):
    """A UserDatastore implementation that assumes the
    use of
    `Peewee Flask utils \
       <https://docs.peewee-orm.com/en/latest/peewee/playhouse.html#flask-utils>`_
    for datastore transactions.
    """

    def __init__(
        self,
        db,
        user_model,
        role_model,
        role_link,
        webauthn_model=None,
        refresh_tracker_model=None,
        session_tracker_model=None,
    ):
        """
        :param db:
        :param user_model: A user model class definition
        :param role_model: A role model class definition
        :param role_link: A model implementing the many-to-many user-role relation
        :param webauthn_model: A webauthn model class definition
        :param refresh_tracker_model: See :ref:`Models <models_topic>`.
        :param session_tracker_model: See :ref:`Models <models_topic>`.


        """
        PeeweeDatastore.__init__(self, db)
        UserDatastore.__init__(
            self,
            user_model,
            role_model,
            webauthn_model,
            refresh_tracker_model,
            session_tracker_model,
        )
        self.UserRole = role_link

    def find_user(self, case_insensitive=False, **kwargs):
        from peewee import fn as peeweeFn

        try:
            if case_insensitive:
                # While it is of course possible to pass in multiple keys to filter on
                # that isn't the normal use case. If caller asks for case_insensitive
                # AND gives multiple keys - throw an error.
                if len(kwargs) > 1:
                    raise ValueError("Case insensitive option only supports single key")
                attr, identifier = kwargs.popitem()
                return self.user_model.get(
                    peeweeFn.lower(getattr(self.user_model, attr))
                    == peeweeFn.lower(identifier)
                )
            else:
                return self.user_model.filter(**kwargs).get()
        except self.user_model.DoesNotExist:
            return None

    def find_role(self, role):
        try:
            return self.role_model.filter(name=role).get()
        except self.role_model.DoesNotExist:
            return None

    def create_user(self, **kwargs):
        """Creates and returns a new user from the given parameters."""
        roles = kwargs.pop("roles", [])
        user = self.user_model(**self._prepare_create_user_args(**kwargs))
        user = self.put(user)
        for role in roles:
            self.add_role_to_user(user, role)
        self.put(user)
        return user

    def add_role_to_user(self, user, role):
        """Adds a role to a user.

        :param user: The user to manipulate
        :param role: The role to add to the user
        """
        role = self._prepare_role_modify_args(role)
        result = self.UserRole.select().where(
            self.UserRole.user == user.id, self.UserRole.role == role.id
        )
        if result.count():
            return False
        else:
            self.put(self.UserRole.create(user=user.id, role=role.id))
            return True

    def remove_role_from_user(self, user, role):
        """Removes a role from a user.

        :param user: The user to manipulate
        :param role: The role to remove from the user
        """
        role = self._prepare_role_modify_args(role)
        result = self.UserRole.select().where(
            self.UserRole.user == user, self.UserRole.role == role
        )
        if result.count():
            query = self.UserRole.delete().where(
                self.UserRole.user == user, self.UserRole.role == role
            )
            query.execute()
            return True
        else:
            return False

    def find_webauthn(self, credential_id):
        if not self.webauthn_model:  # pragma: no cover
            raise NotImplementedError
        try:
            return self.webauthn_model.filter(credential_id=credential_id).get()
        except self.webauthn_model.DoesNotExist:
            return None

    def create_webauthn(
        self,
        user: UserMixin,
        credential_id: bytes,
        public_key: bytes,
        name: str,
        sign_count: int,
        usage: str,
        device_type: str,
        backup_state: bool,
        transports: list[str] | None = None,
        extensions: str | None = None,
        **kwargs: t.Any,
    ) -> None:
        from .proxies import _security

        if (
            not hasattr(self, "webauthn_model") or not self.webauthn_model
        ):  # pragma: no cover
            raise NotImplementedError
        webauthn = self.webauthn_model(
            user=user,
            credential_id=credential_id,
            public_key=public_key,
            name=name,
            sign_count=sign_count,
            usage=usage,
            device_type=device_type,
            backup_state=backup_state,
            transports=transports,
            extensions=extensions,
            lastuse_datetime=_security.datetime_factory(),
            **kwargs,
        )
        self.put(webauthn)  # type: ignore

    def create_refresh_tracker(
        self,
        user: UserMixin,
        name: str,
        expires_at: datetime,
        **kwargs: t.Any,
    ) -> RefreshTrackerMixin:
        from .proxies import _security

        if (
            not hasattr(self, "refresh_tracker_model") or not self.refresh_tracker_model
        ):  # pragma: no cover
            raise NotImplementedError

        refresh_tracker = self.refresh_tracker_model(
            user=user,
            gen=1,
            name=name,
            expires_at=expires_at,
            last_used_at=_security.datetime_factory(),
            refresh_family=uuid.uuid4().hex,
            **kwargs,
        )
        # user.refresh_tokens.append(refresh_tracker)
        self.put(refresh_tracker)  # type: ignore
        # self.put(user)  # type: ignore
        return refresh_tracker

    def find_refresh_tracker(self, refresh_family: str) -> RefreshTrackerMixin | None:
        if not self.refresh_tracker_model:  # pragma: no cover
            raise NotImplementedError
        try:
            return self.refresh_tracker_model.filter(  # type: ignore[attr-defined]
                refresh_family=refresh_family
            ).get()
        except self.refresh_tracker_model.DoesNotExist:  # type: ignore[attr-defined]
            return None

    def exchange_refresh_tracker(
        self, refresh_tracker: RefreshTrackerMixin
    ) -> tuple[bool, RefreshTrackerMixin | None]:
        from .proxies import _security

        if not self.refresh_tracker_model:  # pragma: no cover
            raise NotImplementedError

        rtm = self.refresh_tracker_model

        won = (
            rtm.update(  # type: ignore[attr-defined]
                gen=refresh_tracker.gen + 1, last_used_at=_security.datetime_factory()
            )
            .where(
                rtm.refresh_family == refresh_tracker.refresh_family,
                rtm.gen == refresh_tracker.gen,
            )
            .execute()
            == 1
        )
        self.commit()
        if not (  # pragma: no cover
            upd_tracker := self.find_refresh_tracker(
                refresh_family=refresh_tracker.refresh_family
            )
        ):
            return False, None

        if not won:
            upd_tracker.revoked_at = _security.datetime_factory()
            self.put(upd_tracker)
            self.commit()

        return won, upd_tracker

    def create_session_tracker(
        self,
        user: UserMixin,
        expires_at: datetime,
        **kwargs: dict[str, t.Any],
    ) -> tuple[SessionTrackerMixin, str]:
        assert self.session_tracker_model

        session_id = secrets.token_urlsafe()
        session_tracker = self.session_tracker_model(
            user=user,
            fs_uniquifier=user.fs_uniquifier,
            session_id=hash_session_id(session_id),
            expires_at=expires_at,
            prev_session_id=None,
            prev_expires_at=None,
            **kwargs,
        )
        # user.session_trackers.append(session_tracker)
        self.put(session_tracker)
        # self.put(user)
        return session_tracker, session_id

    def find_session_tracker(
        self, sid: str, load_user: bool = True, find_prev: bool = False
    ) -> tuple[SessionTrackerMixin | None, UserMixin | None]:
        assert self.session_tracker_model
        if not sid:  # pragma: no cover
            return None, None

        sid_column = (
            self.session_tracker_model.prev_session_id
            if find_prev
            else self.session_tracker_model.session_id
        )
        from peewee import JOIN

        try:
            if load_user:
                pk_name = self.user_model.get_pk_name()
                stmt = (
                    self.session_tracker_model.select(  # type: ignore[attr-defined]
                        self.session_tracker_model, self.user_model
                    )
                    .join(
                        self.user_model,
                        JOIN.INNER,
                        on=(
                            self.session_tracker_model.user_id
                            == getattr(self.user_model, pk_name)
                        ),
                    )
                    .where(sid_column == hash_session_id(sid))
                )  # type: ignore
                sess_tracker = stmt.get()
                return sess_tracker, sess_tracker.user
            else:
                sess_tracker = (
                    self.session_tracker_model.filter(  # type: ignore[attr-defined]
                        session_id=hash_session_id(sid)
                    ).get()
                )
                return sess_tracker, None
        except self.session_tracker_model.DoesNotExist:  # type: ignore[attr-defined]
            return None, None

    def session_regenerate(
        self,
        user: UserMixin,
        session_tracker: SessionTrackerMixin,
        prev_session_id: str | None = None,
        prev_expires_at: datetime | None = None,
    ) -> str | None:
        assert self.session_tracker_model
        stm = self.session_tracker_model

        new_session_id = secrets.token_urlsafe()
        row_cnt = (
            stm.update(  # type: ignore[attr-defined]
                session_id=hash_session_id(new_session_id),
                prev_session_id=prev_session_id if prev_session_id else None,
                prev_expires_at=prev_expires_at,
                fs_uniquifier=user.fs_uniquifier,
            )
            .where(
                stm.session_id == session_tracker.session_id,
            )
            .execute()
        )
        # peewee is in autocommit mode - and there is no notion of keeping in-memory
        # objects up to date - so be sure to reload.
        upd_tracker = self.reload(session_tracker)
        if not upd_tracker:  # pragma: no cover
            return None
        return new_session_id if row_cnt == 1 else None
