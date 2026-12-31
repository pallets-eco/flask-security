Security Patterns
=================

.. danger::
    Be aware that starting in Flask 2.2.0, they recommend extensions store context information
    on ``g`` which is the application context. Prior to this many extensions (including
    Flask-Security and Flask-Login) stored things like user credential information on the
    request context. These are now stored on ``g`` i.e. the application context. It is imperative
    that applications not mistakenly push their own application context and forget to pop it - in that
    case Flask won't push a new application context nor will it pop it at the end of the request - thus
    credential information could leak from one user request to another.

.. danger::
    Flask-Security needs to generate external URLs that point to your application
    (for things like forgot-password). Flask-Security uses Flask's
    `url_for <https://flask.palletsprojects.com/en/stable/api/#flask.Flask.url_for>`_
    utility to generate these. This will use `SERVER_NAME <https://flask.palletsprojects.com/en/stable/config/#SERVER_NAME>`_
    if configured or, if not, it will use the ``Host`` header from the request. The ``Host``
    header MUST be validated - either by settings Flask's `TRUSTED_HOSTS <https://flask.palletsprojects.com/en/stable/config/#TRUSTED_HOSTS>`_
    configuration or via some other mechanism.

.. important::
    Please read :ref:`Concurrent Request Handling <models_atomicity>` to understand how Flask-Security
    handles concurrent requests with single use tokens and links.

Authentication and Authorization
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Flask-Security provides a set of authentication decorators:

 * :func:`.auth_required`

 * :func:`.http_auth_required`

 * :func:`.auth_token_required`

and a set of authorization decorators:

 * :func:`.roles_required`

 * :func:`.roles_accepted`

 * :func:`.permissions_required`

 * :func:`.permissions_accepted`

In addition, Flask-Login provides @login_required. In order to take advantage of all the
Flask-Security features, it is recommended to NOT use @login_required.

Also, if you annotate your endpoints with JUST an authorization decorator, you will never
get a 401 response, and (for forms) you won't be redirected to your login page. In this case
you will always get a 403 status code (assuming you don't override the default handlers).

While these annotations are quick and easy, it is likely that they won't completely satisfy
all an application's authorization requirements. A common example might be that a user can
only edit their own posts/documents. In cases like this - it is nice to have a uniform way
of handling all authorization errors. A simple way to do this is to use a special exception
class that you can raise either in response to Flask-Security authorization failures, or in your
own code. Then use Flask's ``errorhandler`` to catch that exception and create the appropriate API response::

    class MyForbiddenException(Exception):
        def __init__(self, msg='Not permitted with your privileges', status=http.HTTPStatus.FORBIDDEN):
            self.info = {'status': status, 'msgs': [msg]}

    _security = app.extensions["security"]

    @_security.unauthz_handler
    def my_unauthz_handler(func, params):
        raise MyForbiddenException()

    @app.errorhandler(MyForbiddenException)
    def my_exception(ex):
        return flask.jsonify(ex.info), ex.info['status']

    @app.route('/doc/<int:doc_id>', methods=['PATCH'])
    @auth_required('token', 'session')
    def doc_patch(doc_id):
        doc = fetch_doc(doc_id)
        if not current_user.has_role('admin') and doc.owner != current_user:
            raise MyForbiddenException(msg='You can only update docs you own')


A note about Basic Auth
+++++++++++++++++++++++
Basic Auth is supported in Flask-Security, using the @http_auth_required() decorator. If a request for an endpoint
protected with @http_auth_required is received, and the request doesn't contain the appropriate HTTP Headers, a 401 is returned
along with the required WWW-Authenticate header. In this case there won't be a usable session cookie returned so all future requests
will also require credentials to be sent. Effectively the caller is temporarily 'logged in' at the beginning of each request and 'logged out' again
at the end of the request. Most (all?) browsers intercept this response and pop up a login dialog box and remember, for the site, the entered credentials.
This effectively bypasses any of the normal Flask-Security login forms. By default, the Flask-Security endpoints that require the caller be
authenticated do NOT support ``basic`` - however the :py:data:`SECURITY_API_ENABLED_METHODS` can be used to override this.

.. _token_topic:

Authentication and Refresh Tokens
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Simple authentication tokens are supported out of the box. Their expiration/lifetime
can be set both globally or per-user (see below). In addition, the optional :py:data:`SECURITY_REFRESH_TOKEN`
feature provides a robust refresh token implementation.

Authentication tokens are generated using a uniquifier field in the
user's UserModel. By default that field is ``fs_uniquifier``. This means that
if that field is changed (via :meth:`.UserDatastore.set_uniquifier`)
then any existing authentication tokens will no longer be valid. This value is changed
whenever a user changes their password. If this is not the desired behavior then you can add an additional
field to the UserModel: ``fs_token_uniquifier`` and that will be used instead, thus
isolating password changes from authentication tokens. That field can be changed via
:meth:`.UserDatastore.set_token_uniquifier`. This field should have ``unique=True``.
Unlike ``fs_uniquifier``, it can be set to ``nullable`` - it will automatically be generated
at first use if None.

Authentication tokens have 2 options for specifying expiry time: :data:`SECURITY_TOKEN_MAX_AGE`
is applied to ALL authentication tokens. Each authentication token can itself have an embedded
expiry value (settable via the :data:`SECURITY_TOKEN_EXPIRE_TIMESTAMP` callable).

Authentication tokens also convey freshness by recording the time the token was generated.
This is used for endpoints protected with :func:`.auth_required` with a ``within``
value set.

The refresh token feature consists of:

  - a DB model - :ref:`FsRefreshTracker <refresh_tracker_model>` to keep track of each refresh token family
  - a view :py:data:`SECURITY_REFRESH_TOKEN_URL` that issues a new authentication
    token given a valid refresh token
  - refresh token rotation
  - built-in re-use protection
  - return refresh token as a cookie (default) OR in the JSON response
  - revoke refresh token/tracker on logout

The refresh token (when enabled) is returned along with the authentication token from any
authentication endpoint. By default (:data:`SECURITY_REFRESH_COOKIE_NAME`),
it is returned as a cookie (see :data:`SECURITY_REFRESH_TOKEN_COOKIE`).
Each new refresh token is tracked in the DB with a FsRefreshTracker entry.
Each time a new authentication token is requested (via the .refresh_token endpoint) the generation
number of the refresh tracker entry is incremented, and a new authentication token is generated.
Both the refresh token and authentication token are returned.
If an existing authentication token is provided as part of the .refresh_token request, its
freshness will be inherited by the new authentication token - otherwise the new authentication token
will be considered 'not-fresh'.
This effectively makes refresh tokens single use.

.. warning::
    To support single use of a refresh token, Flask-Security performs an atomic update
    of the generation # (this is dependent on the underlying datastore). For many
    datastores this is outside of the higher level ORM constructs. If the update races
    then best practice security is to revoke the tracker immediately. That might require
    rolling back the existing transaction, and does warrant commiting the revoked tracker
    immediately. This behavior is very different than all other interactions Flask-Security
    has with the datastore (which is start a session/transaction at request start, and commit
    after the view exits).

The ``.logout`` endpoint takes a ``refresh_token`` as an optional item - if supplied - that refresh token
and the associated tracker will be revoked - this should be the best practice for any application. If the
refresh token is being managed via a cookie, the cookie will be deleted.

.. _freshness_topic:

Freshness
~~~~~~~~~
A common pattern for browser-based sites is to use sessions to manage identity. This is usually
implemented using session cookies. These cookies expire once the session (browser tab) is closed. This is very
convenient, and keeps the users from having to constantly reauthenticate. The downside is that sessions can easily be
open for days or weeks. This adds to the security risk that some bad-actor or XSS gets control of the browser and then can
do anything the user can. To mitigate that, operations that change fundamental identity characteristics (such as email, password, etc.)
can be protected by requiring a 'fresh' or recent authentication. Flask-Security supports this with the following:

    - :func:`.auth_required` takes parameters that define how recent the authentication must have happened. In addition a grace
      period can be specified so that multiple step operations don't require reauthentication in the middle.
    - A default :meth:`.Security.reauthn_handler` that is called when a request fails the recent authentication check.
    - :py:data:`SECURITY_VERIFY_URL`, :py:data:`SECURITY_US_VERIFY_URL`, :py:data:`SECURITY_WAN_VERIFY_URL`,
      :py:data:`SECURITY_OAUTH_VERIFY_START_URL` endpoints
      that request the user to reauthenticate.
    - ``VerifyForm``, ``UsVerifyForm``, ``WebAuthnVerifyForm`` forms that can be extended.

Flask-Security itself uses this as part of securing the following endpoints:

    - .wan_register ("/wan-register")
    - .wan_delete ("/wan-delete")
    - .tf_setup ("/tf-setup")
    - .us_setup ("/us-setup")
    - .mf_recovery_codes ("/mf-recovery-codes")
    - .change_email ("/change-email")
    - .change_username ("/change-username")
    - .change_password ("/change")

using the :py:data:`SECURITY_FRESHNESS` and :py:data:`SECURITY_FRESHNESS_GRACE_PERIOD` configuration variables.

.. tip::
    The timestamp of the users last successful authentication is stored in the session
    as well as in the authentication token. One of these must be presented or freshness
    will fail. You can disallow using the value in the authentication token by setting
    :py:data:`SECURITY_FRESHNESS_ALLOW_AUTH_TOKEN` to ``False``.
    A user authenticated by the remember cookie is never fresh.
    You can disable freshness by setting ``SECURITY_FRESHNESS`` to ``timedelta(minutes=-1)``


.. _session_topic:

Session Protection
~~~~~~~~~~~~~~~~~~
For many (most?) web applications, the result of authenticating is a session cookie.
This cookie represents all the authorities the user has. For usability, many applications
allow this cookie to have a long lifetime (often until the user closes the browser window).
Thus, if an attacker can gain access to the session contents - they can perform any
operation the user can. For a good description and mitigations please read:
`OWASP CheatSheet <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html>`_

Flask-Security's :py:data:`SECURITY_SESSION_PROTECTION` feature provides many of the mitigations
recommended by OWASP (but not all - such as idle timeout).

A user's sessions are tracked in the database, and ALL sessions have an expiration time
(regardless/independent of the session cookie expiration time). Any endpoint protected
with the @auth_required() decorator, will use the session id in the cookie to look up
the session tracker database record.

.. _redirect_topic:

Open Redirect Exposure
~~~~~~~~~~~~~~~~~~~~~~~
Flask-Security, accepts a ``next=xx`` parameter (either
as a query param OR in the POSTed form) which it will use when completing an operation
which results in a redirect. If a malicious user/
application can inject an arbitrary ``next`` parameter which redirects to an external
location, this results in a security vulnerability called an `open redirect`.
The following endpoints accept a ``next`` parameter:

    - .login ("/login")
    - .logout ("/logout")
    - .register ("/register")
    - .verify ("/verify")
    - .two_factor_token_validation ("/tf-validate")
    - .wan_verify_response ("/wan-verify")
    - .wan_signin_response ("/wan-signin")
    - .us_signin ("/us-signin")
    - .us_verify ("/us-verify")
    - .oauthstart ("/oauthstart")
    - .oauth_verify_start ("/oauth-verify-start")

Flask-Security always quotes the path portion of a user supplied URL.
This `link <https://www.cve.org/CVERecord?id=CVE-2021-32618>`_ provides background of why simple parsing of URLs isn't enough.


.. _pass_validation_topic:

Password Validation and Complexity
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
There is a large body of references (and endless discussions) around how to get users to create
good passwords. The `OWASP Authentication cheatsheet <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>`_
is a useful place to start. Flask-Security has a default password validator that:

 * Checks for minimum and maximum length (minimum is configurable via :py:data:`SECURITY_PASSWORD_LENGTH_MIN`).
   The default is 8 characters as defined by `NIST <https://pages.nist.gov/800-63-3/sp800-63b.html>`_.
 * If :py:data:`SECURITY_PASSWORD_CHECK_BREACHED` is set, will use the API for `haveibeenpwned <https://haveibeenpwned.com>`_ to
   check if the password is on a list of breached passwords. The configuration variable :py:data:`SECURITY_PASSWORD_BREACHED_COUNT`
   can be used to set the minimum allowable 'breaches'.
 * If :py:data:`SECURITY_PASSWORD_COMPLEXITY_CHECKER` is set to ``zxcvbn`` and the
   package `zxcvbn <https://pypi.org/project/zxcvbn/>`_ is installed, it will check the password for complexity.

Be aware that ``zxcvbn`` is not actively being maintained, and has localization issues.

In addition to validation, unicode passwords should be normalized as specified
by NIST requirement: `5.1.1.2 Memorized Secret Verifiers`_. Normalization can
be disabled by setting the :py:data:`SECURITY_PASSWORD_NORMALIZE_FORM` to ``None``.
Validation and normalization is encapsulated in :class:`.PasswordUtil`.
This can be overridden by passing your class at app initialization time.
The :meth:`.PasswordUtil.validate` is passed additional kwargs to allow custom
validators more flexibility.
A custom validator can still call the underlying methods where appropriate:
:func:`flask_security.password_length_validator`, :func:`flask_security.password_complexity_validator`,
and :func:`flask_security.password_breached_validator`.

.. _5.1.1.2 Memorized Secret Verifiers: https://pages.nist.gov/800-63-3/sp800-63b.html#sec5


.. _generic_responses:

Generic Responses - Avoiding User Enumeration
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
How an application responds to API requests that contain identity or authentication information
can give would-be attackers insight into active users on the system. OWASP has a great `cheat-sheet`_ describing
this and useful ways to avoid it. Flask-Security supports this by setting the
:py:data:`SECURITY_RETURN_GENERIC_RESPONSES` configuration to ``True``. As documented in the cheat-sheet - this does
come with some usability concerns. The following endpoints are affected:

    * :py:data:`SECURITY_REGISTER_URL` - The same response will be returned whether the email (or username) is already in the
      system or not. JSON requests will ALWAYS return 200. If :py:data:`SECURITY_CONFIRMABLE` is set (it should be!), the
      `SECURITY_MSG_CONFIRM_REGISTRATION` message will be flashed for both new and existing email addresses. Detailed errors will still
      be returned for things like insufficient password complexity, etc.. In the case of trying to register an existing email, an email will be sent to that email address
      explaining that they are already registered and displaying the associated username (if any) and provide a hint on how to reset their
      password if they forgot it. In the case of a new email but an already registered username, an email will be sent saying that the
      user must try registering again with a different username.
    * :py:data:`SECURITY_LOGIN_URL` - For any errors (unknown username, inactive account, bad password) the `SECURITY_MSG_GENERIC_AUTHN_FAILED`
      message will be returned.
    * :py:data:`SECURITY_RESET_URL` - In all cases the `SECURITY_MSG_PASSWORD_RESET_REQUEST` message will be flashed. For JSON
      a 200 will always be returned (whether an email was sent or not).
      ``Note``: If the application overrides the form and adds an additional field (e.g. `captcha`) and that field has
      a validation error, a normal form error response will be returned (and JSON will return a 400).
    * :py:data:`SECURITY_CONFIRM_URL` - In all cases the `SECURITY_MSG_CONFIRMATION_REQUEST` message will be flashed. For JSON
      a 200 will always be returned (whether an email was sent or not).
      ``Note``: If the application overrides the form and adds an additional field (e.g. `captcha`) and that field has
      a validation error, a normal form error response will be returned (and JSON will return a 400).
    * :py:data:`SECURITY_US_SIGNIN_SEND_CODE_URL` - The `SECURITY_MSG_GENERIC_US_SIGNIN` message will be flashed in all cases -
      whether a selected method is setup for the user or not.
    * :py:data:`SECURITY_US_SIGNIN_URL` - For any errors (unknown username, inactive account, bad passcode) the `SECURITY_MSG_GENERIC_AUTHN_FAILED`
      message will be returned.
    * :py:data:`SECURITY_US_VERIFY_LINK_URL` - For any errors (unknown username, inactive account, bad passcode) the `SECURITY_MSG_GENERIC_AUTHN_FAILED`
      message will be returned.


In the case of an application using a ``username`` as an identity it should be noted that it is possible for a bad-actor to enumerate usernames, albeit slowly,
by parsing emails.

Note also that :py:data:`SECURITY_REQUIRES_CONFIRMATION_ERROR_VIEW` is ignored in these cases. If your application is using WebAuthn, be sure
to set :py:data:`SECURITY_WAN_ALLOW_USER_HINTS` to ``False``.


.. _cheat-sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages

.. _csrf_topic:

CSRF
~~~~
By default, Flask-Security, via Flask-WTForms protects all form based POSTS
from CSRF attacks using well vetted per-session hidden-form-field csrf-tokens.

Any web application that uses a session cookie for authentication must have CSRF protection.
For more details please read this `OWASP CSRF cheatsheet <https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.md>`_.
As mentioned in the OWASP cheatsheet - pure JSON requests should be immune from CSRF exploits ASSUMING that the application
has a properly set CORS policy. Flask-Security, via Werkzeug, is careful to ONLY accept JSON with an ``"application/+json"`` header.
However, currently, there is no way to configure Flask-Security to accept ONLY ``"application/json"`` - meaning that it is important
to properly pass CSRF tokens for ALL requests.

Flask-Security strives to support various options for both its endpoints (e.g. ``/login``)
and the application endpoints (protected with Flask-Security decorators such as :func:`.auth_required`).

If your application just uses forms that are derived from ``Flask-WTF::Flaskform`` - you are done.
All of Flask-Security's endpoints are form based (regardless of how the request was made).

Login CSRF
++++++++++++
Read more about this at `OWASP <https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.md#possible-csrf-vulnerabilities-in-login-forms>`_.

Logout CSRF
++++++++++++
Prior to release 5.9 the logout endpoint never accepted any input nor enabled CSRF protection so
there was never any possible errors. Furthermore, both ``"GET"`` and ``"POST"`` were accepted.
Best practice is to accept only ``"POST"`` requests to avoid trivial 'auto-logout' attacks.
Requiring CSRF for the logout endpoint is best practice - however there are many
sources that disagree with this (and in fact, security advisories are usually NOT issued for applications that don't
support that). The usability issue is that users may or may not be looking for an error when they click the logout button
and NOT logging them out is worse. Flask-Security supports requiring CSRF for logout with the
:py:data:`SECURITY_LOGOUT_CSRF` configuration option.

.. warning::
    Enabling CSRF protection means that the logout endpoint can return an error - be sure your application
    handles that. For form based applications, Flask-Security will return a 'Confirm Sign Out' template.

Behind-The-Scenes
++++++++++++++++++
Depending on configuration, there are 3 places CSRF tokens can be checked (in order):
  #) As part of an @before_request handler that Flask-WTF sets up if CSRFprotect(app) is called. On error
     this always returns HTTP 400 and small snippet of HTML. This can be disabled
     by setting app.config["WTF_CSRF_CHECK_DEFAULT"] = False.
  #) As part of a Flask-Security decorator (:func:`.unauth_csrf`, :func:`.auth_required`). On
     error, either a JSON response is returned OR CSRFError exception is raised and 400 is returned with the small snippet of HTML
     (the exception and default response is part of Flask-WTF).
  #) As part of form validation for any form derived from FlaskForm (which all Flask-Security
     forms are). An error here is recorded in the ``csrf_token`` field and the calling view
     decides whether to return 200 or 400.
     This is the default if no other configuration changes are made.

CSRF: Single-Page-Applications and AJAX/XHR
++++++++++++++++++++++++++++++++++++++++++++
If you are thinking about using authentication tokens in your browser-based UI - read
`this article <https://frontegg.com/blog/jwt-authentication>`_ (See Section 5 - Watch Out for XSS and CSRF Attacks)
on how and where to store authentication tokens. While the
article is talking about JWT it applies to Flask-Security tokens as well.

In general, it is considered more secure (and easier) to use sessions for browser
based UI, and tokens for service to service and scripts.

For SPA, and especially those that aren't served via your flask application, there are difficulties
with actually retrieving and using a CSRF token. There are 2 normal ways to do this:

 * Have the csrf-token available via a JSON GET request that can be attached as a
   header in every mutating request.
 * Have a cookie that can be read via JavaScript whose value is the csrf-token that
   can be attached as a header in every mutating request.

Flask-Security supports both solutions.

Explicit fetch and send of csrf-token
--------------------------------------
The current session CSRF token
is returned on every JSON GET request (to a Flask-Security endpoint) as ``response['csrf_token`]``.
For web applications that ARE served via flask, it is even easier to get the csrf-token -
`<https://flask-wtf.readthedocs.io/en/1.2.x/csrf/>`_ gives some useful tips.

Armed with the csrf-token, the UI must include that in every mutating operation.
Be careful NOT to include the csrf-token in non-mutating requests (such as GETs).
If your application uses GET to actually modify state - please stop.

An example using `axios <https://github.com/axios/axios>`_ ::


    # This will fetch the csrf-token. Note that we do a GET on the login endpoint
    # which will get us the csrf-token even though we aren't yet logged in.
    # Note further the 'data: null' and explicit Content-Type header - these are
    # critical, otherwise Flask-Security will return the login form.
    axios.get('/login',{data: null, headers: {'Content-Type': 'application/json'}}).then(function (resp) {
      csrf_token = resp.data['response']['csrf_token']
    })


    # This will add the token header to each outgoing mutating request.
    axios.interceptors.request.use(function (config) {
      if (["post", "delete", "patch", "put"].includes(config["method"])) {
        if (csrf_token !== '') {
          config.headers["X-CSRF-Token"] = csrf_token
        }
      }
      return config;
    }, function (error) {
      // Do something with request error
      return Promise.reject(error);
    });



Note that we use the header name ``X-CSRF-Token`` as that is one of the default
headers configured in Flask-WTF (*WTF_CSRF_HEADERS*)

To protect your application's endpoints (that presumably are not using Flask forms),
you need to enable CSRF as described in the FlaskWTF `documentation <https://flask-wtf.readthedocs.io/en/1.2.x/csrf/>`_: ::

    flask_wtf.CSRFProtect(app)

This will turn on CSRF protection on ALL endpoints, including Flask-Security. This protection differs slightly from
the default that is part of FlaskForm in that it will first look at the request body and see if it can find a form field that contains
the csrf-token, and if it can't, it will check if the request has a header that is listed in *WTF_CSRF_HEADERS* and use that.
Be aware that if you enable this it will ONLY work if you send the session cookie on each request.

.. note::
    It is IMPORTANT that you initialize/call ``CSRFProtect`` PRIOR to initializing Flask-Security.

.. note::
    Calling CSRFProtect(app) will setup a @before_request handler to verify CSRF - this occurs BEFORE any Flask-Security decorators
    or other view/form logic. One side effect is that CSRFProtect, on error, will raise a BadRequest error which returns a small
    piece of HTML by default - your application will need to add a Flask ErrorHandler to change that. Alternatively, and recommended
    is to set `WTF_CSRF_CHECK_DEFAULT` to `False` - which will disable the @before_request and let Flask-Security handle CSRF protection
    including properly returning a JSON response if the caller asks for it.

.. danger::
    If you set `WTF_CSRF_CHECK_DEFAULT` to `False` this will turn off CSRF checking for all your endpoints unless they are protected with
    @auth_required() or have explicit CSRF checking.


Using a Cookie
--------------
You can instruct Flask-Security to send a cookie that contains the csrf token.
The cookie will be set on a call to ``GET /login`` or ``GET /us-signin`` - as well as after a successful authentication.
This can be very convenient since various JavaScript AJAX packages are pre-configured to extract the contents of a cookie
and send it on every mutating request as an HTTP header. `axios`_ for example has a default configuration
that it will look for a cookie named ``XSRF-TOKEN`` and will send the contents of that back
in an HTTP header called ``X-XSRF-Token``. This means that if you use that package you don't need to make
any changes to your UI and just need the following configuration::

    # Have cookie sent
    app.config["SECURITY_CSRF_COOKIE_NAME"] = "XSRF-TOKEN"

    # Don't have csrf tokens expire (they are invalid after logout)
    app.config["WTF_CSRF_TIME_LIMIT"] = None

    # Enable CSRF protection
    flask_wtf.CSRFProtect(app)

Angular's `httpClient`_ also supports this.

For React based projects you are free to choose your http client (`fetch` is bundled by default). Retrieving the token is easy::

    fetch(url, {
      credentials: 'include',
      mode: 'cors',
      headers: {
        'Accept': 'application/json',
        'X-XSRF-TOKEN': getCookieValue('XSRF-TOKEN')
      }
    });

Sending the token on every mutating request is something that you should implement yourself. As an example an API call to an API
endpoint that does CSRF validation::

    function addUser(details) {
      return fetch('https://api.example.com/user', {
        mode: 'cors',
        method: 'POST',
        credentials: 'include',
        body: JSON.stringify(details),
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
          'X-XSRF-TOKEN': getCookieValue('XSRF-TOKEN')
        }
      }).then(response => {
        return response.json().then(data => {
          if (response.ok) {
            return data;
          } else {
            return Promise.reject({status: response.status, data});
          }
        });
      });
    }

When you have axios setup correctly, this is a lot easier::

    function addUser(details) {
      return axios.post('https://api.example.com/user', details);
    }


CSRF: Enable protection for session auth, but not token auth
+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
As mentioned above, CSRF is critical for any mutating operation where the authentication credentials are 'invisibly' sent - such as a session cookie -
from a browser. But if your endpoint a) can only be authenticated with an attached token or b) can be called either via session OR token;
it is often desirable not to force token API users to deal with CSRF. To solve this, we need to keep CSRFProtect from checking the csrf-token early in the
request and instead defer that decision to later decorators/code. Flask-Security's authentication decorators (:func:`.auth_required`,
:func:`.auth_token_required`, and :func:`.http_auth_required` all support calling csrf protection based on configuration::

    # Disable pre-request CSRF
    app.config["WTF_CSRF_CHECK_DEFAULT"] = False

    # Check csrf for session and http auth (but not token)
    app.config["SECURITY_CSRF_PROTECT_MECHANISMS"] = ["session", "basic"]

    # Enable CSRF protection
    flask_wtf.CSRFProtect(app)

    @app.route("/")
    @auth_required("token", "session")
    def home_page():

With this configuration, CSRF won't be required if the caller uses an authentication token, but if it uses
the session cookie it will.

CSRF: Pro-Tips
++++++++++++++
    #) Be aware that for CSRF to work, callers MUST send the session cookie. So
       for pure API (token based), and no session cookie - there is no way to support 'login CSRF'.
       So your app must set :py:data:`SECURITY_CSRF_IGNORE_UNAUTH_ENDPOINTS`
       (or clients must use CSRF/session cookie for logging
       in then once they have an authentication token, no further need for cookie).

    #) If you enable CSRFProtect(app) and you want to send request data as JSON,
       then you must include the CSRF token in the header (e.g. X-CSRF-Token)

    #) You must enable CSRFProtect(app) if you want to accept the CSRF token in the request
       header.

    #) Annotate each of your endpoints with a @auth_required decorator (and don't rely
       on just a @role_required or @login_required decorator) so that Flask-Security
       gets control at the appropriate place.

    #) If you can't use a decorator, Flask-Security exposes the underlying method
       :func:`flask_security.handle_csrf`.

    #) Consider starting by setting :py:data:`SECURITY_CSRF_IGNORE_UNAUTH_ENDPOINTS` to True. Your
       application likely doesn't need 'login CSRF' protection, and it is frustrating
       to not even be able to login via API!

    #) If you have unauthenticated endpoints that you want to protect with CSRF then
       use the :func:`flask_security.unauth_csrf` decorator.


.. _axios: https://github.com/axios/axios
.. _httpClient: https://angular.io/guide/http#security-xsrf-protection
