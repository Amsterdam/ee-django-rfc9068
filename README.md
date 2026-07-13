# Django OIDC with RFC9068 Access Tokens
This library provides an implementation of [OpenID Connect (OIDC)](https://openid.net/)
core authentication in the form of an authentication backend, views to facilitate
redirects, and token refresh middleware, for [Django](https://www.djangoproject.com/)
applications that use the [templating system](https://docs.djangoproject.com/en/6.0/topics/templates/)
as well as for the [admin site](https://docs.djangoproject.com/en/6.0/ref/contrib/admin/).

It also features an implementation of
[Relying Party Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
to facilitate logging out. And support for authentication in applications that use the
[Django REST Framework](https://www.django-rest-framework.org).

At the moment it does not support any form of authorization, however this can be achieved using the Django framework's
[permission system](https://docs.djangoproject.com/en/6.0/topics/auth/default/#topic-authorization).

## How to use
### Installing
In order to use this library it first of all needs to be installed, for example using
[`uv`](https://docs.astral.sh/uv/):
```shell
uv add django-oidc-rfc9068
```
or using `pip`:
```shell
pip install django-oidc-rfc9068
```

### Configuring Django
We need to configure Django to use the library. Let's start by adding it to the
[INSTALLED_APPS](https://docs.djangoproject.com/en/6.0/ref/settings/#std-setting-INSTALLED_APPS)
setting:
```python
# settings.py

INSTALLED_APPS = [
    # ...
    "django_rfc9068.DjangoRFC9068Config",
    # ...
]
```
Next let's configure our authentication backend:
```python
AUTHENTICATION_BACKENDS = [
    "django_rfc9068.authentication.create_authentication_backend",
]
```
And the token refresh middleware:
```python
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_rfc9068.middleware.create_token_refresh_middleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]
```
To make this all work the library needs some information as well:
```python
from re import Pattern

RFC9068_SCOPE: str = "openid profile email"
RFC9068_CLIENT_ID: str = "django-rfc9068"
RFC9068_CLIENT_SECRET: str = "veryverysecretreadmevalue"
# Either specify the discovery url or specify the urls below
RFC9068_DISCOVERY_URL: str = "http://localhost:8002/realms/django-rfc9068/.well-known/openid-configuration"
# RFC9068_AUTH_URL: str = "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/auth"
# RFC9068_TOKEN_URL: str = "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/token"
# RFC9068_JWKS_URL: str = "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/certs"
# RFC9068_END_SESSION_ENDPOINT: str = "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/logout"
RFC9068_ISSUER: str = "http://localhost:8002/realms/django-rfc9068"
RFC9068_AUDIENCE: str = "django-rfc9068"
RFC9068_POST_LOGOUT_REDIRECT_URI: str = "/admin/login/"
RFC9068_URLS_EXCLUDED_FROM_REFRESH: list[str | Pattern] = [
    "oidc_authentication_request",
    "oidc_authentication_callback",
    "oidc_authentication_logout",
    "admin:index",
    "admin:login",
    "admin:logout",
    "/",
    "/api/",
]
```
Most of the required settings can be deduced from the [OIDC Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html)
url or should be provided by the [OpenID Provider](https://openid.net/specs/openid-connect-core-1_0.html#Terminology) admin.

#### Configure routes
In order for the redirects and the templates below to work, we need to register the routes:
```python
# urls.py

urlpatterns = [
    # ...
    path("oidc/", include("django_rfc9068.urls")),
    # ...
]
```

#### Override templates
Now that Django is all set up to use our code, we still need to point the admin site to our new authentication views.
That can be achieved by adding a new directory to the templates directory if that does not yet exist. In that new directory
we need to place the template files we would like to override. Which in our case is `base.html`, making sure it contains:
```html
<form id="logout-form" method="post" action="{% url 'oidc_authentication_logout' %}">
    {% csrf_token %}
    <button id="logout-form-button" type="submit">{% translate 'Log out' %}</button>
</form>
```
instead of the regular logout button, and `login.html`, making sure that contains:
```html
<a href="{% url 'oidc_authentication_request' %}?next={{ next }}" class="button" id="login-button">Login</a>
```
instead of the regular login button.

A similar approach can be followed to modify the templates of applications that use the templating system.

### Django REST Framework
Using the authentication class for Django REST Framework, can be done as in the following example:
```python
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from django_rfc9068.restframework.authentication import RFC9068OIDCAuthenticationFactory


class ApiForTestingView(APIView):
    authentication_classes = [RFC9068OIDCAuthenticationFactory.create]
    permission_classes = [IsAuthenticated]

    def get(self, _: Request) -> Response:
        return Response("Hello!")
```

### Customizing behavior
Although we do not want to encourage customizing the behavior of the library (we would rather discuss your issues
and receive your pull requests), it is quite easy to customize just about any part of the library.
It basically boils down to replacing the class that contains the logic you would to replace with your own
implementation and implementing your own factory to put the composition together.
Please have a look at the code to see how it is currently done.

## How does it work?

### Django template system and Django Admin site
#### Authentication
Applications built using the Django template system and as such the Django Admin site authenticate users through the
[Authorization Code Flow](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth) in combination with the
recommended [CSRF](https://owasp.org/www-community/attacks/csrf) protection using the `state` request parameter, the
`nonce` parameter to protect from replay attacks, and protection from interception attacks of the authorization code
using [PKCE](https://datatracker.ietf.org/doc/html/rfc7636).

So, how does that work exactly? Well, this library provides several views that need to be registered to facilitate
authentication using the authentication backend which this library also provides.
In order for a user to authenticate, they will need to be able to click a link or button that sends them to the route
`oidc_authentication_request`. The view will then generate the required `state`, `nonce` and PKCE values, store them in
the [session](https://docs.djangoproject.com/en/6.0/topics/http/sessions/) and redirect the user to the
[OP](https://openid.net/specs/openid-connect-core-1_0.html#Terminology), which will allow the user to supply their
credentials. Once the user has successfully provided their credentials and the OP decides that the user may continue,
the OP will redirect the user back to the application using an allowed redirect uri, that has to be configured on the
OP. Typically, this will be a url leading to the route `oidc_authentication_callback`.

With this redirect the OP provides an authorization code to the application, which is then passed on to the authentication
backend, which validates the `state`, `nonce` and PKCE values to make sure the request can be trusted and if okay,
fires off a request to the OP to exchange the authorization code for a set of tokens
(ID token, access token, and refresh token).

Once the tokens are received and deemed valid, they are stored in the session to be retrieved/used later.

The ID token contains the unique identifier of the user that is attempting authentication, which is available through
the [`sub` claim](https://openid.net/specs/openid-connect-core-1_0.html#IDToken). That value is then used as the
username in the Django user database. So, in order to find the user in the database we search through the database
for a user of which the username matches the `sub` claim. If we find one, we signal to Django that the user is now
authenticated, otherwise we attempt to create the user based on the `sub` claim and the `email` claim. If the value
of the `email` claim changes, we update the user database to reflect that change.

After the user is logged in, the user will be redirected to the route that was stored in the session under the
`oidc_login_next` key.

#### Refreshing tokens
At some point in time the ID token will expire and will need to be renewed in order for the application to confirm
that the user is still allowed access to the application. To facilitate that, this library provides middleware which
checks if the token is expired and to take appropriate action if it is.

In order to refresh the tokens, a request is sent to the OP, on receiving a successful response the new ID token is
validated and the session is updated.

See also: [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokens)

#### Logging out
When users log out by clicking a logout link or button, we do not just want to kill their Django session, but we also
want to signal to the OP that the user has requested logging out. The main reason for this is that the tokens of the
user may then be revoked and no longer usable. So should a token be leaked or stolen, the user can easily take quick
action to prevent any abuse.

In order for the above to work, it is necessary to send the user to the `oidc_authentication_logout` route.
The associated view will then clean up the session, log the user out of Django, and redirect the user to the OP to be
logged out there as well. If successful the OP will redirect the user back to an allowed post logout redirect uri.
The allowed post logout redirect uri needs to be configured on the OP side.

See also: [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)

### Django REST Framework
For applications built on the Django REST Framework, that require authentication, this library provides an
[authentication class](https://www.django-rest-framework.org/api-guide/authentication/).
The authentication class validates the `Authorization` request header and extracts the access token from it.
It then validates the access token following the rules laid out in RFC9068, using
[RFC9068 Access Token Validator](https://github.com/Amsterdam/ee-rfc9068-python-access-token-validator/).
If the token is valid, authentication is successful and access to the API is permitted. If the token is not valid
a failure response is returned, this includes the error codes as specified
[here](https://www.rfc-editor.org/rfc/rfc9068.html#section-4). Unfortunately we cannot match the correct status codes,
as DRF does not allow us much control over the status codes that are used when authentication fails.

A basic example of how to use the DRF authentication class can be used, can be found [here](/tests/urls.py).

## Development
### Containers
For the development of this library we provide a containerized setup that should work out of the box.
Running `docker compose build`, should produce a fresh set of container images.
Running `docker compose up -d`, should start the containers.
A shell can be obtained by running `docker compose exec django-rfc9068 bash`.
From that shell it is possible to run `uv` to manage the dependencies and to run development tools using `uv`:
```shell
# To update the dependencies
uv sync -U
# Running ruff to check the code style
uv run ruff check
# Running ty to perform a type check
uv run ty check
# Running the tests
uv run coverage run --source='./django_rfc9068' manage.py test
# Generate code coverage report
uv run coverage html
# etc...
```

### Test application
In order to be able to test things by hand, we have set up a minimal Django application which is automatically started
when the containers start. The admin site can be reached on [port 8000](http://localhost:8000/admin/login/).
There is also a DRF endpoint for testing available at http://localhost:8000/api/.
The test application uses a SQLite database, which is just a file called `rfc9068.sqlite` in the root of this repository.
Should you need to reset the database, just delete that file and restart the containers.

## Rationale
At the time of writing most of our Django and Django REST Framework applications
use the [Mozilla Django OIDC](https://github.com/mozilla/mozilla-django-oidc)
library, multiple different wrappers of that library and other libraries or custom
implementations within the application itself.
This presents us with some issues:
- It uses token introspection to validate access tokens, which is bad for performance
  and can be difficult to achieve with some IDPs
- It "refreshes" tokens by requesting new ones through the redirect flow, instead of
  using the refresh token
- It uses the email address as username to store users in the database, however the
  email claim is mutable
- It is highly configurable, which makes it easy to configure it incorrectly
- It is not very SOLID, causing it to not be very open to extension
- There is practically no logging, so it's hard to debug the configuration
- It is not typed and there are no stubs available
- It was originally written in 2016, it's impressive that it is still alive and
  kicking, but it's showing its age

On our migration journey from Keycloak to Entra ID, we discovered and are still
discovering differences in the OIDC/OAuth 2.0 implementation of the two.
In order to prevent these kind of issues from arising again in the future we decided
to stick as close to the standard(s) as possible, opting for a OIDC
implementation that follows the standards as closely as possible in combination with
[RFC9068](https://datatracker.ietf.org/doc/rfc9068/), by using our
[implementation](https://github.com/Amsterdam/ee-rfc9068-python-access-token-validator/).

Furthermore, it provides us with a trusted library which is a good base for standardization.
