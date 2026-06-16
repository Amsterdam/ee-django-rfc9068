import logging
from base64 import urlsafe_b64encode
from hashlib import sha256
from typing import Literal
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from django.conf import settings
from django.contrib import auth
from django.contrib.sessions.exceptions import SuspiciousSession
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.urls import reverse
from django.utils.crypto import get_random_string
from django.utils.encoding import force_bytes
from django.utils.http import url_has_allowed_host_and_scheme
from django.views import View

logger = logging.getLogger(__name__)


class OIDCAuthenticationRequestView(View):
    """Redirect to provider authentication url"""

    MAX_STATES: Literal[10] = 10

    def get(self, request: HttpRequest) -> HttpResponse:
        request.session["oidc_login_next"] = request.GET.get("next")
        request.session.save()

        logger.debug(f"SAVED NEXT URL TO SESSION: {request.session.session_key},"
                     f" {request.session['oidc_login_next']}")

        state = get_random_string(32)
        nonce = get_random_string(32)
        code_verifier = get_random_string(64)
        # code_verifier = high-entropy cryptographic random STRING using the
        #    unreserved characters [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"
        #    from Section 2.3 of [RFC3986], with a minimum length of 43 characters
        #    and a maximum length of 128 characters.

        code_challenge = urlsafe_b64encode(
            force_bytes(
                sha256(
                    code_verifier.encode("ascii"),
                ).digest(),
            ),
        ).decode("utf-8")
        code_challenge = code_challenge.rstrip("=")

        parameters = {
            "response_type": "code",
            "scope": settings.RFC9068_SCOPE or "openid profile email",
            "client_id": settings.RFC9068_CLIENT_ID,
            "redirect_uri": request.build_absolute_uri(
                reverse("oidc_authentication_callback"),
            ),
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        query = urlencode(parameters)
        redirect_url = f"{settings.RFC9068_AUTH_URL}?{query}"

        self._store_state_to_session(request, state, nonce, code_verifier)

        return HttpResponseRedirect(redirect_url)

    def _store_state_to_session(
        self,
        request: HttpRequest,
        state: str,
        nonce: str,
        code_verifier: str,
    ) -> None:
        """We support multiple states in the session in order to allow parallel
        logins
        """
        states = request.session.get("oidc_states", {})

        if not isinstance(states, dict):
            msg = "States should be a dict!"
            raise TypeError(msg)

        if state not in states:
            states[state] = {"nonce": nonce, "code_verifier": code_verifier}

        while len(states) > self.MAX_STATES:
            key = next(iter(states))
            states.pop(key)

        request.session["oidc_states"] = states


class OIDCAuthenticationCallbackView(View):
    """The provider redirects back to this view, providing an authorization code"""

    def get(self, request: HttpRequest) -> HttpResponse:
        if request.GET.get("error") is not None or "state" not in request.GET:
            if request.user.is_authenticated:
                auth.logout(request)
            assert not request.user.is_authenticated  # noqa: S101

            return HttpResponseRedirect("/")

        user = auth.authenticate(request)

        if user is not None and user.is_active:
            next_url = request.session.get("oidc_login_next", "/")

            is_safe = url_has_allowed_host_and_scheme(
                next_url,
                settings.ALLOWED_LOGIN_REDIRECT_HOSTS,
                settings.REQUIRE_HTTPS_LOGIN_REDIRECT_URL,
            )
            if not is_safe:
                msg = "'next_url' should be a safe url!"
                raise SuspiciousSession(msg)

            # We need to call login() in order for the user id to be stored in the
            # session, if we don't there is no way to know which user belongs to
            # the session in the following requests.
            auth.login(request, user)

            return HttpResponseRedirect(next_url)

        return HttpResponseRedirect("/")


class OIDCAuthenticationLogoutView(View):
    """Logs out the current user and redirects to the login page"""

    def post(self, request: HttpRequest) -> HttpResponse:
        """https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout"""
        session = request.session
        id_token_hint = session.get("id_token")

        if "id_token" in session:
            del session["id_token"]

        auth.logout(request)

        url = settings.RFC9068_END_SESSION_ENDPOINT
        parsed_url = urlparse(url)
        parsed_query = parse_qsl(parsed_url.query)

        if isinstance(id_token_hint, str):
            # When specifying the `post_logout_redirect_uri`, the `id_token_hint`
            # is mandatory
            parsed_query.append(("id_token_hint", id_token_hint))

            post_logout_redirect_uri = request.build_absolute_uri(
                settings.RFC9068_POST_LOGOUT_REDIRECT_URI,
            )
            parsed_query.append(("post_logout_redirect_uri", post_logout_redirect_uri))

        query = urlencode(parsed_query)
        url = urlunparse(parsed_url._replace(query=query))

        return HttpResponseRedirect(url)
