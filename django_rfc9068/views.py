import logging
from typing import Literal
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import auth
from django.core.exceptions import SuspiciousOperation
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.urls import reverse
from django.utils.crypto import get_random_string
from django.views import View

logger = logging.getLogger(__name__)


class OIDCAuthenticationRequestView(View):
    """Redirect to provider authentication url"""

    MAX_STATES: Literal[10] = 10

    def get(self, request: HttpRequest) -> HttpResponse:
        # TODO: Add nonce support
        # TODO: Add PKCE support
        request.session["oidc_login_next"] = request.GET.get("next")
        request.session.save()

        logger.debug(f"SAVED NEXT URL TO SESSION: {request.session.session_key},"
                     f" {request.session['oidc_login_next']}")

        state = get_random_string(32)
        nonce = get_random_string(32)
        parameters = {
            "response_type": "code",
            "scope": settings.RFC9068_SCOPE or "openid profile email",
            "client_id": settings.RFC9068_CLIENT_ID,
            "redirect_uri": request.build_absolute_uri(
                reverse("oidc_authentication_callback"),
            ),
            "state": state,
            "nonce": nonce,
        }
        query = urlencode(parameters)
        redirect_url = f"{settings.RFC9068_AUTH_URL}?{query}"

        self._store_state_to_session(request, state)

        return HttpResponseRedirect(redirect_url)

    def _store_state_to_session(self, request: HttpRequest, state: str) -> None:
        """We support multiple states in the session in order to allow parallel
        logins
        """
        states = request.session.get("oidc_states", [])

        if not isinstance(states, list):
            msg = "States should be a list!"
            raise TypeError(msg)

        if state not in states:
            states.append(state)

        if len(states) > self.MAX_STATES:
            states = states[len(states)-10:]

        request.session["oidc_states"] = states


class OIDCAuthenticationCallbackView(View):
    """The provider redirects back to this view, providing an authorization code"""

    def get(self, request: HttpRequest) -> HttpResponse:
        if request.GET.get("error") is not None or "state" not in request.GET:
            if request.user.is_authenticated:
                auth.logout(request)
            assert not request.user.is_authenticated  # noqa: S101

            return HttpResponseRedirect("/")

        self._check_state(request)

        user = auth.authenticate(request)

        if user is not None and user.is_active:
            next_url = request.session.get("oidc_login_next", "/")
            # TODO: Make sure the next url is safe, since it is derived from user
            #       data url_has_allowed_host_and_scheme

            # We need to call login() in order for the user id to be stored in the
            # session, if we don't there is no way to know which user belongs to
            # the session in the following requests.
            auth.login(request, user)

            return HttpResponseRedirect(next_url)

        return HttpResponseRedirect("/")

    def _check_state(self, request: HttpRequest) -> None:
        state = request.GET.get("state")
        if state not in request.session.get("oidc_states", []):
            msg = "State does not match!"
            raise SuspiciousOperation(msg)

        request.session["oidc_states"].remove(state)
        request.session.save()

        # Reset the session. This forces the session to get reloaded from the database
        # after fetching the token from the OpenID connect provider.
        # Without this step we would overwrite items that are being added/removed from
        # the session in parallel browser tabs.
        request.session = request.session.__class__(request.session.session_key)


class OIDCAuthenticationLogoutView(View):
    """Logs out the current user and redirects to the login page"""

    def post(self, request: HttpRequest) -> HttpResponse:
        # TODO: Handle back-/front-channel logouts correctly
        # TODO: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout

        auth.logout(request)

        return HttpResponseRedirect("/")
