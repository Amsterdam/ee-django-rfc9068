import logging
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import auth
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.urls import reverse
from django.views import View

logger = logging.getLogger(__name__)


class OIDCAuthenticationRequestView(View):
    """Redirect to provider authentication url"""

    def get(self, request: HttpRequest) -> HttpResponse:
        # TODO: Use state
        # TODO: Add nonce support
        # TODO: Add PKCE support
        request.session["oidc_login_next"] = request.GET.get("next")
        request.session.save()

        logger.debug(f"SAVED NEXT URL TO SESSION: {request.session.session_key}, {request.session['oidc_login_next']}")

        parameters = {
            "response_type": "code",
            "scope": settings.RFC9068_SCOPE or "openid profile email",
            "client_id": settings.RFC9068_CLIENT_ID,
            "redirect_uri": request.build_absolute_uri(reverse("oidc_authentication_callback")),
        }
        query = urlencode(parameters)
        redirect_url = f"{settings.RFC9068_AUTH_URL}?{query}"

        return HttpResponseRedirect(redirect_url)


class OIDCAuthenticationCallbackView(View):
    """The provider redirects back to this view, providing an authorization code"""

    def get(self, request: HttpRequest) -> HttpResponse:
        if request.GET.get("error") is not None:
            if request.user.is_authenticated:
                auth.logout(request)
            assert not request.user.is_authenticated

            return HttpResponseRedirect("/")

        user = auth.authenticate(request)

        logger.debug(f"AUTH USER: {user}, AUTHENTICATED: {user.is_authenticated}, ACTIVE: {user.is_active}")

        if user is not None and user.is_active:
            next_url = request.session.get("oidc_login_next", "/")
            # TODO: Make sure the next url is safe, since it is derived from user data (url_has_allowed_host_and_scheme)

            # We need to call login() in order for the user id to be stored in the session,
            # if we don't there is no way to know which user belongs to the session in the following requests.
            auth.login(request, user)

            return HttpResponseRedirect(next_url)

        return HttpResponseRedirect("/")


class OIDCAuthenticationLogoutView(View):
    """Logs out the current user and redirects to the login page"""

    def post(self, request: HttpRequest) -> HttpResponse:
        # TODO: Handle back-/front-channel logouts correctly
        # TODO: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout

        auth.logout(request)

        return HttpResponseRedirect("/")
