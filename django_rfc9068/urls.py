from django.urls import path

from django_rfc9068.utils import (
    AuthUrlBuilder,
    CodeChallengeGenerator,
    CodeVerifierGenerator,
    NonceGenerator,
    SessionStateStorer,
    StateGenerator,
)
from django_rfc9068.views import (
    OIDCAuthenticationCallbackView,
    OIDCAuthenticationLogoutView,
    OIDCAuthenticationRequestView,
)

urlpatterns = [
    path(
        "authenticate/",
        OIDCAuthenticationRequestView.as_view(
            _generate_state=StateGenerator(),
            _generate_nonce=NonceGenerator(),
            _generate_code_verifier=CodeVerifierGenerator(),
            _generate_code_challenge=CodeChallengeGenerator(),
            _store_state_to_session=SessionStateStorer(),
            _build_auth_url=AuthUrlBuilder(),
        ),
        name="oidc_authentication_request",
    ),
    path(
        "callback/",
        OIDCAuthenticationCallbackView.as_view(),
        name="oidc_authentication_callback",
    ),
    path(
        "logout/",
        OIDCAuthenticationLogoutView.as_view(),
        name="oidc_authentication_logout",
    ),
]
