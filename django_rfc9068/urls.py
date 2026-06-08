from django.urls import path

from django_rfc9068.views import (
    OIDCAuthenticationCallbackView,
    OIDCAuthenticationLogoutView,
    OIDCAuthenticationRequestView,
)

urlpatterns = [
    path(
        "authenticate/",
        OIDCAuthenticationRequestView.as_view(),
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
