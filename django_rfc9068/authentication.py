from typing import Any

import httpx
import logging
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.contrib.auth.models import AbstractBaseUser
from django.http.request import HttpRequest
from django.urls import reverse
from jwt.api_jws import PyJWS
from jwt.jwks_client import PyJWKClient
from rfc9068 import RFC9068AccessTokenValidator
from rfc9068.parser import (
    AccessTokenParser,
    HeaderParser,
    Padder,
    PayloadParser,
    SignatureParser,
)
from rfc9068.payload import AudienceValidator, ExpirationValidator, IssuerValidator
from rfc9068.signature import PyJwtJWKResolver, PyJwtSignatureValidator
from typing_extensions import override

from django_rfc9068.id_token import IDTokenValidatorFactory

logger = logging.getLogger(__name__)


class RFC9068AccessTokenValidatorFactory:
    @staticmethod
    def create() -> RFC9068AccessTokenValidator:
        return RFC9068AccessTokenValidator(
            AccessTokenParser(
                Padder(),
                HeaderParser(),
                PayloadParser(),
                SignatureParser(),
            ),
            PyJwtSignatureValidator(
                PyJwtJWKResolver(
                    PyJWKClient(settings.RFC9068_JWKS_URL),
                ),
                PyJWS(),
            ),
            IssuerValidator(),
            AudienceValidator(),
            ExpirationValidator(),
            ["RS256"],
            settings.RFC9068_ISSUER,
            settings.RFC9068_AUDIENCE,
        )


class TokenResponseError(Exception): ...


class IdTokenMissingError(TokenResponseError): ...


class AccessTokenMissingError(TokenResponseError): ...


class OIDCAuthenticationBackend(ModelBackend):
    UserModel = get_user_model()

    @override
    def authenticate(
        self,
        request: HttpRequest | None,
        username: str | None = None,
        password: str | None = None,
        **kwargs: Any,
    ) -> AbstractBaseUser | None:
        """This receives the auth code and exchanges it for an
        id and access token
        """
        logger.critical("HELLO")
        # TODO: Implement nonce and PKCE support?
        # TODO: Check state?

        if request is None:
            return None

        # Get auth code from query params
        auth_code = request.GET.get("code")

        # Get tokens
        with httpx.Client(http2=True) as client:
            response = client.post(
                settings.RFC9068_TOKEN_URL,
                data={
                    "client_id": settings.RFC9068_CLIENT_ID,
                    "client_secret": settings.RFC9068_CLIENT_SECRET,
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": request.build_absolute_uri(reverse("oidc_authentication_callback")),
                    "scope": settings.RFC9068_SCOPE or "openid profile email",
                },
            )

        # Raise exception if status not 2xx
        response.raise_for_status()

        response_body = response.json()

        # Validate response
        id_token = response_body.get("id_token")
        if id_token is None:
            msg = "Expected id_token in response"
            raise IdTokenMissingError(msg)

        access_token = response_body.get("access_token")
        if access_token is None:
            msg = "Expected access_token in response"
            raise AccessTokenMissingError(msg)

        # Validate id token
        validate_id_token = IDTokenValidatorFactory.create(
            settings.RFC9068_ISSUER,
            settings.RFC9068_AUDIENCE,
            settings.RFC9068_JWKS_URL,
        )
        parsed_id_token = validate_id_token(id_token)

        # Validate access token
        validate_access_token = RFC9068AccessTokenValidatorFactory.create()
        parsed_access_token = validate_access_token(access_token)

        # Find or create user by value of the `sub` claim and return it
        logger.error("Find or create user")
        user = None
        try:
            user = self.UserModel.objects.get(username=parsed_access_token.payload.sub)
        except self.UserModel.DoesNotExist:
            # TODO: Refactor to create_or_update
            user = self.UserModel.objects.create_superuser(  # ty: ignore[unresolved-attribute]
                parsed_id_token.payload.sub,
                email=parsed_id_token.payload.email,
            )

        # TODO: Store tokens?

        return user
