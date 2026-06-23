import logging
from abc import ABCMeta, abstractmethod
from dataclasses import dataclass
from typing import Any

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.contrib.auth.models import AbstractBaseUser
from django.core.exceptions import SuspiciousOperation
from django.http.request import HttpRequest
from django.urls import reverse
from httpx import Client, Response
from jwt.api_jws import PyJWS
from jwt.jwks_client import PyJWKClient
from rfc9068 import (
    ParsedAccessToken,
    RFC9068AccessTokenValidator,
    RFC9068AccessTokenValidatorInterface,
)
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

from django_rfc9068.id_token import (
    IDTokenValidatorFactory,
    IDTokenValidatorInterface,
    ParsedIDToken,
)
from django_rfc9068.utils import ClientFactoryInterface

UserModel = get_user_model()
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


class RefreshTokenMissingError(TokenResponseError): ...


class TokenResponseProcessorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, response: Response) -> tuple[str, str, str]: ...


class TokenResponseProcessor(TokenResponseProcessorInterface):
    def __call__(self, response: Response) -> tuple[str, str, str]:
        # Raise exception if status not 2xx
        response.raise_for_status()  # TODO: Handle failures more gracefully

        response_body = response.json()

        id_token = response_body.get("id_token")
        access_token = response_body.get("access_token")
        refresh_token = response_body.get("refresh_token")

        # Validate response
        if id_token is None:
            msg = "Expected id_token in response"
            raise IdTokenMissingError(msg)

        if access_token is None:
            msg = "Expected access_token in response"
            raise AccessTokenMissingError(msg)

        if refresh_token is None:
            msg = "Expected refresh_token in response"
            raise RefreshTokenMissingError(msg)

        return id_token, access_token, refresh_token


class TokenRetrieverInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(
        self,
        auth_code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> tuple[str, str, str]: ...


class TokenRetriever(TokenRetrieverInterface):
    _client: Client
    _process_response: TokenResponseProcessorInterface

    def __init__(
        self,
        client: Client,
        response_processor: TokenResponseProcessorInterface,
    ) -> None:
        self._client = client
        self._process_response = response_processor

    def __call__(
        self,
        auth_code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> tuple[str, str, str]:
        try:
            response = self._client.post(
                settings.RFC9068_TOKEN_URL,
                data={
                    "client_id": settings.RFC9068_CLIENT_ID,
                    "client_secret": settings.RFC9068_CLIENT_SECRET,
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": redirect_uri,
                    "scope": settings.RFC9068_SCOPE or "openid profile email",
                    "code_verifier": code_verifier,
                },
            )
        finally:
            self._client.close()

        return self._process_response(response)


class TokenRefresherInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, refresh_token: str) -> tuple[str, str, str]: ...


class TokenRefresher(TokenRefresherInterface):
    _create_client: ClientFactoryInterface
    _process_response: TokenResponseProcessorInterface

    def __init__(
        self,
        client_factory: ClientFactoryInterface,
        response_processor: TokenResponseProcessorInterface,
    ) -> None:
        self._create_client = client_factory
        self._process_response = response_processor

    def __call__(self, refresh_token: str) -> tuple[str, str, str]:
        client = self._create_client()
        try:
            response = client.post(
                settings.RFC9068_TOKEN_URL,
                data={
                    "client_id": settings.RFC9068_CLIENT_ID,
                    "client_secret": settings.RFC9068_CLIENT_SECRET,
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "scope": settings.RFC9068_SCOPE or "openid profile email",
                },
            )
        finally:
            client.close()

        return self._process_response(response)


class UserCreatorOrUpdaterInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(
            self,
            parsed_access_token: ParsedAccessToken,
            parsed_id_token: ParsedIDToken,
    ) -> AbstractBaseUser: ...


class UserCreatorOrUpdater(UserCreatorOrUpdaterInterface):
    def __call__(
        self,
        parsed_access_token: ParsedAccessToken,
        parsed_id_token: ParsedIDToken,
    ) -> AbstractBaseUser:
        try:
            user = UserModel.objects.get(username=parsed_access_token.payload.sub)
            # Update
            user.email = parsed_id_token.payload.email  # ty: ignore[unresolved-attribute]
            user.save()
        except UserModel.DoesNotExist:
            # Create
            user = UserModel.objects.create_user(  # ty: ignore[unresolved-attribute]
                parsed_access_token.payload.sub,
                email=parsed_id_token.payload.email,
            )

        return user


@dataclass
class OidcState:
    nonce: str
    code_verifier: str


class OidcSessionStateRetrieverInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, request: HttpRequest) -> OidcState: ...


class OidcSessionStateRetriever(OidcSessionStateRetrieverInterface):
    def __call__(self, request: HttpRequest) -> OidcState:
        state = request.GET.get("state")
        if state is None:
            msg = "State is missing from request!"
            raise SuspiciousOperation(msg)

        session_states = request.session.get("oidc_states", {})

        if state not in session_states:
            msg = "State not found in session!"
            raise SuspiciousOperation(msg)

        nonce = session_states[state].get("nonce", "INVALID")
        if nonce == "INVALID":
            msg = "Nonce seems to be missing from session!"
            raise SuspiciousOperation(msg)

        code_verifier = session_states[state].get("code_verifier", "INVALID")
        if code_verifier == "INVALID":
            msg = "Code verifier seems to be missing from session!"
            raise SuspiciousOperation(msg)

        # Remove from session to prevent replay attacks
        del request.session["oidc_states"][state]
        request.session.save()

        # Reset the session. This forces the session to get reloaded from the database
        # after fetching the token from the OpenID connect provider.
        # Without this step we would overwrite items that are being added/removed from
        # the session in parallel browser tabs.
        request.session = request.session.__class__(request.session.session_key)

        return OidcState(nonce=nonce, code_verifier=code_verifier)


class SessionTokenStorerInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(
        self, request: HttpRequest,
        id_token: str,
        refresh_token: str,
        parsed_id_token: ParsedIDToken,
    ) -> None: ...


class SessionTokenStorer(SessionTokenStorerInterface):
    def __call__(
        self,
        request: HttpRequest,
        id_token: str,
        refresh_token: str,
        parsed_id_token: ParsedIDToken,
    ) -> None:
        session = request.session
        session["id_token"] = id_token
        session["refresh_token"] = refresh_token
        session["parsed_id_token"] = parsed_id_token
        session.save()


class OIDCAuthenticationBackend(ModelBackend):
    _get_tokens: TokenRetrieverInterface
    _create_or_update_user: UserCreatorOrUpdaterInterface
    _validate_id_token: IDTokenValidatorInterface
    _validate_access_token: RFC9068AccessTokenValidatorInterface
    _get_oidc_state_from_session: OidcSessionStateRetrieverInterface
    _store_token_in_session: SessionTokenStorerInterface

    def __init__(
        self,
        token_retriever: TokenRetrieverInterface,
        user_creator_updater: UserCreatorOrUpdaterInterface,
        id_token_validator: IDTokenValidatorInterface,
        access_token_validator: RFC9068AccessTokenValidatorInterface,
        oidc_state_retriever: OidcSessionStateRetrieverInterface,
        session_token_storer: SessionTokenStorerInterface,
    ) -> None:
        super()

        self._get_tokens = token_retriever
        self._create_or_update_user = user_creator_updater
        self._validate_id_token = id_token_validator
        self._validate_access_token = access_token_validator
        self._get_oidc_state_from_session = oidc_state_retriever
        self._store_token_in_session = session_token_storer

    @override
    def authenticate(
        self,
        request: HttpRequest | None,
        username: str | None = None,
        password: str | None = None,
        **kwargs: Any,
    ) -> AbstractBaseUser | None:
        """This receives the auth code and exchanges it for an
        id token and access token and then validates them
        """
        if request is None:
            return None

        auth_code = request.GET.get("code")
        if auth_code is None:
            return None

        oidc_state = self._get_oidc_state_from_session(request)

        id_token, access_token, refresh_token = self._get_tokens(
            auth_code,
            request.build_absolute_uri(reverse("oidc_authentication_callback")),
            oidc_state.code_verifier,
        )

        parsed_id_token = self._validate_id_token(id_token, oidc_state.nonce)
        parsed_access_token = self._validate_access_token(access_token)

        # TODO: Store access token?
        self._store_token_in_session(request, id_token, refresh_token, parsed_id_token)

        return self._create_or_update_user(parsed_access_token, parsed_id_token)



def create_authentication_backend() -> OIDCAuthenticationBackend:
    return OIDCAuthenticationBackend(
        TokenRetriever(Client(http2=True), TokenResponseProcessor()),
        UserCreatorOrUpdater(),
        IDTokenValidatorFactory.create(
            settings.RFC9068_ISSUER,
            settings.RFC9068_AUDIENCE,
            settings.RFC9068_JWKS_URL,
        ),
        RFC9068AccessTokenValidatorFactory.create(),
        OidcSessionStateRetriever(),
        SessionTokenStorer(),
    )
