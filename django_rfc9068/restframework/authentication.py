import logging
from abc import ABCMeta, abstractmethod
from typing import Any

from rest_framework import HTTP_HEADER_ENCODING
from rest_framework.authentication import (
    BaseAuthentication,
    get_authorization_header,
)
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.request import Request
from rfc9068 import RFC9068AccessTokenValidatorInterface
from rfc9068.core import InvalidTokenError
from typing_extensions import override

from django_rfc9068.authentication import RFC9068AccessTokenValidatorFactory
from django_rfc9068.utils import UserFinderOrCreator, UserFinderOrCreatorInterface

logger = logging.getLogger(__name__)

class HeaderError(Exception): ...


class MalformedHeaderError(HeaderError): ...


class HeaderMissingError(HeaderError): ...


class AccessTokenRetrieverInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, request: Request) -> str: ...


class AccessTokenRetriever(AccessTokenRetrieverInterface):
    def __call__(self, request: Request) -> str:
        header = get_authorization_header(request)
        if not header:
            raise HeaderMissingError

        decoded_header = header.decode(HTTP_HEADER_ENCODING)
        header_values = decoded_header.split()

        if len(header_values) != 2 or header_values[0].lower() != "bearer":  # noqa: PLR2004
            raise MalformedHeaderError

        return header_values[1]


class RFC9068OIDCAuthentication(BaseAuthentication):
    # Static properties
    _error_code: str | None = None
    _error_description: str | None = None
    # Regular properties
    _retrieve_access_token: AccessTokenRetrieverInterface
    _validate_access_token: RFC9068AccessTokenValidatorInterface
    _find_or_create_user: UserFinderOrCreatorInterface
    _www_authenticate_header_realm: str

    def __init__(
        self,
        access_token_retriever: AccessTokenRetrieverInterface,
        access_token_validator: RFC9068AccessTokenValidatorInterface,
        user_finder_or_creator: UserFinderOrCreatorInterface,
        www_authenticate_header_realm: str = "api",
    ) -> None:
        self._retrieve_access_token = access_token_retriever
        self._validate_access_token = access_token_validator
        self._find_or_create_user = user_finder_or_creator
        self._www_authenticate_header_realm = www_authenticate_header_realm

    @override
    def authenticate(self, request: Request) -> tuple[Any, Any] | None:
        """Authenticate the request and return a two-tuple of (user, token)."""
        try:
            access_token = self._retrieve_access_token(request)
        except HeaderError:
            RFC9068OIDCAuthentication._error_code = "invalid_request"
            RFC9068OIDCAuthentication._error_description = \
                "The WWW-Authenticate header is likely missing or malformed!"
            return None

        try:
            parsed_access_token = self._validate_access_token(access_token)
        except InvalidTokenError as error:
            msg = str(error)
            RFC9068OIDCAuthentication._error_code = "invalid_token"
            RFC9068OIDCAuthentication._error_description = msg
            raise AuthenticationFailed(msg) from error

        user = self._find_or_create_user(parsed_access_token.payload.sub)

        return user, access_token

    @override
    def authenticate_header(self, request: Request) -> str | None:
        """Return a string to be used as the value of the `WWW-Authenticate`
        header in a `401 Unauthenticated` response, or `None` if the
        authentication scheme should return `403 Permission Denied` responses.
        https://www.rfc-editor.org/info/rfc6750/#section-3.1

        DRF unfortunately instantiates a new instance, to call this method.
        So in order to relay the error code and description, we use class (static)
        variables, which we reset here just to be sure.
        """
        header_string = (f'WWW-Authenticate: Bearer realm='
                         f'"{self._www_authenticate_header_realm}"')

        if RFC9068OIDCAuthentication._error_code is not None:
            header_string += f', error="{self._error_code}"'

            if RFC9068OIDCAuthentication._error_description is not None:
                header_string += (f', error_description='
                                  f'"{RFC9068OIDCAuthentication._error_description}"')

        RFC9068OIDCAuthentication._error_code = None
        RFC9068OIDCAuthentication._error_description = None

        return header_string


class RFC9068OIDCAuthenticationFactory:
    @staticmethod
    def create() -> RFC9068OIDCAuthentication:
        return RFC9068OIDCAuthentication(
            AccessTokenRetriever(),
            RFC9068AccessTokenValidatorFactory.create(),
            UserFinderOrCreator(),
        )
