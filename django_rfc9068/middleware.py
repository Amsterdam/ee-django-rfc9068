import logging
from abc import ABCMeta, abstractmethod
from collections.abc import Callable
from re import Pattern

from django.conf import settings
from django.contrib import auth
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect, JsonResponse
from django.urls import reverse
from httpx import HTTPError
from rfc9068 import ExpirationValidatorInterface
from rfc9068.payload import ExpirationValidator, ExpiredTokenError

from django_rfc9068.authentication import (
    SessionTokenStorer,
    SessionTokenStorerInterface,
    TokenRefresher,
    TokenRefresherInterface,
    TokenResponseProcessor,
)
from django_rfc9068.id_token import (
    ParsedIDToken,
    RefreshedIDTokenValidatorFactory,
    RefreshedIDTokenValidatorInterface,
)
from django_rfc9068.utils import ClientFactory

logger = logging.getLogger(__name__)


class ExcludedUrlsResolverInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self) -> list[str]: ...


class ExcludedUrlsResolver(ExcludedUrlsResolverInterface):
    def __call__(self) -> list[str]:
        urls = []

        for url in settings.RFC9068_URLS_EXCLUDED_FROM_REFRESH:
            append = url
            if not url.startswith("/"):
                append = reverse(url)

            urls.append(append)

        return urls


class ExcludedRegexBasedUrlsResolverInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self) -> list[Pattern]: ...


class ExcludedRegexBasedUrlsResolver(ExcludedRegexBasedUrlsResolverInterface):
    def __call__(self) -> list[Pattern]:
        urls = []

        for url in settings.RFC9068_URLS_EXCLUDED_FROM_REFRESH:
            if isinstance(url, Pattern):
                urls.append(url)

        return urls


class RefreshTokensMiddleware:
    _get_response: Callable[[HttpRequest], HttpResponse]
    _validate_expiry: ExpirationValidatorInterface
    _get_excluded_urls: ExcludedUrlsResolverInterface
    _get_excluded_regex_urls: ExcludedRegexBasedUrlsResolverInterface
    _refresh_tokens: TokenRefresherInterface
    _validate_refreshed_id_token: RefreshedIDTokenValidatorInterface
    _store_tokens_in_session: SessionTokenStorerInterface

    def __init__(
        self,
        get_response: Callable[[HttpRequest], HttpResponse],
        expiration_validator: ExpirationValidatorInterface,
        excluded_urls_resolver: ExcludedUrlsResolverInterface,
        excluded_regex_urls_resolver: ExcludedRegexBasedUrlsResolverInterface,
        token_refresher: TokenRefresherInterface,
        refreshed_id_token_validator: RefreshedIDTokenValidatorInterface,
        session_token_storer: SessionTokenStorerInterface,
    ) -> None:
        self._get_response = get_response
        self._validate_expiry = expiration_validator
        self._get_excluded_urls = excluded_urls_resolver
        self._get_excluded_regex_urls = excluded_regex_urls_resolver
        self._refresh_tokens = token_refresher
        self._validate_refreshed_id_token = refreshed_id_token_validator
        self._store_tokens_in_session = session_token_storer

    def __call__(self, request: HttpRequest) -> HttpResponse:  # noqa: PLR0911
        """Refresh the user's tokens"""
        response = self._get_response(request)

        # Some urls (like public ones, and the ones of this package) do not need this
        if request.path in self._get_excluded_urls():
            return response

        # We also support regex based paths/urls
        excluded_regex_urls = self._get_excluded_regex_urls()
        for regex_url in excluded_regex_urls:
            if regex_url.match(request.path):
                return response

        parsed_id_token = request.session.get("parsed_id_token")
        if not isinstance(parsed_id_token, ParsedIDToken):
            return self._get_failure_response(
                "Expected parsed ID token in session!",
                request,
            )

        try:
            self._validate_expiry(parsed_id_token.payload)
        except ExpiredTokenError:
            ...
        else:
            return response

        refresh_token = request.session.get("refresh_token")
        if not isinstance(refresh_token, str):
            return self._get_failure_response(
                "Expected refresh token in session!",
                request,
            )

        # Request token refresh
        try:
            id_token, _, refresh_token = self._refresh_tokens(refresh_token)
        except HTTPError:
            return self._get_failure_response(
                "Expected refresh token in session!",
                request,
            )

        # Validate new id token
        new_parsed_id_token = self._validate_refreshed_id_token(
            parsed_id_token, id_token,
        )

        # Update session
        self._store_tokens_in_session(
            request, id_token, refresh_token, new_parsed_id_token,
        )

        return response

    def _get_failure_response(self, msg: str, request: HttpRequest) -> HttpResponse:
        auth.logout(request)

        if request.headers.get("x-requested-with") == "XMLHttpRequest":
            # Almost all XHR request handling in client-side code struggles
            # with redirects since redirecting to a page where the user
            # is supposed to do something is extremely unlikely to work
            # in an XHR request. Make a special response for these kinds
            # of requests.
            # The use of 403 Forbidden is to match the fact that this
            # middleware doesn't really want the user in if they don't
            # refresh their session.
            return JsonResponse({"message": msg}, status=403)

        return HttpResponseRedirect("/")


def create_token_refresh_middleware(
    get_response: Callable[[HttpRequest], HttpResponse],
) -> RefreshTokensMiddleware:
    return RefreshTokensMiddleware(
        get_response,
        ExpirationValidator(),
        ExcludedUrlsResolver(),
        ExcludedRegexBasedUrlsResolver(),
        TokenRefresher(ClientFactory(), TokenResponseProcessor()),
        RefreshedIDTokenValidatorFactory.create(),
        SessionTokenStorer(),
    )
