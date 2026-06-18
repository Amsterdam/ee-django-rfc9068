from unittest import TestCase
from unittest.mock import Mock

from django.contrib.auth import get_user_model
from django.contrib.auth.models import AbstractUser
from django.core.exceptions import SuspiciousOperation
from django.http import HttpRequest
from django.test import TransactionTestCase
from httpx import Client, HTTPStatusError, Request, Response
from rfc9068 import ParsedAccessToken, RFC9068AccessTokenValidatorInterface
from rfc9068.parser import BaseJWTHeader
from rfc9068.payload import Payload as AccessTokenPayload

from django_rfc9068.authentication import (
    AccessTokenMissingError,
    IdTokenMissingError,
    OIDCAuthenticationBackend,
    OidcSessionStateRetriever,
    OidcSessionStateRetrieverInterface,
    RefreshTokenMissingError,
    SessionTokenStorer,
    SessionTokenStorerInterface,
    TokenResponseProcessor,
    TokenResponseProcessorInterface,
    TokenRetriever,
    TokenRetrieverInterface,
    UserCreatorOrUpdater,
    UserCreatorOrUpdaterInterface,
)
from django_rfc9068.id_token import IDTokenValidatorInterface, JWTHeader, ParsedIDToken
from django_rfc9068.id_token import Payload as IDTokenPayload

UserModel = get_user_model()


class TestTokenResponseProcessor(TestCase):
    def setUp(self) -> None:
        self.process = TokenResponseProcessor()

    def test_when_response_status_is_not_2xx_exception_is_raised(self) -> None:
        error = HTTPStatusError(
            "Test error",
            request=Mock(Request),
            response=Mock(Response),
        )
        response = Mock(Response)
        response.raise_for_status.side_effect = error

        with self.assertRaises(HTTPStatusError) as context:
            self.process(response)

        self.assertIs(context.exception, error)

    def test_exception_is_raised_when_id_token_is_missing(self) -> None:
        response = Mock(Response)
        response.json.return_value = {
            "access_token": "supersecurestring",
            "refresh_token": "refresh",
        }

        with self.assertRaises(IdTokenMissingError):
            self.process(response)

    def test_exception_is_raised_when_access_token_is_missing(self) -> None:
        response = Mock(Response)
        response.json.return_value = {
            "id_token": "supersecurestring",
            "refresh_token": "refresh",
        }

        with self.assertRaises(AccessTokenMissingError):
            self.process(response)

    def test_exception_is_raised_when_refresh_token_is_missing(self) -> None:
        response = Mock(Response)
        response.json.return_value = {
            "id_token": "supersecurestring",
            "access_token": "supersecurestring",
        }

        with self.assertRaises(RefreshTokenMissingError):
            self.process(response)


class TestTokenRetriever(TestCase):
    def setUp(self) -> None:
        self.access_token = "thisisanaccesstoken"  # noqa: S105
        self.id_token = "thisisanidtoken"  # noqa: S105
        self.refresh_token = "thisisarefreshtoken"  # noqa: S105
        self.client = Mock(Client)
        self.response_processor = Mock(
            TokenResponseProcessorInterface,
            return_value=(self.id_token, self.access_token, self.refresh_token),
        )
        self.retrieve_tokens = TokenRetriever(self.client, self.response_processor)

    def test_httpx_exceptions_are_still_raised(self) -> None:
        error = ValueError("Test error")
        self.client.post.side_effect = error

        with self.assertRaises(ValueError) as context:
            self.retrieve_tokens("auth_code", "redirect_uri", "code_verifier")

        self.assertIs(context.exception, error)
        self.client.close.assert_called_once()

    def test_token_retriever_can_retrieve_tokens(self) -> None:

        response = Mock(Response)
        self.client.post.return_value = response

        retrieved_id_token, retrieved_access_token, retrieved_refresh_token = (
            self.retrieve_tokens("auth_code", "redirect_uri", "code_verifier"))

        self.assertEqual(retrieved_access_token, self.access_token)
        self.assertEqual(retrieved_id_token, self.id_token)
        self.assertEqual(retrieved_refresh_token, self.refresh_token)


class TestUserCreatorOrUpdater(TransactionTestCase):
    def setUp(self) -> None:
        self.user_id = "hellowitsme"
        self.user_email = "me@example.com"
        access_token_payload = AccessTokenPayload(
            iss="http://keycloak:8002/realms/django-rfc9068",  # ty: ignore[invalid-argument-type]
            aud="",
            sub=self.user_id,
            exp=1234,
            iat=123,
            client_id="django-rfc9068",
            jti="",
        )
        self.access_token = ParsedAccessToken(
            Mock(BaseJWTHeader),
            "raw_header",
            access_token_payload,
            "raw_payload",
            b"signature",
        )
        id_token_payload = IDTokenPayload(
            iss="http://keycloak:8002/realms/django-rfc9068",  # ty: ignore[invalid-argument-type]
            aud="",
            sub=self.user_id,
            exp=1234,
            iat=123,
            email=self.user_email,
        )
        self.id_token = ParsedIDToken(
            Mock(JWTHeader),
            "raw_header",
            id_token_payload,
            "raw_payload",
            b"signature",
        )
        self.create_or_update_user = UserCreatorOrUpdater()

    def test_creates_user_when_it_does_not_exist(self) -> None:
        user = self.create_or_update_user(self.access_token, self.id_token)

        self.assertIsNotNone(user.pk)
        self.assertEqual(user.get_username(), self.user_id)
        self.assertEqual(user.email, self.user_email)  # ty: ignore[unresolved-attribute]

    def test_updates_user_when_it_does_exist(self) -> None:
        user = UserModel.objects.create_user(  # ty: ignore[unresolved-attribute]
            self.user_id,
            email="someoneelse@example.com",
        )

        updated_user = self.create_or_update_user(self.access_token, self.id_token)

        self.assertEqual(user.pk, updated_user.pk)
        self.assertEqual(updated_user.username, self.user_id)  # ty: ignore[unresolved-attribute]
        self.assertEqual(updated_user.email, self.user_email)  # ty: ignore[unresolved-attribute]


class SessionDict(dict):
    session_key = ""
    def save(self) -> None: ...


class TestOIDCAuthenticationBackend(TestCase):
    def setUp(self) -> None:
        self.backend = OIDCAuthenticationBackend(
            Mock(TokenRetrieverInterface),
            Mock(UserCreatorOrUpdaterInterface),
            Mock(IDTokenValidatorInterface),
            Mock(RFC9068AccessTokenValidatorInterface),
            Mock(OidcSessionStateRetrieverInterface),
            Mock(SessionTokenStorerInterface),
        )

    def test_returns_none_when_request_is_none(self) -> None:
        user = self.backend.authenticate(None)
        self.assertIsNone(user)

    def test_returns_none_when_auth_code_is_missing_from_request(self) -> None:
        request = Mock(HttpRequest)
        request.GET = {}

        user = self.backend.authenticate(request)
        self.assertIsNone(user)

    def test_returns_none_when_auth_code_is_none(self) -> None:
        request = Mock(HttpRequest)
        request.GET = {"code": None}

        user = self.backend.authenticate(request)
        self.assertIsNone(user)

    def test_returns_user_if_all_is_well(self) -> None:
        request = Mock(HttpRequest)
        request.GET = {"code": "supersecretauthcode", "state": "testing"}

        self.backend._get_tokens.return_value = \
            ("id_token", "access_token", "refresh_token")  # ty: ignore[unresolved-attribute]  # noqa: SLF001
        user_mock = Mock(AbstractUser)
        self.backend._create_or_update_user.return_value = user_mock  # ty: ignore[unresolved-attribute]  # noqa: SLF001

        user = self.backend.authenticate(request)

        self.assertIs(user, user_mock)
        self.backend._get_tokens.assert_called_once()  # ty: ignore[unresolved-attribute]  # noqa: SLF001
        self.backend._validate_id_token.assert_called_once()  # ty: ignore[unresolved-attribute]  # noqa: SLF001
        self.backend._validate_access_token.assert_called_once()  # ty: ignore[unresolved-attribute]  # noqa: SLF001
        self.backend._create_or_update_user.assert_called_once()  # ty: ignore[unresolved-attribute]  # noqa: SLF001


class TestOidcSessionStateRetriever(TestCase):
    def setUp(self) -> None:
        self.retrieve = OidcSessionStateRetriever()

    def test_raises_when_state_is_not_in_query_parameters(self) -> None:
        request = Mock(HttpRequest)
        request.GET = {}

        with self.assertRaises(SuspiciousOperation) as exc_info:
            self.retrieve(request)

        self.assertEqual(str(exc_info.exception), "State is missing from request!")

    def test_raises_when_state_is_not_in_session_states(self) -> None:
        request = Mock(HttpRequest)
        request.GET = {"state": "somestatefulvalue"}
        request.session = SessionDict()

        with self.assertRaises(SuspiciousOperation) as exc_info:
            self.retrieve(request)

        self.assertEqual(str(exc_info.exception), "State not found in session!")

    def test_raises_when_nonce_is_missing(self) -> None:
        request = Mock(HttpRequest)
        request.GET = {"state": "somestatefulvalue"}
        request.session = SessionDict()
        request.session["oidc_states"] = {"somestatefulvalue": {}}

        with self.assertRaises(SuspiciousOperation) as exc_info:
            self.retrieve(request)

        self.assertEqual(
            str(exc_info.exception),
            "Nonce seems to be missing from session!",
        )

    def test_raises_when_code_verifier_is_missing(self) -> None:
        request = Mock(HttpRequest)
        request.GET = {"state": "somestatefulvalue"}
        request.session = SessionDict()
        request.session["oidc_states"] = {"somestatefulvalue": {"nonce": ""}}

        with self.assertRaises(SuspiciousOperation) as exc_info:
            self.retrieve(request)

        self.assertEqual(
            str(exc_info.exception),
            "Code verifier seems to be missing from session!",
        )

    def test_retrieves_state_from_session(self) -> None:
        request = Mock(HttpRequest)
        request.GET = {"state": "somestatefulvalue"}
        request.session = SessionDict()
        request.session["oidc_states"] = {
            "somestatefulvalue": {
                "nonce": "nonce_value",
                "code_verifier": "verifier_value",
            },
        }

        state = self.retrieve(request)

        self.assertEqual(state.nonce, "nonce_value")
        self.assertEqual(state.code_verifier, "verifier_value")
        # There is no db here, so in this test case the session will be empty
        self.assertEqual(request.session, {})


class TestSessionTokenStorer(TestCase):
    def setUp(self) -> None:
        self.store = SessionTokenStorer()

    def test_stores_token_in_session(self) -> None:
        request = Mock(HttpRequest)
        request.session = SessionDict()
        request.session.save = Mock()  # ty: ignore[invalid-assignment]

        self.store(request, "our-id-token", "our-refresh-token", Mock(ParsedIDToken))

        request.session.save.assert_called_once()  # ty: ignore[unresolved-attribute]
        self.assertEqual(request.session.get("id_token"), "our-id-token")
