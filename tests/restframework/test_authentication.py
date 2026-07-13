from unittest import TestCase
from unittest.mock import Mock, patch

import httpx
from django.contrib.auth import get_user_model
from django.contrib.auth.base_user import AbstractBaseUser
from django.test import TransactionTestCase
from django.urls import reverse
from rest_framework import status
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.request import Request
from rfc9068 import ParsedAccessToken, RFC9068AccessTokenValidatorInterface
from rfc9068.core import InvalidTokenError
from rfc9068.payload import Payload

from django_rfc9068.restframework.authentication import (
    AccessTokenRetriever,
    AccessTokenRetrieverInterface,
    HeaderError,
    HeaderMissingError,
    MalformedHeaderError,
    RFC9068OIDCAuthentication,
)
from django_rfc9068.utils import UserFinderOrCreatorInterface

UserModel = get_user_model()


class TestRFC9068OIDCAuthentication(TestCase):
    def setUp(self) -> None:
        self.access_token_retriever = Mock(AccessTokenRetrieverInterface)
        self.access_token_validator = Mock(RFC9068AccessTokenValidatorInterface)
        self.user_finder_or_creator = Mock(UserFinderOrCreatorInterface)
        self.authentication = RFC9068OIDCAuthentication(
            self.access_token_retriever,
            self.access_token_validator,
            self.user_finder_or_creator,
        )

    def test_header_error(self) -> None:
        self.access_token_retriever.side_effect = HeaderError()

        result = self.authentication.authenticate(Mock(Request))
        header_string = self.authentication.authenticate_header(Mock(Request))

        self.assertIsNone(result)
        self.assertEqual(
            header_string,
            'WWW-Authenticate: Bearer realm="api", '
            'error="invalid_request", '
            'error_description="The WWW-Authenticate header is likely '
            'missing or malformed!"',
        )

    def test_invalid_token(self) -> None:
        self.access_token_retriever.return_value = "access_token"
        msg = "Something went wrong."
        self.access_token_validator.side_effect = InvalidTokenError(msg)

        with self.assertRaises(AuthenticationFailed) as exc_info:
            self.authentication.authenticate(Mock(Request))
        header_string = self.authentication.authenticate_header(Mock(Request))

        self.assertEqual(str(exc_info.exception), msg)
        self.assertEqual(
            header_string,
            'WWW-Authenticate: Bearer realm="api", '
            'error="invalid_token", '
            'error_description="Something went wrong."',
        )

    def test_can_authenticate(self) -> None:
        mock_user = Mock(AbstractBaseUser)
        token = "access_token"  # noqa: S105
        self.access_token_retriever.return_value = token
        payload = Mock(Payload)
        payload.sub = "subway"
        parsed_mock_token = Mock(ParsedAccessToken)
        parsed_mock_token.payload = payload
        self.access_token_validator.return_value = parsed_mock_token
        self.user_finder_or_creator.return_value = mock_user

        result = self.authentication.authenticate(Mock(Request))

        assert result is not None  # noqa: S101
        self.assertIsInstance(result, tuple)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0], mock_user)
        self.assertEqual(result[1], token)


class TestAccessTokenRetriever(TestCase):
    def setUp(self) -> None:
        self.retrieve_access_token = AccessTokenRetriever()

    def test_raises_when_header_missing(self) -> None:
        with patch(
            "django_rfc9068.restframework.authentication.get_authorization_header",
            return_value=b"",
        ), self.assertRaises(HeaderMissingError):
            self.retrieve_access_token(Mock(Request))

    def test_raises_when_header_contains_only_one_word(self) -> None:
        with patch(
            "django_rfc9068.restframework.authentication.get_authorization_header",
            return_value=b"Hello!",
        ), self.assertRaises(MalformedHeaderError):
            self.retrieve_access_token(Mock(Request))

    def test_raises_when_header_contains_more_than_two_words(self) -> None:
        with patch(
            "django_rfc9068.restframework.authentication.get_authorization_header",
            return_value=b"Hello These Are Too Many Words!",
        ), self.assertRaises(MalformedHeaderError):
            self.retrieve_access_token(Mock(Request))

    def test_raises_when_header_two_words_but_the_first_is_not_bearer(self) -> None:
        with patch(
            "django_rfc9068.restframework.authentication.get_authorization_header",
            return_value=b"Hello base64encoded_str_here",
        ), self.assertRaises(MalformedHeaderError):
            self.retrieve_access_token(Mock(Request))

    def test_can_retrieve_access_token(self) -> None:
        expected_access_token = "access_token"  # noqa: S105
        with patch(
            "django_rfc9068.restframework.authentication.get_authorization_header",
            return_value=b"Bearer access_token",
        ):
            access_token = self.retrieve_access_token(Mock(Request))

        self.assertEqual(access_token, expected_access_token)


class TestAuthenticationWithRealEndpoint(TransactionTestCase):
    def setUp(self) -> None:
        self.path = reverse("api")

    def get_token(self, client_id: str, client_secret: str) -> str:
        with httpx.Client() as client:
            response = client.post(
                "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": client_id,
                    "client_secret": client_secret,
                },
            )

        body = response.json()
        return body.get("access_token")

    def test_denies_access_when_no_token_provided(self) -> None:
        response = self.client.get(self.path)

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        header = response.headers.get("WWW-Authenticate")
        self.assertIsNotNone(header)
        self.assertEqual(
            header,
            'WWW-Authenticate: Bearer realm="api", '
            'error="invalid_request", '
            'error_description="The WWW-Authenticate header is likely missing or '
            'malformed!"',
        )
        self.assertEqual(
            response.json(),
            {"detail": "Authentication credentials were not provided."},
        )

    def test_denies_access_when_token_malformed(self) -> None:
        response = self.client.get(
            self.path,
            headers={"Authorization": "Bearer Hello!"},
        )

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

        header = response.headers.get("WWW-Authenticate")
        self.assertIsNotNone(header)
        self.assertEqual(
            header,
            'WWW-Authenticate: Bearer realm="api", '
            'error="invalid_token", '
            'error_description="Invalid token format!"',
        )
        self.assertEqual(response.json(), {"detail": "Invalid token format!"})

    def test_denies_access_with_invalid_token(self) -> None:
        client_id = "django-rfc9068-client-auth-wrong-audience"
        client_secret = "36tXsTNtesO3yVdyVDti6up3wBLezy0B"  # noqa: S105
        access_token = self.get_token(client_id, client_secret)

        response = self.client.get(
            self.path,
            headers={"Authorization": f"Bearer {access_token}"},
        )

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        header = response.headers.get("WWW-Authenticate")
        self.assertIsNotNone(header)
        self.assertEqual(
            header,
            'WWW-Authenticate: Bearer realm="api", '
            'error="invalid_token", '
            'error_description="Expected audience \'django-rfc9068\', '
            'got \'account\'!"',
        )
        self.assertEqual(
            response.json(),
            {"detail": "Expected audience 'django-rfc9068', got 'account'!"},
        )

    def test_allows_access_to_new_user(self) -> None:
        client_id = "django-rfc9068-client-auth"
        client_secret = "8Ny9hNpdGjtIwhISa9tnAqv8hjUCTCEZ"  # noqa: S105
        access_token = self.get_token(client_id, client_secret)

        response = self.client.get(
            self.path,
            headers={"Authorization": f"Bearer {access_token}"},
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.text, '"Hello!"')

        users = UserModel.objects.all()
        self.assertEqual(len(users), 1)

    def test_allows_access_to_existing_user(self) -> None:
        user = UserModel.objects.create_user(  # ty: ignore[unresolved-attribute]
            username="3685169f-624a-4a7d-a603-60ba1b1ed660",
        )

        client_id = "django-rfc9068-client-auth"
        client_secret = "8Ny9hNpdGjtIwhISa9tnAqv8hjUCTCEZ"  # noqa: S105
        access_token = self.get_token(client_id, client_secret)

        response = self.client.get(
            self.path,
            headers={"Authorization": f"Bearer {access_token}"},
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.text, '"Hello!"')

        users = UserModel.objects.all()
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0].id, user.id)  # ty: ignore[unresolved-attribute]
