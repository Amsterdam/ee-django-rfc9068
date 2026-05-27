from unittest.mock import Mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from httpx import Client, HTTPStatusError, Request, Response
from rfc9068 import ParsedAccessToken
from rfc9068.parser import BaseJWTHeader
from rfc9068.payload import Payload as AccessTokenPayload

from django_rfc9068.authentication import (
    AccessTokenMissingError,
    IdTokenMissingError,
    TokenRetriever,
    UserCreatorOrUpdater,
)
from django_rfc9068.id_token import JWTHeader, ParsedIDToken
from django_rfc9068.id_token import Payload as IDTokenPayload

UserModel = get_user_model()


class TestTokenRetriever(TestCase):
    def setUp(self) -> None:
        self.client = Mock(Client)
        self.retrieve_tokens = TokenRetriever(self.client)

    def test_httpx_exceptions_are_still_raised(self) -> None:
        error = ValueError("Test error")
        self.client.post.side_effect = error

        with self.assertRaises(ValueError) as context:
            self.retrieve_tokens("auth_code", "redirect_uri")

        self.assertIs(context.exception, error)
        self.client.close.assert_called_once()

    def test_when_response_status_is_not_2xx_exception_is_raised(self) -> None:
        error = HTTPStatusError("Test error", request=Mock(Request), response=Mock(Response))
        response = Mock(Response)
        response.raise_for_status.side_effect = error
        self.client.post.return_value = response

        with self.assertRaises(HTTPStatusError) as context:
            self.retrieve_tokens("auth_code", "redirect_uri")

        self.assertIs(context.exception, error)

    def test_exception_is_raised_when_id_token_is_missing(self) -> None:
        response = Mock(Response)
        response.json.return_value = {"access_token": "supersecurestring"}
        self.client.post.return_value = response

        with self.assertRaises(IdTokenMissingError):
            self.retrieve_tokens("auth_code", "redirect_uri")

    def test_exception_is_raised_when_access_token_is_missing(self) -> None:
        response = Mock(Response)
        response.json.return_value = {"id_token": "supersecurestring"}
        self.client.post.return_value = response

        with self.assertRaises(AccessTokenMissingError):
            self.retrieve_tokens("auth_code", "redirect_uri")

    def test_token_retriever_can_retrieve_tokens(self) -> None:
        access_token = "thisisanaccesstoken"
        id_token = "thisisanidtoken"
        response = Mock(Response)
        response.json.return_value = {
            "access_token": access_token,
            "id_token": id_token,
        }
        self.client.post.return_value = response

        retrieved_id_token, retrieved_access_token = self.retrieve_tokens("auth_code", "redirect_uri")

        self.assertEqual(retrieved_access_token, access_token)
        self.assertEqual(retrieved_id_token, id_token)


class TestUserCreatorOrUpdater(TestCase):
    def setUp(self) -> None:
        self.user_id = "hellowitsme"
        self.user_email = "me@example.com"
        access_token_payload = AccessTokenPayload(
            iss="http://keycloak:8002/realms/django-rfc9068",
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
            iss="http://keycloak:8002/realms/django-rfc9068",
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
        self.assertEqual(user.email, self.user_email)

    def test_updates_user_when_it_does_exist(self) -> None:
        user = UserModel.objects.create_user(  # ty: ignore[unresolved-attribute]
            self.user_id,
            email="someoneelse@example.com",
        )

        updated_user = self.create_or_update_user(self.access_token, self.id_token)

        self.assertEqual(user.pk, updated_user.pk)
        self.assertEqual(updated_user.username, self.user_id)
        self.assertEqual(updated_user.email, self.user_email)
