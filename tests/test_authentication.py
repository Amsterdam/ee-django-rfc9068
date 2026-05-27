from unittest import TestCase
from unittest.mock import Mock

from httpx import Client, HTTPStatusError, Request, Response

from django_rfc9068.authentication import (
    AccessTokenMissingError,
    IdTokenMissingError,
    TokenRetriever,
)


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
