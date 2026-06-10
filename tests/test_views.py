from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.http import HttpResponseRedirect
from django.test import SimpleTestCase, TransactionTestCase
from django.urls import reverse

from django_rfc9068.authentication import OIDCAuthenticationBackend

UserModel = get_user_model()

class TestOIDCAuthenticationRequestView(SimpleTestCase):
    def test_redirects_correctly(self) -> None:
        response = self.client.get(reverse("oidc_authentication_request"))

        self.assertEqual(response.status_code, 302)
        self.assertIn(
            "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/auth"
            "?response_type=code"
            "&scope=openid+profile+email"
            "&client_id=django-rfc9068"
            "&redirect_uri=http%3A%2F%2Ftestserver%2Foidc%2Fcallback%2F"
            "&state=",
            response.url,  # ty: ignore[unresolved-attribute]
        )


class TestOIDCAuthenticationCallbackView(TransactionTestCase):
    def setUp(self) -> None:
        self.user = UserModel.objects.create_user(  # ty: ignore[unresolved-attribute]
            "user",
            password="user",  # noqa: S106
            email="someoneelse@example.com",
        )
        self.path = reverse("oidc_authentication_callback")

    def test_logs_out_user_and_redirects_on_error(self) -> None:
        self.client.force_login(self.user)

        response = self.client.get(
            self.path,
            query_params={"error": "Something went horribly wrong"},
        )

        self.assertIsInstance(response, HttpResponseRedirect)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, "/")  # ty: ignore[unresolved-attribute]

    def test_redirects_on_error(self) -> None:
        response = self.client.get(
            self.path,
            query_params={"error": "Something went horribly wrong"},
        )

        self.assertIsInstance(response, HttpResponseRedirect)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, "/")  # ty: ignore[unresolved-attribute]

    def test_redirects_when_user_is_not_active(self) -> None:
        self.user.is_active = False
        self.user.save()
        self.client.force_login(self.user)

        with patch.object(
            OIDCAuthenticationBackend,
            "authenticate",
            return_value=self.user,
        ):
            response = self.client.get(self.path)

        self.assertIsInstance(response, HttpResponseRedirect)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, "/")  # ty: ignore[unresolved-attribute]

    def test_redirects_to_next_url_if_user_is_active(self) -> None:
        self.client.force_login(self.user)
        session = self.client.session
        session["oidc_login_next"] = "/admin"
        session["oidc_states"] = ["testing"]
        session.save()

        with patch.object(
            OIDCAuthenticationBackend,
            "authenticate",
            return_value=self.user,
        ):
            response = self.client.get(self.path, query_params={"state": "testing"})

        self.assertIsInstance(response, HttpResponseRedirect)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, "/admin")  # ty: ignore[unresolved-attribute]

    def test_redirects_to_default_url_if_there_is_no_next_url(self) -> None:
        self.client.force_login(self.user)

        with patch.object(
            OIDCAuthenticationBackend,
            "authenticate",
            return_value=self.user,
        ):
            response = self.client.get(self.path)

        self.assertIsInstance(response, HttpResponseRedirect)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, "/")  # ty: ignore[unresolved-attribute]
