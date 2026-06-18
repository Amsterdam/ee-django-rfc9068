from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.http import HttpResponseBadRequest, HttpResponseRedirect
from django.test import SimpleTestCase, TransactionTestCase, override_settings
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

    def test_fails_when_session_key_is_not_listed(self) -> None:
        session = self.client.session
        session["oidc_states"] = "testing"
        session.save()

        with self.assertRaises(TypeError):
            self.client.get(reverse("oidc_authentication_request"))

    def test_rolls_over_states_when_the_limit_is_reached(self) -> None:
        session = self.client.session
        session["oidc_states"] = {
            "testing1": {"nonce", "test1"},
            "testing2": {"nonce", "test2"},
            "testing3": {"nonce", "test3"},
            "testing4": {"nonce", "test4"},
            "testing5": {"nonce", "test5"},
            "testing6": {"nonce", "test6"},
            "testing7": {"nonce", "test7"},
            "testing8": {"nonce", "test8"},
            "testing9": {"nonce", "test9"},
            "testing10": {"nonce", "test10"},
        }
        session.save()

        self.client.get(reverse("oidc_authentication_request"))

        states = self.client.session.get("oidc_states", {})

        self.assertEqual(len(states), 10)
        self.assertEqual(next(iter(states)), "testing2")
        self.assertNotEqual(states.popitem(), "testing10")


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
        self.assertEqual(response.url, "/")  # ty: ignore[unresolved-attribute]

    def test_redirects_when_state_is_missing(self) -> None:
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

    def test_fails_when_state_check_fails(self) -> None:
        self.client.force_login(self.user)
        session = self.client.session
        session["oidc_login_next"] = "/admin"
        session["oidc_states"] = {"testing_state": {"nonce": "noncense"}}
        session.save()

        response = self.client.get(
            self.path,
            query_params={"state": "testing", "code": ""},
        )

        self.assertIsInstance(response, HttpResponseBadRequest)
        self.assertEqual(response.status_code, 400)

    @override_settings(REQUIRE_HTTPS_LOGIN_REDIRECT_URL=True)
    def test_fails_when_next_url_scheme_is_not_allowed(self) -> None:
        session = self.client.session
        session["oidc_login_next"] = "http://localhost"
        session.save()

        with patch.object(
            OIDCAuthenticationBackend,
            "authenticate",
            return_value=self.user,
        ):
            response = self.client.get(
                self.path,
                query_params={"state": "testing", "code": ""},
            )

        self.assertIsInstance(response, HttpResponseBadRequest)
        self.assertEqual(response.status_code, 400)

    def test_fails_when_next_url_host_is_not_allowed(self) -> None:
        session = self.client.session
        session["oidc_login_next"] = "https://example.com"
        session.save()

        with patch.object(
                OIDCAuthenticationBackend,
                "authenticate",
                return_value=self.user,
        ):
            response = self.client.get(
                self.path,
                query_params={"state": "testing", "code": ""},
            )

        self.assertIsInstance(response, HttpResponseBadRequest)
        self.assertEqual(response.status_code, 400)


class TestOIDCAuthenticationLogoutView(TransactionTestCase):
    def setUp(self) -> None:
        self.user = UserModel.objects.create_user(  # ty: ignore[unresolved-attribute]
            "user",
            password="user",  # noqa: S106
            email="someoneelse@example.com",
        )
        self.path = reverse("oidc_authentication_logout")

    def test_redirects_when_user_not_authenticated_and_no_session(self) -> None:
        response = self.client.post(self.path)

        self.assertIsInstance(response, HttpResponseRedirect)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.url,  # ty: ignore[unresolved-attribute]
            "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/logout",
        )

    def test_redirects_when_user_not_authenticated_and_session(self) -> None:
        session = self.client.session
        session["id_token"] = "our-id-token"  # noqa: S105
        session.save()

        response = self.client.post(self.path)

        self.assertIsInstance(response, HttpResponseRedirect)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.url,  # ty: ignore[unresolved-attribute]
            "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/logout?id_token_hint=our-id-token&post_logout_redirect_uri=http%3A%2F%2Ftestserver%2Fadmin%2Flogin%2F",
        )
        self.assertTrue(self.client.session.is_empty())

    def test_redirects_when_user_authenticated_and_no_session(self) -> None:
        self.client.force_login(self.user)

        response = self.client.post(self.path)

        self.assertIsInstance(response, HttpResponseRedirect)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.url,  # ty: ignore[unresolved-attribute]
            "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/logout",
        )
        self.assertTrue(self.client.session.is_empty())

    def test_redirects_when_user_authenticated_and_session(self) -> None:
        self.client.force_login(self.user)

        session = self.client.session
        session["id_token"] = "our-id-token"  # noqa: S105
        session.save()

        response = self.client.post(self.path)

        self.assertIsInstance(response, HttpResponseRedirect)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.url,  # ty: ignore[unresolved-attribute]
            "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/logout?id_token_hint=our-id-token&post_logout_redirect_uri=http%3A%2F%2Ftestserver%2Fadmin%2Flogin%2F",
        )
        self.assertTrue(self.client.session.is_empty())
