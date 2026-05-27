from django.test import SimpleTestCase
from django.urls import reverse


class TestOIDCAuthenticationRequestView(SimpleTestCase):
    def test_redirects_correctly(self) -> None:
        response = self.client.get(reverse("oidc_authentication_request"))

        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.url,
            "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/auth"
            "?response_type=code"
            "&scope=openid+profile+email"
            "&client_id=django-rfc9068"
            "&redirect_uri=http%3A%2F%2Ftestserver%2Foidc%2Fcallback%2F",
        )
