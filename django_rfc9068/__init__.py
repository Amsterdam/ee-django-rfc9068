from django.apps import AppConfig
from django.conf import settings
from httpx import Client
from oidc_discovery.clients import OIDCDiscoverer, OIDCDiscovererInterface
from typing_extensions import override


class DiscovererFactory:
    def __call__(self) -> OIDCDiscovererInterface:
        return OIDCDiscoverer(Client(http2=True), settings.RFC9068_ISSUER)


class DjangoRFC9068Config(AppConfig):
    name: str = "django_rfc9068"
    get_discoverer = DiscovererFactory()

    @override
    def ready(self) -> None:
        if hasattr(settings, "RFC9068_DISCOVERY_URL"):
            discover: OIDCDiscovererInterface = self.get_discoverer()
            metadata = discover()

            settings.RFC9068_AUTH_URL = str(metadata.authorization_endpoint)
            settings.RFC9068_TOKEN_URL = str(metadata.token_endpoint)
            settings.RFC9068_JWKS_URL = str(metadata.jwks_uri)
            settings.RFC9068_END_SESSION_ENDPOINT = str(metadata.end_session_endpoint)
