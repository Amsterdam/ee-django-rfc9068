from django.contrib import admin
from django.urls import include, path
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from django_rfc9068.restframework.authentication import RFC9068OIDCAuthenticationFactory


class ApiForTestingView(APIView):
    authentication_classes = [RFC9068OIDCAuthenticationFactory.create]  # type: ignore[ty:invalid-assignment]
    permission_classes = [IsAuthenticated]

    def get(self, _: Request) -> Response:
        return Response("Hello!")

urlpatterns = [
    path("admin/", admin.site.urls),
    path("oidc/", include("django_rfc9068.urls")),
    path("api/", ApiForTestingView.as_view(), name="api"),
]
