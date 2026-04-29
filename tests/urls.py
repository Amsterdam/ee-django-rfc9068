from django.urls import path, include

urlpatterns = [
    path("oidc/", include("django_rfc9068.urls")),
]
