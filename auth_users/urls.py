from django.contrib import admin
from django.urls import path, include
from rest_framework.routers import DefaultRouter
from rest_framework_simplejwt.views import TokenRefreshView
from .views import LoginView, PublicKeyView, MeView, UserViewSet, LogoutView, JWKSView, OIDCDiscoveryView, \
    ProvisionAuthUserView, CookieTokenRefreshView

router = DefaultRouter()
router.register(r'users', UserViewSet, basename='user')
urlpatterns = [
    # 1. Points de terminaison OIDC / .well-known (standards)
    path("auth/.well-known/jwks.json/", JWKSView.as_view(), name="jwks"),
    path("auth/.well-known/openid-configuration/", OIDCDiscoveryView.as_view(), name="oidc_discovery"),

    # 2. Authentification de base (Token, Refresh, Logout)
    path("auth/token/refresh/", CookieTokenRefreshView.as_view(), name="token_refresh"),
    path("auth/token/", LoginView.as_view(), name="token_obtain"),
    path("auth/logout/", LogoutView.as_view(), name="logout"),

    # 3. Points de terminaison spécifiques (Provision, Me)
    path("auth/users/provision/", ProvisionAuthUserView.as_view(), name="user_provision"),
    path("auth/me/", MeView.as_view(), name="me"),
    path("auth/public-key/", PublicKeyView.as_view(), name="public_key"), # (Je l'ai déplacé ici, plus logique)

    # 4. Le routeur (le plus général) vient en DERNIER
    path("auth/", include(router.urls)),
]
