import logging

from django.db.models import Q
from django.urls import reverse
from django.utils.dateparse import parse_datetime, parse_date
from rest_framework import viewsets, filters, permissions, status

# Create your views here.
from rest_framework.views import APIView
from rest_framework.permissions import AllowAny
from django.contrib.auth import get_user_model
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from rest_framework_simplejwt.exceptions import TokenError


from auth_users.utils.jwks_utils import public_pem_to_jwk
from .permissions import IsServiceCaller
from .serializers import AuthUserSerializer, AuthUserProvisionSerializer
from django.contrib.auth.hashers import check_password
from rest_framework_simplejwt.tokens import RefreshToken
from django.conf import settings

from .utils.jwt_utils import build_tokens

logger = logging.getLogger(__name__)
User = get_user_model()


class LoginView(APIView):
    """
    Connexion multi-identifiants (Logique inchangée)
    MAIS :
    - Renvoie l'Access Token et le Profil dans le JSON.
    - Définit le Refresh Token dans un Cookie HttpOnly sécurisé.
    """
    permission_classes = [AllowAny]

    def post(self, request):
        login = request.data.get("login") or request.data.get("email") or request.data.get("username")
        password = request.data.get("password")
        login_type = request.data.get("login_type")
        app_hint = request.data.get("app_hint")

        if not login or not password:
            return Response({"error": "login et password requis"}, status=400)

        # Votre logique de recherche (inchangée)
        if login_type:
            if login_type not in {"email", "phone", "tel", "user_agence_unique_id", "agence_unique_id",
                                  "users_entrepot_unique_id"}:
                return Response({"error": "login_type invalide"}, status=400)
            user = User.objects.filter(**{login_type: login}).first()
        else:
            user = (
                    User.objects.filter(email=login).first()
                    or User.objects.filter(phone=login).first()
                    or User.objects.filter(tel=login).first()
                    or User.objects.filter(user_agence_unique_id=login).first()
                    or User.objects.filter(agence_unique_id=login).first()
                    or User.objects.filter(users_entrepot_unique_id=login).first()
            )

        if not user or not check_password(password, user.password):
            return Response({"error": "Identifiants invalides"}, status=401)
        if not user.is_active:
            return Response({"error": "Compte inactif"}, status=403)

        # --- MODIFICATION DE LA RÉPONSE ---

        # 1. Construire les tokens (au lieu de return direct)
        tokens = build_tokens(user, app_hint=app_hint)
        access_token = tokens['access']
        refresh_token = tokens['refresh']

        # 2. Préparer la réponse JSON (Access Token + Profil)
        # (Ceci évite au frontend de faire un appel /me/ séparé)
        response_data = {
            'access': access_token,
            'profile': AuthUserSerializer(user).data
        }
        response = Response(response_data, status=status.HTTP_200_OK)

        # 3. Définir le Refresh Token dans un Cookie HttpOnly
        response.set_cookie(
            key='refresh_token',
            value=refresh_token,
            max_age=settings.SIMPLE_JWT['REFRESH_TOKEN_LIFETIME'].total_seconds(),
            httponly=True,
            secure=True,
            samesite='Lax',
            path='/',
        )

        return response


class PublicKeyView(APIView):
    """Expose la clé publique pour vérification côté APIs"""
    permission_classes = [AllowAny]
    def get(self, request):
        path = settings.PUBLIC_KEY_PATH
        if path.exists():
            return Response({"public_key": path.read_text()})
        return Response({"error": "Public key not found. Lance generate_keys.py"}, status=404)


class LogoutView(APIView):
    """
    Déconnexion :
    - Lit le refresh token depuis le Cookie HttpOnly.
    - Le blackliste.
    - Supprime le cookie côté client.
    """
    permission_classes = [permissions.AllowAny]

    def post(self, request):

        # --- MODIFICATION DE LA LECTURE ---
        # On lit le token depuis le cookie, pas le body
        refresh_token = request.COOKIES.get("refresh_token")

        if refresh_token:
            try:
                token = RefreshToken(refresh_token)
                token.blacklist()  # ✅ ajoute à la table blacklist
                logger.info("Token refresh black-listé avec succès")
            except TokenError as e:
                logger.warning(f"Token refresh invalide ou expiré lors du logout: {e}")
                # On continue pour supprimer le cookie quand même
            except Exception as e:
                logger.exception(f"Erreur lors du blacklistage: {e}")
                # On continue aussi

        # --- MODIFICATION DE LA RÉPONSE ---
        # On crée la réponse...
        response = Response({"detail": "Déconnexion réussie."},
                            status=status.HTTP_205_RESET_CONTENT)

        # ...et on supprime le cookie côté client
        response.delete_cookie("refresh_token")

        return response


class CookieTokenRefreshView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request, *args, **kwargs):
        # 1. Lire le refresh token depuis le cookie
        old_refresh_token_str = request.COOKIES.get("refresh_token")

        if not old_refresh_token_str:
            return Response(
                {"error": "Authentification requise (cookie manquant)"},
                status=status.HTTP_401_UNAUTHORIZED
            )

        try:
            # 2. Instancier le token pour vérifier sa validité
            old_refresh = RefreshToken(old_refresh_token_str)

            # Récupérer l'utilisateur AVANT de manipuler le token
            user_id = old_refresh.payload.get('user_id')
            user = User.objects.get(id=user_id)

            # 3. Générer les NOUVEAUX tokens
            # On le fait avant de blacklister l'ancien pour s'assurer que tout marche
            tokens = build_tokens(user)
            new_access_token = tokens['access']
            new_refresh_token = tokens['refresh']

            # 4. Tenter de blacklister l'ancien token
            # On met ça dans un try/except pour ne pas bloquer l'utilisateur
            # si le token a déjà été blacklisté il y a quelques millisecondes (race condition)
            if settings.SIMPLE_JWT.get('BLACKLIST_AFTER_ROTATION', False):
                try:
                    old_refresh.blacklist()
                except TokenError:
                    # Log l'erreur mais ne pas bloquer le refresh si le token était valide
                    logger.warning(f"Tentative de blacklist échouée pour user {user_id}")
                    pass

            # 5. Préparer la réponse
            response = Response({"access": new_access_token}, status=status.HTTP_200_OK)

            # 6. Mettre à jour le cookie
            response.set_cookie(
                key='refresh_token',
                value=new_refresh_token,
                max_age=settings.SIMPLE_JWT['REFRESH_TOKEN_LIFETIME'].total_seconds(),
                httponly=True,
                secure=True,
                samesite='Lax',
                path='/',
            )

            return response

        except (TokenError, User.DoesNotExist) as e:
            # Si le refresh token est invalide, expiré ou user supprimé
            response = Response(
                {"error": "Session expirée, veuillez vous reconnecter."},
                status=status.HTTP_401_UNAUTHORIZED
            )
            # On nettoie le cookie pour éviter des boucles infinies côté client
            response.delete_cookie("refresh_token")
            return response


class MeView(APIView):
    permission_classes = [IsAuthenticated]
    def get(self, request):
        return Response(AuthUserSerializer(request.user).data)


class UserViewSet(viewsets.ReadOnlyModelViewSet):
    """
    GET /api/users/           → liste paginée + filtres
    GET /api/users/{id}/      → détail
    """
    serializer_class = AuthUserSerializer
    queryset = User.objects.all().order_by("-id")

    # Recherche plein-texte basique + tri (sans django-filter)
    filter_backends = [filters.SearchFilter, filters.OrderingFilter]
    search_fields = [
        "email", "username", "phone", "tel",
        "user_agence_unique_id", "agence_unique_id", "users_entrepot_unique_id",
        "tenant_id",
    ]
    ordering_fields = [
        "id", "email", "username", "phone", "tel",
        "date_joined", "last_login",
    ]

    permission_classes = [permissions.IsAdminUser]
    def get_queryset(self):
        qs = super().get_queryset()
        # Filtres exacts via query params
        qp = self.request.query_params
        # Actif / Inactif
        is_active = qp.get("is_active")
        if is_active is not None:
            if is_active.lower() in ("true", "1"):
                qs = qs.filter(is_active=True)
            elif is_active.lower() in ("false", "0"):
                qs = qs.filter(is_active=False)

        # Filtre par app_type (chauffeur | finance | agence | centrale | entrepot)
        app_type = qp.get("app_type")
        if app_type:
            qs = qs.filter(app_type=app_type)

        # Filtre par tenant
        tenant_id = qp.get("tenant_id")
        if tenant_id:
            qs = qs.filter(tenant_id=tenant_id)

        # Filtres sur identifiants exacts (si fournis)
        for key in [
            "email", "phone", "tel",
            "user_agence_unique_id", "agence_unique_id", "users_entrepot_unique_id",
            "username",
        ]:
            val = qp.get(key)
            if val:
                qs = qs.filter(**{key: val})

        # Intervalle de dates (date_joined / last_login)
        # Exemple: ?date_joined_after=2025-10-01&date_joined_before=2025-10-31
        def _parse_any_date(val):
            # accepte 'YYYY-MM-DD' ou ISO datetime
            return parse_datetime(val) or parse_date(val)

        dj_after = qp.get("date_joined_after")
        dj_before = qp.get("date_joined_before")
        if dj_after:
            dt = _parse_any_date(dj_after)
            if dt:
                qs = qs.filter(date_joined__gte=dt)
        if dj_before:
            dt = _parse_any_date(dj_before)
            if dt:
                qs = qs.filter(date_joined__lte=dt)

        ll_after = qp.get("last_login_after")
        ll_before = qp.get("last_login_before")
        if ll_after:
            dt = _parse_any_date(ll_after)
            if dt:
                qs = qs.filter(last_login__gte=dt)
        if ll_before:
            dt = _parse_any_date(ll_before)
            if dt:
                qs = qs.filter(last_login__lte=dt)

        return qs


class JWKSView(APIView):
    """
    Expose /.well-known/jwks.json pour permettre la découverte de la clé publique (avec kid).
    """
    permission_classes = [AllowAny]
    def get(self, request):
        if not settings.PUBLIC_KEY_PATH.exists():
            return Response({"keys": []})
        jwk = public_pem_to_jwk(settings.PUBLIC_KEY_PATH.read_text(), kid=settings.JWKS_KID)
        return Response({"keys": [jwk]})


class OIDCDiscoveryView(APIView):
    """
    Expose /.well-known/openid-configuration
    Génère les URLs dynamiquement basées sur urls.py
    """
    permission_classes = [AllowAny]

    def get(self, request):
        return Response({
            # L'émetteur reste fixe (selon vos settings)
            "issuer": settings.AUTH_ISSUER,
            "jwks_uri": request.build_absolute_uri(reverse('jwks')),
            "authorization_endpoint": request.build_absolute_uri(reverse('token_obtain')),
            "token_endpoint": request.build_absolute_uri(reverse('token_obtain')),
            "refresh_token": request.build_absolute_uri(reverse('token_refresh')),
            "userinfo_endpoint": request.build_absolute_uri(reverse('me')),
            "response_types_supported": ["token"],
            "id_token_signing_alg_values_supported": ["RS256"],
        })


class ProvisionAuthUserView(APIView):
    """
    Upsert d’un utilisateur central par identifiant(s):
    Body: au moins UN parmi [email, phone, tel, user_agence_unique_id, agence_unique_id, users_entrepot_unique_id]
          + (optionnel) password, app_type, tenant_id, username
    Header: X-Service-Key: <clé partagée>
    """
    permission_classes = [IsServiceCaller]

    def post(self, request):
        data = request.data or {}
        keys = ["email","phone","tel","user_agence_unique_id","agence_unique_id","users_entrepot_unique_id"]
        preds = [Q(**{k: data[k]}) for k in keys if data.get(k)]
        if not preds:
            return Response({"detail": "Il faut fournir au moins un identifiant."}, status=400)

        # recherche par union des critères fournis
        user = None
        for p in preds:
            user = user or User.objects.filter(p).first()

        if user:
            ser = AuthUserProvisionSerializer(user, data=data, partial=True)
            ser.is_valid(raise_exception=True)
            user = ser.save()
            action = "updated"
        else:
            ser = AuthUserProvisionSerializer(data=data)
            ser.is_valid(raise_exception=True)
            user = ser.save()
            action = "created"

        return Response({
            "status": action,
            "auth_user_id": user.id,
            "email": user.email,
            "phone": user.phone,
            "tel": user.tel,
            "app_type":user.app_type,
            "user_agence_unique_id": user.user_agence_unique_id,
            "agence_unique_id": user.agence_unique_id,
            "users_entrepot_unique_id": user.users_entrepot_unique_id,
        }, status=200)