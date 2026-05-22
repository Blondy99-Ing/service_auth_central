import jwt
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken
from django.conf import settings
from jwt import encode

class RS256Token(RefreshToken):
    """
    RefreshToken personnalisé qui inclut un header KID dans le JWT.
    """
    def __str__(self):
        headers = {"kid": settings.JWKS_KID}
        return encode(
            payload=self.payload,
            key=settings.SIGNING_KEY,
            algorithm=settings.ALGORITHM,
            headers=headers
        )


def build_tokens(user, app_hint=None):
    """
    Génère access + refresh tokens en RS256/HS256 selon ta config,
    en forçant l'en-tête 'kid' pour permettre la vérification via JWKS.
    """
    # 1) Génère d'abord le refresh via SimpleJWT (pour avoir jti, exp, etc.)
    refresh = RefreshToken.for_user(user)

    # Claims d'identité (on les place dans le refresh, SimpleJWT
    # propagera automatiquement sur l'access token via refresh.access_token.payload)
    refresh["sub"] = str(user.id)
    refresh["auth_user_id"] = user.id
    refresh["email"] = user.email
    refresh["phone"] = getattr(user, "phone", None)
    refresh["tel"] = getattr(user, "tel", None)
    refresh["app"] = app_hint or getattr(user, "app_type", None)
    refresh["tenant_id"] = getattr(user, "tenant_id", None)
    refresh["iss"] = settings.AUTH_ISSUER

    # 2) Récupère l'access payload tel que produit par SimpleJWT
    access = refresh.access_token

    # 3) Prépare la clé et le header KID
    alg = settings.SIMPLE_JWT.get("ALGORITHM", getattr(settings, "ALGORITHM", "RS256"))
    kid = getattr(settings, "JWKS_KID", None)  # doit exister dans tes settings
    headers = {"kid": kid} if kid else None

    signing_key = settings.SIMPLE_JWT.get("SIGNING_KEY", getattr(settings, "SIGNING_KEY", None))
    # fallback si tu utilises tes variables top-level SIGNING_KEY
    if not signing_key:
        signing_key = getattr(settings, "SIGNING_KEY", None)

    # 4) Ré-encode (sign) les payloads en ajoutant le header kid
    #    On encode les payloads tels quels : exp/jti/iat sont déjà présents.
    #    NOTE: jwt.encode retourne une str (token compact).
    refresh_token = jwt.encode(refresh.payload, signing_key, algorithm=alg, headers=headers)
    access_token  = jwt.encode(access.payload, signing_key, algorithm=alg, headers=headers)

    return {"access": access_token, "refresh": refresh_token}
