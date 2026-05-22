# backends.py
from django.contrib.auth.backends import ModelBackend
from django.db.models import Q
from django.contrib.auth import get_user_model

User = get_user_model()


class MultiIdentifierBackend(ModelBackend):
    """
    Backend d'authentification personnalisé pour permettre la connexion
    via email, phone, tel, ou divers IDs uniques.
    """

    def authenticate(self, request, username=None, password=None, **kwargs):
        if username is None:
            return None

        try:
            # On cherche un utilisateur qui correspond à l'un des champs
            user = User.objects.get(
                Q(email=username) |
                Q(phone=username) |
                Q(tel=username) |
                Q(user_agence_unique_id=username) |
                Q(agence_unique_id=username) |
                Q(users_entrepot_unique_id=username) |
                Q(username=username)  # On garde le username par sécurité
            )
        except User.DoesNotExist:
            # Aucun utilisateur trouvé avec cet identifiant
            return None
        except User.MultipleObjectsReturned:
            # Cas rare mais possible si vos contraintes d'unicité ne sont pas strictes
            # On rejette par sécurité
            return None

        # Si l'utilisateur est trouvé, on vérifie le mot de passe
        if user.check_password(password) and self.user_can_authenticate(user):
            return user

        return None