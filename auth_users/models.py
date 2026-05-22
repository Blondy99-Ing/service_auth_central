from django.contrib.auth.base_user import BaseUserManager
from django.contrib.auth.models import AbstractUser
from django.db import models

# Create your models here.
class AuthUserManager(BaseUserManager):
    """
    Gestionnaire personnalisé pour AuthUser où l'email est l'identifiant unique
    pour l'authentification au lieu du username.
    """

    def create_user(self, email, password=None, **extra_fields):
        """
        Crée et enregistre un utilisateur avec l'email et le mot de passe donnés.
        """
        if not email:
            raise ValueError('L\'adresse email est obligatoire')

        email = self.normalize_email(email)
        # On définit username à None par défaut si non fourni (puisqu'il est nullable)
        extra_fields.setdefault('username', None)

        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, password=None, **extra_fields):
        """
        Crée et enregistre un SuperUser avec l'email et le mot de passe donnés.
        """
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)
        extra_fields.setdefault('is_active', True)

        if extra_fields.get('is_staff') is not True:
            raise ValueError('Le superuser doit avoir is_staff=True.')
        if extra_fields.get('is_superuser') is not True:
            raise ValueError('Le superuser doit avoir is_superuser=True.')

        return self.create_user(email, password, **extra_fields)

APP_TYPES = [
    ("chauffeur", "Chauffeur"),
    ("finance", "Finance"),
    ("agence", "Agence"),
    ("swap", "Swappeur"),
    ("entrepot", "Entrepôt"),
]

class AuthUser(AbstractUser):
    # Identifiants possibles selon l'application
    email = models.EmailField(unique=True, null=False, blank=False)
    phone = models.CharField(max_length=32, unique=True, null=True, blank=True)
    tel = models.CharField(max_length=32, unique=True, null=True, blank=True)
    user_agence_unique_id = models.CharField(max_length=50, unique=True, null=True, blank=True)
    agence_unique_id = models.CharField(max_length=50, unique=True, null=True, blank=True)
    users_entrepot_unique_id = models.CharField(max_length=50, unique=True, null=True, blank=True)
    username = models.CharField(max_length=150, unique=True, null=True, blank=True)

    # Métier
    app_type = models.CharField(max_length=20, choices=APP_TYPES, null=True, blank=True)
    tenant_id = models.CharField(max_length=50, null=True, blank=True)

    # Utiliser l'email comme identifiant principal (si présent)
    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = []

    objects = AuthUserManager()

    def __str__(self):
        return self.email or self.username or f"User#{self.pk}"
