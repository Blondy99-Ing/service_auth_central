from django import forms
from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from django.contrib.auth.forms import UserChangeForm, UserCreationForm
from .models import AuthUser

# --- 1. Formulaire de MODIFICATION (Change) ---
class AuthUserChangeForm(UserChangeForm):
    class Meta(UserChangeForm.Meta):
        model = AuthUser
    username = forms.CharField(required=False, widget=forms.TextInput)

# --- 2. Formulaire de CRÉATION (Add) ---
class AuthUserCreationForm(UserCreationForm):
    class Meta(UserCreationForm.Meta):
        model = AuthUser
        # ICI : On liste TOUS les champs que l'on veut pouvoir remplir à la création
        fields = (
            "email",
            "username",
            "first_name",
            "last_name",
            "phone",
            "tel",
            "user_agence_unique_id",
            "agence_unique_id",
            "users_entrepot_unique_id",
            "app_type",
            "tenant_id",
            "is_active",
            "is_staff",
            "is_superuser"
        )

@admin.register(AuthUser)
class AuthUserAdmin(UserAdmin):
    form = AuthUserChangeForm
    add_form = AuthUserCreationForm

    # --- A. CONFIGURATION DE LA LISTE ---
    list_display = ('email', 'username', 'phone', 'app_type', 'is_active', 'is_staff')
    list_filter = ('app_type', 'is_active', 'is_staff')
    search_fields = ('email', 'username', 'phone')
    ordering = ('-id',)
    filter_horizontal = ()

    # --- B. CONFIGURATION PAGE "AJOUTER" (Création complète) ---
    # C'est ici qu'on organise l'affichage des champs lors de la création
    add_fieldsets = (
        (None, {
            'classes': ('wide',),
            'fields': ('email', 'username','password1', 'password2'),
        }),
        ('Informations Personnelles', {
            'classes': ('wide',),
            'fields': ('first_name', 'last_name', 'phone', 'tel'),
        }),
        ('Identifiants Alternatifs', {
            'classes': ('wide',),
            'fields': ('user_agence_unique_id', 'agence_unique_id', 'users_entrepot_unique_id'),
        }),
        ('Métier (App)', {
            'classes': ('wide',),
            'fields': ('app_type', 'tenant_id'),
        }),
        ('Permissions', {
            'classes': ('wide',),
            'fields': ('is_active', 'is_staff', 'is_superuser'),
        }),
    )

    # --- C. CONFIGURATION PAGE "MODIFIER" ---
    # Généralement identique à add_fieldsets, mais avec le mot de passe géré différemment
    fieldsets = (
        (None, {'fields': ('username', 'password')}),
        ('Informations Personnelles', {'fields': ('first_name', 'last_name', 'email')}),
        ('Identifiants Alternatifs', {
            'fields': ('phone', 'tel', 'user_agence_unique_id', 'agence_unique_id', 'users_entrepot_unique_id')
        }),
        ('Métier (App)', {'fields': ('app_type', 'tenant_id')}),
        ('Permissions', {'fields': ('is_active', 'is_staff', 'is_superuser')}),
    )