from rest_framework import serializers
from .models import AuthUser

class AuthUserSerializer(serializers.ModelSerializer):
    class Meta:
        model = AuthUser
        fields = [
            "id", "email", "username", "phone", "tel",
            "user_agence_unique_id", "agence_unique_id", "users_entrepot_unique_id",
             "app_type"
        ]

class AuthUserProvisionSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, required=False, allow_blank=True)

    class Meta:
        model = AuthUser
        fields = [
            "email", "password", "phone", "tel",
            "user_agence_unique_id", "agence_unique_id", "users_entrepot_unique_id",
            "app_type", "tenant_id", "username",
        ]

    def create(self, validated):
        pwd = validated.pop("password", None)
        u = AuthUser(**validated)
        if pwd:
            u.set_password(pwd)
        else:
            u.set_unusable_password()
        u.save()
        return u

    def update(self, instance, validated):
        pwd = validated.pop("password", None)
        for k, v in validated.items():
            setattr(instance, k, v)
        if pwd:
            instance.set_password(pwd)
        instance.save()
        return instance