# users/permissions.py
from rest_framework.permissions import BasePermission
from django.conf import settings
import logging
log = logging.getLogger(__name__)

class IsServiceCaller(BasePermission):
    def has_permission(self, request, view):
        sent = request.headers.get("X-Service-Key")
        if not sent:
            auth = request.headers.get("Authorization", "")
            if auth.startswith("ServiceKey "):
                sent = auth.split(" ", 1)[1]
        return sent == settings.SERVICE_API_KEY

