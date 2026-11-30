from django.contrib.auth.models import Group, Permission
from django.core.management.base import BaseCommand

from incidents.roles import ALL_ROLES, ROLE_ADMIN

ADMIN_PERMISSIONS = (
    ("auth", "add_user"),
    ("auth", "change_user"),
    ("auth", "view_user"),
    ("incidents", "delete_incident"),
    ("incidents", "view_auditlog"),
    ("incidents", "view_incident"),
    ("incidents", "view_note"),
)


class Command(BaseCommand):
    help = "Create the role groups and set their permissions."

    def handle(self, *args, **options):
        for name in ALL_ROLES:
            group, _created = Group.objects.get_or_create(name=name)
            if name != ROLE_ADMIN:
                group.permissions.clear()

        permissions = [
            Permission.objects.get(content_type__app_label=app_label, codename=codename)
            for app_label, codename in ADMIN_PERMISSIONS
        ]
        Group.objects.get(name=ROLE_ADMIN).permissions.set(permissions)

        self.stdout.write(self.style.SUCCESS("Roles and permissions are set."))
