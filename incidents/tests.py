from datetime import timedelta
from io import StringIO

from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser, Group, Permission
from django.core.management import call_command
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import get_random_string
from types import SimpleNamespace

from . import audit
from .admin import PortalUserChangeForm
from .models import AuditLog, Incident, Note
from .roles import ROLE_ANALYST, ROLE_EMPLOYEE, ROLE_ADMIN, ALL_ROLES, get_role
from .views import STATUS_OPEN


User = get_user_model()


def make_user(username, role_name=None):
    user = User.objects.create_user(username=username)
    if role_name is not None:
        group, _ = Group.objects.get_or_create(name=role_name)
        user.groups.add(group)
    return user


def make_incident(title, reporter):
    return Incident.objects.create(
        title=title,
        description="Test description",
        category=Incident._meta.get_field("category").choices[0][0],
        severity=Incident._meta.get_field("severity").choices[0][0],
        reporter=reporter,
    )


class IncidentVisibilityTests(TestCase):
    def setUp(self):
        self.alice = make_user("alice", ROLE_EMPLOYEE)
        self.bob = make_user("bob", ROLE_EMPLOYEE)
        self.analyst = make_user("ana", ROLE_ANALYST)
        self.no_role = make_user("nora")
        self.alice_incident = make_incident("Alice phishing report", self.alice)
        self.bob_incident = make_incident("Bob malware report", self.bob)

    def test_anonymous_is_redirected_to_login(self):
        url = reverse("incident-list")
        response = self.client.get(url)
        self.assertRedirects(response, f"{reverse('login')}?next={url}")

    def test_employee_list_shows_only_own(self):
        self.client.force_login(self.alice)
        response = self.client.get(reverse("incident-list"))
        self.assertContains(response, "Alice phishing report")
        self.assertNotContains(response, "Bob malware report")

    def test_analyst_list_shows_all(self):
        self.client.force_login(self.analyst)
        response = self.client.get(reverse("incident-list"))
        self.assertContains(response, "Alice phishing report")
        self.assertContains(response, "Bob malware report")

    def test_employee_can_open_own_detail(self):
        self.client.force_login(self.alice)
        response = self.client.get(reverse("incident-detail", args=[self.alice_incident.pk]))
        self.assertEqual(response.status_code, 200)

    def test_employee_cannot_open_other_detail(self):
        self.client.force_login(self.alice)
        response = self.client.get(reverse("incident-detail", args=[self.bob_incident.pk]))
        self.assertEqual(response.status_code, 404)

    def test_analyst_can_open_any_detail(self):
        self.client.force_login(self.analyst)
        response = self.client.get(reverse("incident-detail", args=[self.bob_incident.pk]))
        self.assertEqual(response.status_code, 200)

    def test_missing_incident_is_404(self):
        self.client.force_login(self.analyst)
        response = self.client.get(reverse("incident-detail", args=[999999]))
        self.assertEqual(response.status_code, 404)

    def test_user_without_role_is_sent_home(self):
        self.client.force_login(self.no_role)
        response = self.client.get(reverse("incident-list"))
        self.assertRedirects(response, reverse("incident-home"))

    def test_post_is_rejected(self):
        self.client.force_login(self.analyst)
        response = self.client.post(reverse("incident-list"))
        self.assertEqual(response.status_code, 405)


CATEGORY = Incident._meta.get_field("category").choices[0][0]
SEVERITY = Incident._meta.get_field("severity").choices[0][0]


def form_data(**overrides):
    data = {
        "title": "New report",
        "description": "Something happened",
        "category": CATEGORY,
        "severity": SEVERITY,
        "occurred_at": "",
    }
    data.update(overrides)
    return data


class IncidentCreateTests(TestCase):
    def setUp(self):
        self.alice = make_user("alice", ROLE_EMPLOYEE)
        self.bob = make_user("bob", ROLE_EMPLOYEE)
        self.analyst = make_user("ana", ROLE_ANALYST)
        self.no_role = make_user("nora")
        self.url = reverse("incident-create")

    def test_anonymous_is_redirected_to_login(self):
        response = self.client.get(self.url)
        self.assertRedirects(response, f"{reverse('login')}?next={self.url}")

    def test_employee_sees_form(self):
        self.client.force_login(self.alice)
        self.assertEqual(self.client.get(self.url).status_code, 200)

    def test_analyst_is_forbidden(self):
        self.client.force_login(self.analyst)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(self.client.post(self.url, form_data()).status_code, 403)
        self.assertEqual(Incident.objects.count(), 0)

    def test_no_role_is_sent_home(self):
        self.client.force_login(self.no_role)
        self.assertRedirects(self.client.get(self.url), reverse("incident-home"))

    def test_create_sets_reporter_and_status_on_server(self):
        self.client.force_login(self.alice)
        data = form_data(reporter=self.bob.pk, status="closed")
        response = self.client.post(self.url, data)
        incident = Incident.objects.get()
        self.assertRedirects(response, reverse("incident-detail", args=[incident.pk]))
        self.assertEqual(incident.reporter, self.alice)
        self.assertEqual(incident.status, STATUS_OPEN)

    def test_future_occurred_at_is_rejected(self):
        self.client.force_login(self.alice)
        future = (timezone.now() + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M")
        response = self.client.post(self.url, form_data(occurred_at=future))
        self.assertEqual(response.status_code, 200)
        self.assertFormError(
            response.context["form"], "occurred_at", "The time cannot be in the future."
        )
        self.assertEqual(Incident.objects.count(), 0)

    def test_missing_title_is_rejected(self):
        self.client.force_login(self.alice)
        response = self.client.post(self.url, form_data(title=""))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(Incident.objects.count(), 0)

    def test_post_without_csrf_token_is_rejected(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.alice)
        response = client.post(self.url, form_data())
        self.assertEqual(response.status_code, 403)
        self.assertEqual(Incident.objects.count(), 0)


class IncidentEditTests(TestCase):
    def setUp(self):
        self.alice = make_user("alice", ROLE_EMPLOYEE)
        self.bob = make_user("bob", ROLE_EMPLOYEE)
        self.analyst = make_user("ana", ROLE_ANALYST)
        self.mine = make_incident("Original title", self.alice)
        self.theirs = make_incident("Bob original", self.bob)

    def url(self, incident):
        return reverse("incident-edit", args=[incident.pk])

    def test_owner_can_open_edit_page(self):
        self.client.force_login(self.alice)
        self.assertEqual(self.client.get(self.url(self.mine)).status_code, 200)

    def test_owner_can_edit_while_open(self):
        self.client.force_login(self.alice)
        response = self.client.post(self.url(self.mine), form_data(title="Changed title"))
        self.assertRedirects(response, reverse("incident-detail", args=[self.mine.pk]))
        self.mine.refresh_from_db()
        self.assertEqual(self.mine.title, "Changed title")

    def test_edit_cannot_change_reporter_or_status(self):
        self.client.force_login(self.alice)
        data = form_data(reporter=self.bob.pk, status="closed")
        self.client.post(self.url(self.mine), data)
        self.mine.refresh_from_db()
        self.assertEqual(self.mine.reporter, self.alice)
        self.assertEqual(self.mine.status, STATUS_OPEN)

    def test_other_users_incident_is_404(self):
        self.client.force_login(self.alice)
        self.assertEqual(self.client.get(self.url(self.theirs)).status_code, 404)
        response = self.client.post(self.url(self.theirs), form_data(title="Hacked"))
        self.assertEqual(response.status_code, 404)
        self.theirs.refresh_from_db()
        self.assertEqual(self.theirs.title, "Bob original")

    def test_closed_incident_cannot_be_edited(self):
        self.mine.status = "closed"
        self.mine.save()
        self.client.force_login(self.alice)
        self.assertEqual(self.client.get(self.url(self.mine)).status_code, 403)
        response = self.client.post(self.url(self.mine), form_data(title="Late change"))
        self.assertEqual(response.status_code, 403)
        self.mine.refresh_from_db()
        self.assertEqual(self.mine.title, "Original title")

    def test_analyst_cannot_use_employee_edit(self):
        self.client.force_login(self.analyst)
        self.assertEqual(self.client.get(self.url(self.mine)).status_code, 403)
        response = self.client.post(self.url(self.mine), form_data(title="Analyst edit"))
        self.assertEqual(response.status_code, 403)
        self.mine.refresh_from_db()
        self.assertEqual(self.mine.title, "Original title")

    def test_edit_link_only_shown_while_open(self):
        self.client.force_login(self.alice)
        detail = reverse("incident-detail", args=[self.mine.pk])
        self.assertContains(self.client.get(detail), self.url(self.mine))
        self.mine.status = "closed"
        self.mine.save()
        self.assertNotContains(self.client.get(detail), self.url(self.mine))


class IncidentTriageTests(TestCase):
    def setUp(self):
        self.owner = make_user("owner", ROLE_EMPLOYEE)
        self.other = make_user("other", ROLE_EMPLOYEE)
        self.analyst = make_user("analyst", ROLE_ANALYST)
        self.incident = make_incident("Phish", self.owner)
        self.url = reverse("incident-triage", args=[self.incident.pk])
        self.new_severity = Incident._meta.get_field("severity").choices[-1][0]

    def test_anonymous_redirected(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 302)

    def test_analyst_changes_status_and_severity(self):
        self.client.force_login(self.analyst)
        self.client.post(self.url, {"status": "investigating", "severity": self.new_severity})
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.status, "investigating")
        self.assertEqual(self.incident.severity, self.new_severity)

    def test_analyst_can_reopen_closed_incident(self):
        self.incident.status = "closed"
        self.incident.save()
        self.client.force_login(self.analyst)
        self.client.post(self.url, {"status": STATUS_OPEN, "severity": self.incident.severity})
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.status, STATUS_OPEN)

    def test_invalid_status_rejected(self):
        self.client.force_login(self.analyst)
        response = self.client.post(self.url, {"status": "banana", "severity": self.incident.severity})
        self.assertEqual(response.status_code, 200)
        self.assertIn("status", response.context["form"].errors)
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.status, STATUS_OPEN)

    def test_forged_reporter_ignored(self):
        self.client.force_login(self.analyst)
        self.client.post(
            self.url,
            form_data(status="investigating", reporter=self.analyst.pk),
        )
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.status, "investigating")
        self.assertEqual(self.incident.reporter, self.owner)

    def test_owner_gets_403_and_nothing_changes(self):
        self.client.force_login(self.owner)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        response = self.client.post(self.url, {"status": "closed", "severity": self.incident.severity})
        self.assertEqual(response.status_code, 403)
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.status, STATUS_OPEN)

    def test_other_employee_gets_404(self):
        self.client.force_login(self.other)
        self.assertEqual(self.client.get(self.url).status_code, 404)
        response = self.client.post(self.url, {"status": "closed", "severity": self.incident.severity})
        self.assertEqual(response.status_code, 404)
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.status, STATUS_OPEN)

    def test_no_role_redirected_home(self):
        self.client.force_login(make_user("norole"))
        response = self.client.get(self.url)
        self.assertRedirects(response, reverse("incident-home"))


class NoteTests(TestCase):
    def setUp(self):
        self.owner = make_user("owner", ROLE_EMPLOYEE)
        self.other = make_user("other", ROLE_EMPLOYEE)
        self.analyst = make_user("analyst", ROLE_ANALYST)
        self.incident = make_incident("Phish", self.owner)
        self.url = reverse("incident-note-add", args=[self.incident.pk])

    def test_analyst_adds_note_with_server_set_fields(self):
        self.client.force_login(self.analyst)
        self.client.post(self.url, {"text": "Checked mail logs", "author": self.owner.pk})
        note = Note.objects.get()
        self.assertEqual(note.author, self.analyst)
        self.assertEqual(note.incident, self.incident)

    def test_empty_note_rejected(self):
        self.client.force_login(self.analyst)
        response = self.client.post(self.url, {"text": ""})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(Note.objects.count(), 0)

    def test_owner_gets_403_and_no_note_created(self):
        self.client.force_login(self.owner)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(self.client.post(self.url, {"text": "x"}).status_code, 403)
        self.assertEqual(Note.objects.count(), 0)

    def test_other_employee_gets_404_and_no_note_created(self):
        self.client.force_login(self.other)
        self.assertEqual(self.client.post(self.url, {"text": "x"}).status_code, 404)
        self.assertEqual(Note.objects.count(), 0)

    def test_owner_sees_note_on_detail(self):
        Note.objects.create(incident=self.incident, author=self.analyst, text="Visible note")
        self.client.force_login(self.owner)
        response = self.client.get(reverse("incident-detail", args=[self.incident.pk]))
        self.assertContains(response, "Visible note")

    def test_other_employee_cannot_see_note(self):
        Note.objects.create(incident=self.incident, author=self.analyst, text="Hidden note")
        self.client.force_login(self.other)
        response = self.client.get(reverse("incident-detail", args=[self.incident.pk]))
        self.assertEqual(response.status_code, 404)


class IncidentDeleteTests(TestCase):
    def setUp(self):
        self.owner = make_user("owner", ROLE_EMPLOYEE)
        self.other = make_user("other", ROLE_EMPLOYEE)
        self.analyst = make_user("analyst", ROLE_ANALYST)
        self.admin = make_user("admin_user", ROLE_ADMIN)
        self.incident = make_incident("Phish", self.owner)
        self.url = reverse("incident-delete", args=[self.incident.pk])

    def test_anonymous_redirected_and_incident_kept(self):
        response = self.client.post(self.url)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(Incident.objects.filter(pk=self.incident.pk).exists())

    def test_admin_get_shows_confirmation_and_deletes_nothing(self):
        self.client.force_login(self.admin)
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(Incident.objects.filter(pk=self.incident.pk).exists())

    def test_admin_post_deletes(self):
        self.client.force_login(self.admin)
        response = self.client.post(self.url)
        self.assertRedirects(response, reverse("incident-list"))
        self.assertFalse(Incident.objects.filter(pk=self.incident.pk).exists())

    def test_incident_with_notes_is_kept_with_friendly_message(self):
        Note.objects.create(incident=self.incident, author=self.analyst, text="Evidence")
        self.client.force_login(self.admin)
        response = self.client.post(self.url, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "cannot be deleted")
        self.assertTrue(Incident.objects.filter(pk=self.incident.pk).exists())
        self.assertEqual(Note.objects.count(), 1)

    def test_analyst_gets_403_and_incident_kept(self):
        self.client.force_login(self.analyst)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(self.client.post(self.url).status_code, 403)
        self.assertTrue(Incident.objects.filter(pk=self.incident.pk).exists())

    def test_owner_gets_403_and_incident_kept(self):
        self.client.force_login(self.owner)
        self.assertEqual(self.client.post(self.url).status_code, 403)
        self.assertTrue(Incident.objects.filter(pk=self.incident.pk).exists())

    def test_other_employee_gets_404_and_incident_kept(self):
        self.client.force_login(self.other)
        self.assertEqual(self.client.post(self.url).status_code, 404)
        self.assertTrue(Incident.objects.filter(pk=self.incident.pk).exists())

    def test_missing_incident_gives_404(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("incident-delete", args=[999999]))
        self.assertEqual(response.status_code, 404)

    def test_post_without_csrf_token_is_rejected(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.admin)
        response = client.post(self.url)
        self.assertEqual(response.status_code, 403)
        self.assertTrue(Incident.objects.filter(pk=self.incident.pk).exists())

    def test_no_role_redirected_and_incident_kept(self):
        self.client.force_login(make_user("norole"))
        response = self.client.post(self.url)
        self.assertRedirects(response, reverse("incident-home"))
        self.assertTrue(Incident.objects.filter(pk=self.incident.pk).exists())


class AuditLogTests(TestCase):
    def setUp(self):
        self.owner = make_user("owner", ROLE_EMPLOYEE)
        self.other = make_user("other", ROLE_EMPLOYEE)
        self.analyst = make_user("analyst", ROLE_ANALYST)
        self.admin = make_user("admin_user", ROLE_ADMIN)
        self.incident = make_incident("Phish", self.owner)
        self.new_severity = Incident._meta.get_field("severity").choices[-1][0]

    def test_create_is_logged(self):
        self.client.force_login(self.owner)
        self.client.post(reverse("incident-create"), form_data())
        log = AuditLog.objects.get(action=audit.INCIDENT_CREATED)
        self.assertEqual(log.actor, self.owner)
        self.assertIsNotNone(log.incident)

    def test_edit_is_logged_without_content(self):
        self.client.force_login(self.owner)
        url = reverse("incident-edit", args=[self.incident.pk])
        self.client.post(url, form_data(title="Changed title"))
        log = AuditLog.objects.get(action=audit.INCIDENT_EDITED)
        self.assertIn("title", log.details)
        self.assertNotIn("Changed title", log.details)

    def test_triage_logs_status_and_severity_changes(self):
        self.client.force_login(self.analyst)
        url = reverse("incident-triage", args=[self.incident.pk])
        self.client.post(url, {"status": "investigating", "severity": self.new_severity})
        status_log = AuditLog.objects.get(action=audit.STATUS_CHANGED)
        self.assertEqual(status_log.details, "open -> investigating")
        self.assertEqual(status_log.actor, self.analyst)
        self.assertTrue(AuditLog.objects.filter(action=audit.SEVERITY_CHANGED).exists())

    def test_triage_without_change_logs_nothing(self):
        self.client.force_login(self.analyst)
        url = reverse("incident-triage", args=[self.incident.pk])
        self.client.post(url, {"status": STATUS_OPEN, "severity": self.incident.severity})
        self.assertEqual(AuditLog.objects.count(), 0)

    def test_note_is_logged_without_text(self):
        self.client.force_login(self.analyst)
        url = reverse("incident-note-add", args=[self.incident.pk])
        self.client.post(url, {"text": "Secret finding"})
        log = AuditLog.objects.get(action=audit.NOTE_ADDED)
        self.assertNotIn("Secret finding", log.details)

    def test_delete_is_logged_and_log_survives(self):
        pk = self.incident.pk
        self.client.force_login(self.admin)
        self.client.post(reverse("incident-delete", args=[pk]))
        log = AuditLog.objects.get(action=audit.INCIDENT_DELETED)
        self.assertIsNone(log.incident)
        self.assertEqual(log.incident_ref, pk)
        self.assertEqual(log.actor, self.admin)

    def test_blocked_delete_leaves_no_deleted_entry(self):
        Note.objects.create(incident=self.incident, author=self.analyst, text="Evidence")
        self.client.force_login(self.admin)
        self.client.post(reverse("incident-delete", args=[self.incident.pk]))
        self.assertFalse(AuditLog.objects.filter(action=audit.INCIDENT_DELETED).exists())

    def test_other_users_incident_gives_404_and_is_logged(self):
        self.client.force_login(self.other)
        response = self.client.get(reverse("incident-detail", args=[self.incident.pk]))
        self.assertEqual(response.status_code, 404)
        log = AuditLog.objects.get(action=audit.ACCESS_DENIED)
        self.assertEqual(log.actor, self.other)
        self.assertEqual(log.incident, self.incident)

    def test_nonexistent_id_gives_404_and_is_not_logged(self):
        self.client.force_login(self.other)
        response = self.client.get(reverse("incident-detail", args=[999999]))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(AuditLog.objects.count(), 0)

    def test_forbidden_triage_gives_403_and_is_logged(self):
        self.client.force_login(self.owner)
        response = self.client.get(reverse("incident-triage", args=[self.incident.pk]))
        self.assertEqual(response.status_code, 403)
        log = AuditLog.objects.get(action=audit.ACCESS_DENIED)
        self.assertEqual(log.actor, self.owner)

    def test_forbidden_create_is_logged_without_incident(self):
        self.client.force_login(self.analyst)
        response = self.client.get(reverse("incident-create"))
        self.assertEqual(response.status_code, 403)
        log = AuditLog.objects.get(action=audit.ACCESS_DENIED)
        self.assertIsNone(log.incident)

    def test_unknown_action_is_rejected(self):
        request = SimpleNamespace(user=self.owner)
        with self.assertRaises(ValueError):
            audit.log_event(request, "BANANA")


class RoleTests(TestCase):
    def test_each_single_role_is_returned(self):
        for name in ALL_ROLES:
            with self.subTest(role=name):
                user = make_user("user_" + name.lower(), name)
                self.assertEqual(get_role(user), name)

    def test_no_group_gives_none(self):
        self.assertIsNone(get_role(make_user("nogroup")))

    def test_two_groups_give_none(self):
        user = make_user("two", ROLE_EMPLOYEE)
        user.groups.add(Group.objects.get_or_create(name=ROLE_ANALYST)[0])
        self.assertIsNone(get_role(user))

    def test_unknown_group_gives_none(self):
        user = make_user("unknown")
        user.groups.add(Group.objects.create(name="Contractor"))
        self.assertIsNone(get_role(user))

    def test_inactive_user_gives_none(self):
        user = make_user("inactive", ROLE_ANALYST)
        user.is_active = False
        user.save()
        self.assertIsNone(get_role(user))

    def test_anonymous_gives_none(self):
        self.assertIsNone(get_role(AnonymousUser()))

    def test_superuser_has_no_bypass(self):
        user = make_user("root")
        user.is_superuser = True
        user.save()
        self.assertIsNone(get_role(user))


class OneRoleFormTests(TestCase):
    def make_form(self, user, group_names, **extra):
        data = {
            "username": user.username,
            "date_joined": user.date_joined,
            "is_active": True,
            "groups": [
                Group.objects.get_or_create(name=name)[0].pk for name in group_names
            ],
        }
        data.update(extra)
        return PortalUserChangeForm(data=data, instance=user)

    def test_exactly_one_role_is_accepted(self):
        form = self.make_form(make_user("target"), [ROLE_EMPLOYEE])
        self.assertTrue(form.is_valid(), form.errors)

    def test_no_role_is_rejected(self):
        form = self.make_form(make_user("target"), [])
        self.assertIn("groups", form.errors)

    def test_two_roles_are_rejected(self):
        form = self.make_form(make_user("target"), [ROLE_EMPLOYEE, ROLE_ANALYST])
        self.assertIn("groups", form.errors)

    def test_unknown_group_is_rejected(self):
        form = self.make_form(make_user("target"), ["Contractor"])
        self.assertIn("groups", form.errors)

    def test_superuser_account_needs_no_role(self):
        user = make_user("root")
        user.is_superuser = True
        user.save()
        form = self.make_form(user, [], is_superuser=True)
        self.assertNotIn("groups", form.errors)

    def test_forged_is_superuser_cannot_switch_the_rule_off(self):
        form = self.make_form(make_user("target"), [], is_superuser=True)
        form.fields.pop("is_superuser")
        self.assertIn("groups", form.errors)


class LoginTests(TestCase):
    def setUp(self):
        self.password = get_random_string(24)
        self.user = User.objects.create_user(username="alice", password=self.password)
        self.login_url = reverse("login")

    def post_login(self, username="alice", password=None, url=None, **extra):
        data = {
            "username": username,
            "password": self.password if password is None else password,
        }
        data.update(extra)
        return self.client.post(url or self.login_url, data)

    def is_logged_in(self):
        return "_auth_user_id" in self.client.session

    def test_valid_login_goes_to_incident_list(self):
        response = self.post_login()
        self.assertRedirects(
            response, reverse("incident-list"), fetch_redirect_response=False
        )
        self.assertTrue(self.is_logged_in())

    def test_wrong_password_and_unknown_user_give_the_same_error(self):
        wrong_password = self.post_login(password=get_random_string(24))
        unknown_user = self.post_login(username="nobody")
        errors_one = list(wrong_password.context["form"].non_field_errors())
        errors_two = list(unknown_user.context["form"].non_field_errors())
        self.assertTrue(errors_one)
        self.assertEqual(errors_one, errors_two)
        self.assertFalse(self.is_logged_in())

    def test_inactive_user_is_refused(self):
        self.user.is_active = False
        self.user.save()
        response = self.post_login()
        self.assertEqual(response.status_code, 200)
        self.assertFalse(self.is_logged_in())

    def test_next_to_another_site_in_the_url_is_not_followed(self):
        response = self.post_login(url=self.login_url + "?next=https://evil.example/")
        self.assertEqual(response["Location"], reverse("incident-list"))

    def test_next_to_another_site_in_the_form_is_not_followed(self):
        response = self.post_login(next="https://evil.example/")
        self.assertEqual(response["Location"], reverse("incident-list"))

    def test_next_to_a_local_page_is_followed(self):
        response = self.post_login(next=reverse("incident-create"))
        self.assertEqual(response["Location"], reverse("incident-create"))

    def test_session_key_changes_at_login(self):
        session = self.client.session
        session["probe"] = "x"
        session.save()
        before = session.session_key
        self.post_login()
        self.assertNotEqual(self.client.session.session_key, before)

    def test_logout_by_get_is_refused_and_keeps_the_session(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse("logout"))
        self.assertEqual(response.status_code, 405)
        self.assertTrue(self.is_logged_in())

    def test_logout_by_post_ends_the_session(self):
        self.client.force_login(self.user)
        response = self.client.post(reverse("logout"))
        self.assertRedirects(
            response, reverse("incident-home"), fetch_redirect_response=False
        )
        self.assertFalse(self.is_logged_in())


EXPECTED_ADMIN_PERMISSIONS = {
    ("auth", "add_user"),
    ("auth", "change_user"),
    ("auth", "view_user"),
    ("incidents", "delete_incident"),
    ("incidents", "view_auditlog"),
    ("incidents", "view_incident"),
    ("incidents", "view_note"),
}


class SetupRolesTests(TestCase):
    def run_command(self):
        call_command("setup_roles", stdout=StringIO())

    def permission_pairs(self, group_name):
        group = Group.objects.get(name=group_name)
        return set(group.permissions.values_list("content_type__app_label", "codename"))

    def test_creates_the_three_groups(self):
        self.run_command()
        names = set(Group.objects.values_list("name", flat=True))
        self.assertEqual(names, set(ALL_ROLES))

    def test_admin_group_has_exactly_the_expected_permissions(self):
        self.run_command()
        self.assertEqual(self.permission_pairs(ROLE_ADMIN), EXPECTED_ADMIN_PERMISSIONS)

    def test_employee_and_analyst_have_no_permissions(self):
        self.run_command()
        self.assertEqual(self.permission_pairs(ROLE_EMPLOYEE), set())
        self.assertEqual(self.permission_pairs(ROLE_ANALYST), set())

    def test_running_twice_changes_nothing(self):
        self.run_command()
        self.run_command()
        self.assertEqual(Group.objects.count(), 3)
        self.assertEqual(self.permission_pairs(ROLE_ADMIN), EXPECTED_ADMIN_PERMISSIONS)

    def test_extra_admin_permission_is_removed_on_rerun(self):
        self.run_command()
        extra = Permission.objects.get(content_type__app_label="auth", codename="delete_user")
        Group.objects.get(name=ROLE_ADMIN).permissions.add(extra)
        self.run_command()
        self.assertEqual(self.permission_pairs(ROLE_ADMIN), EXPECTED_ADMIN_PERMISSIONS)

    def test_permission_given_to_analyst_is_removed_on_rerun(self):
        self.run_command()
        extra = Permission.objects.get(content_type__app_label="incidents", codename="view_incident")
        Group.objects.get(name=ROLE_ANALYST).permissions.add(extra)
        self.run_command()
        self.assertEqual(self.permission_pairs(ROLE_ANALYST), set())
