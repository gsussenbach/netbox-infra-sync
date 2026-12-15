# Offline test of netbox.sso_roles.set_role - no Entra account needed.
# Run:  cd /opt/netbox/netbox && sudo /opt/netbox/venv/bin/python manage.py shell < ~/sso_roles_test.py
# Creates a temporary local user "sso-test", runs the SSO step with fake tokens, checks groups and
# permissions, then deletes the user. Changes nothing else.
import jwt
from django.contrib.auth import get_user_model
from social_core.exceptions import AuthForbidden
from netbox.sso_roles import set_role

User = get_user_model()
u, _ = User.objects.get_or_create(username='sso-test')
u.set_unusable_password(); u.save()

def run(roles):
    tok = jwt.encode({'roles': roles} if roles is not None else {}, 'test', algorithm='HS256')
    try:
        set_role(backend=None, user=u, response={'id_token': tok})
        u.refresh_from_db()
        u._perm_cache = None
        for a in ('_perm_cache', '_user_perm_cache', '_group_perm_cache', '_object_perm_cache'):
            if hasattr(u, a): delattr(u, a)
        g = sorted(x.name for x in u.groups.all())
        print(f'{str(roles):22} groups={g}  view site={u.has_perm("dcim.view_site")}  '
              f'change site={u.has_perm("dcim.change_site")}  view tokens={u.has_perm("users.view_token")}')
    except AuthForbidden:
        print(f'{str(roles):22} login REFUSED')

try:
    run(['NetBox.Viewer'])     # expect netbox-readers, view True, change False, tokens False
    run(['NetBox.Admin'])      # expect netbox-admins, change True
    run(['NetBox.Viewer'])     # expect back to netbox-readers only (downgrade works)
    run([])                    # expect REFUSED
    run(None)                  # no roles claim at all: expect REFUSED
finally:
    u.delete()
    print('sso-test deleted')
