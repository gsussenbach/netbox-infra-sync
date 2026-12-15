"""NetBox SSO role mapping (Entra ID app roles -> NetBox groups). Runs on every SSO login.

Install: /opt/netbox/netbox/netbox/sso_roles.py, then add 'netbox.sso_roles.set_role' as the LAST
step of SOCIAL_AUTH_PIPELINE in configuration.py, and set REMOTE_AUTH_DEFAULT_GROUPS = [].
Copy this file across on every NetBox upgrade (like configuration.py).

  NetBox.Admin  -> group netbox-admins (as today), removed from netbox-readers
  NetBox.Viewer -> group netbox-readers, removed from netbox-admins
  no role       -> login refused

Role changes in Entra take effect at the user's next login. Local (non-SSO) accounts, superuser flags
and the netbox-sync group are not touched.
"""
import jwt
from social_core.exceptions import AuthForbidden
from users.models import Group

ADMIN_ROLE, ADMIN_GROUP = 'NetBox.Admin', 'netbox-admins'
VIEWER_ROLE, VIEWER_GROUP = 'NetBox.Viewer', 'netbox-readers'


def set_role(backend, user=None, response=None, *args, **kwargs):
    if user is None:
        return
    # id_token comes straight from Entra's token endpoint over TLS (already used by the backend)
    claims = jwt.decode((response or {}).get('id_token', ''), options={'verify_signature': False})
    roles = set(claims.get('roles') or [])
    admins = Group.objects.get(name=ADMIN_GROUP)
    readers = Group.objects.get(name=VIEWER_GROUP)
    if ADMIN_ROLE in roles:
        user.groups.add(admins)
        user.groups.remove(readers)
    elif VIEWER_ROLE in roles:
        user.groups.add(readers)
        user.groups.remove(admins)
    else:
        raise AuthForbidden(backend)
