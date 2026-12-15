# SSO roles (Entra ID app roles → NetBox groups)

`sso_roles.py` is a small step for NetBox's social-auth login pipeline. At every SSO login it reads the app
roles Entra ID put in the sign-in token and places the user in the matching NetBox group.

| Entra app role | NetBox group | Result |
|---|---|---|
| `NetBox.Admin` | `netbox-admins` | Whatever that group's permissions allow |
| `NetBox.Viewer` | `netbox-readers` | Read-only |
| none | - | Login refused |

A user is removed from the other group at each login, so a role change in Entra takes effect at the next
sign-in. Local accounts, superuser flags and other groups are not touched.

## Setup

This assumes NetBox already signs users in with Entra ID through `social_core.backends.azuread`.

### Entra ID

1. **App registrations → your NetBox app → App roles → Create app role**, twice, both with allowed member
   types Users/Groups: value `NetBox.Admin` and value `NetBox.Viewer`.
2. **Enterprise applications → your NetBox app → Users and groups**: assign your admin group to the Admin role
   and your viewers to the Viewer role.
3. **Properties → Assignment required? → Yes**, so people without a role cannot sign in.

Assignments do not pass through nested groups. A user must be a **direct** member of an assigned group, or
the sign-in fails with `AADSTS50105`.

### NetBox

1. Create the groups `netbox-admins` and `netbox-readers`.
2. Give `netbox-readers` a permission with the **view** action on all object types except users, groups,
   permissions and tokens. Give `netbox-admins` the permissions your admins need.
3. Install the module and add it as the **last** step of the pipeline in `configuration.py`:

   ```bash
   install -o root -g root -m 0644 bin/sso_roles.py /opt/netbox/netbox/netbox/sso_roles.py
   ```

   ```python
   REMOTE_AUTH_DEFAULT_GROUPS = []      # no group for everyone: the role decides

   SOCIAL_AUTH_PIPELINE = (
       'social_core.pipeline.social_auth.social_details',
       'social_core.pipeline.social_auth.social_uid',
       'social_core.pipeline.social_auth.social_user',
       'social_core.pipeline.user.get_username',
       'social_core.pipeline.user.create_user',
       'social_core.pipeline.social_auth.associate_user',
       'netbox.authentication.user_default_groups_handler',
       'social_core.pipeline.social_auth.load_extra_data',
       'social_core.pipeline.user.user_details',
       'netbox.sso_roles.set_role',
   )
   ```

4. Restart NetBox: `systemctl restart netbox netbox-rq`.

Role and group names are constants at the top of `sso_roles.py`.

## Test

`tools/sso_roles_test.py` runs the step with fake tokens against a temporary local user, prints the groups and
permissions after each case, and deletes the user:

```bash
cd /opt/netbox/netbox && /opt/netbox/venv/bin/python manage.py shell < /opt/netbox-sync/tools/sso_roles_test.py
```

Then sign in with your own account. A successful login proves Entra is sending a role.

## Notes

- Keep a local admin account that does not depend on SSO.
- A user with the superuser flag keeps full rights whatever group they are in. Leave the flag off for SSO users.
- The module lives inside the NetBox tree. Copy it across on every NetBox upgrade, like `configuration.py`.
- To roll back, remove the `netbox.sso_roles.set_role` line and restart.
