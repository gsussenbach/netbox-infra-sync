# Setup

Install the common part first, then only the integrations you need. Commands are for a Debian or Ubuntu
host and run as root.

## 1. Common part

### 1.1 User and directories

```bash
useradd --system --home /opt/netbox-sync --shell /usr/sbin/nologin netbox-sync
install -d -o root -g netbox-sync -m 0750 /etc/netbox-sync
install -d -o root -g root -m 0755 /opt/netbox-sync /opt/netbox-sync/bin /opt/netbox-sync/tools
install -d -o netbox-sync -g netbox-sync -m 0750 /opt/netbox-sync/cache \
    /var/log/netbox-sync /var/log/aruba-sync /var/log/firebox-sync /var/log/azure-sync
apt-get install -y python3 curl
```

### 1.2 Scripts

```bash
git clone https://github.com/<you>/netbox-infra-sync.git /usr/local/src/netbox-infra-sync
cd /usr/local/src/netbox-infra-sync
install -o root -g netbox-sync -m 0750 bin/*.py /opt/netbox-sync/bin/
install -o root -g netbox-sync -m 0750 tools/*.py /opt/netbox-sync/tools/
install -m 0644 systemd/*.tmpfiles.conf /etc/tmpfiles.d/
```

`sso_roles.py` is not a sync: it is installed inside NetBox (see [SSO roles](07-sso-roles.md)).

### 1.3 NetBox read token

1. In NetBox, create a local user (for example `svc-netbox-read`) with a permission that allows **view** on
   all object types.
2. Create an API token for it.
3. Copy `config-examples/token.env` to `/etc/netbox-sync/token.env` and fill in `NETBOX_URL` and `NETBOX_TOKEN`.

```bash
install -o root -g netbox-sync -m 0640 config-examples/token.env /etc/netbox-sync/token.env
```

If NetBox uses a certificate from an internal CA, add the CA to the host's trust store
(`/usr/local/share/ca-certificates/` and `update-ca-certificates`).

### 1.4 Mail

Copy `config-examples/report.env` to `/etc/netbox-sync/report.env` and set `MAIL_TO`, `MAIL_FROM` and
`SMTP_URL`. Mail is sent with `curl`. Leave `SMTP_URL` unset to test without sending: the vCenter report is
then written to `/var/log/netbox-sync/last-report.eml`, and the other syncs print their report with `--no-mail`.

### 1.5 Check

```bash
sudo -u netbox-sync /usr/bin/python3 - <<'PY'
import sys; sys.path.insert(0, '/opt/netbox-sync/bin')
import nb_client as A
e = A.read_env('/etc/netbox-sync/token.env')
print(A.NB(e['NETBOX_URL'], e['NETBOX_TOKEN']).get('/api/status/')['netbox-version'])
PY
```

It should print your NetBox version.

## 2. Integrations

Follow the setup section of each document:

- [vCenter](03-vcenter.md#setup)
- [Aruba switches](04-aruba.md#setup)
- [Fireboxes](05-firebox.md#setup)
- [Azure](06-azure.md#setup)

The pattern is the same for each one:

1. Create the read-only access on the source.
2. Create the NetBox write user, its permissions and its token.
3. Put the credentials in `/etc/netbox-sync`.
4. Run the probe or the shadow mode and read the result.
5. Run the first sync by hand, with a higher `--max-changes`, after reviewing the plan.
6. Enable the timer.

## 3. Timers

Install the units of the integrations you use:

```bash
install -m 0644 systemd/netbox-sync.service systemd/netbox-sync.timer /etc/systemd/system/
install -m 0644 systemd/aruba-sync.service systemd/aruba-sync.timer /etc/systemd/system/
install -m 0644 systemd/firebox-sync.service systemd/firebox-sync.timer /etc/systemd/system/
install -m 0644 systemd/azure-sync.service systemd/azure-sync.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now netbox-sync.timer aruba-sync.timer firebox-sync.timer azure-sync.timer
systemctl list-timers '*sync*'
```

Each service waits while an earlier sync is still running. The wait loops name the other units; a unit that is
not installed simply counts as not running, so you can leave them as they are.

## 4. Before the first write

- **Back up the NetBox database** (`pg_dump`) before the first real run of each integration.
- **Run shadow mode first** and read every section. A long list usually means a mapping or naming difference
  between your NetBox and what the sync expects, not hundreds of real changes.
- **Raise the guard only for a run you have reviewed**: `sync --max-changes 200`. The nightly run keeps the
  default of 40.
