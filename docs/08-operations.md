# Operations

## The nightly reports

Each sync sends one email per run. The subject says what happened:

| Subject | Meaning |
|---|---|
| `[<sync>] OK - no changes in …` | Nothing to write |
| `[<sync>] OK - 3 interfaces updated, 1 IP created in …` | What was written, by type |
| `[<sync>] OK - … , 1 held` | Written, with single changes held (listed with the reason) |
| `[<sync>] PLAN - …` | A plan-only run |
| `[<sync>] HELD - …` | The guard stopped the run; nothing was written |
| `[<sync>] FAILED - N writes rejected by NetBox` | NetBox refused some writes; the error is next to each |
| `[<sync>] FAILED - crashed: …` | An unhandled error, with the traceback (secrets removed) |

`<sync>` is `vCenter sync`, `Aruba sync`, `Firebox sync` or `Azure sync`.

**No email means the job did not run.** Check the timer first:

```bash
systemctl list-timers '*sync*'
systemctl status aruba-sync.service
journalctl -u aruba-sync.service --since today --no-pager | tail -50
```

## Running by hand

All commands run as the `netbox-sync` user.

| Task | Command |
|---|---|
| See what a sync would do | `aruba_sync.py shadow --dry-run` · `fw_sync.py shadow` · `azure_sync.py shadow` |
| Plan as the nightly run would, write nothing | `… sync --plan-only` (add `--no-mail` to print instead of mailing) |
| Run now | `systemctl start --no-block <unit>.service` |
| Allow one large, reviewed run | `… sync --max-changes N` |

## When a run is held

A held run wrote nothing. Usually one of these happened:

- **A real, large change** (a new stack, a new Firebox, a re-addressed site). Review the plan and run it once
  by hand with `--max-changes`.
- **A source returned bad data**, or a wrong backup file became the newest. Fix the source; the next run is
  normal again.
- **A mapping problem**, typically after an upgrade of the source (new firmware, new API fields). The plan
  shows the same kind of change repeated many times.

## Undo

Every run that wrote something leaves a journal, named in the report:

```bash
# what would be reverted
sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/fw_sync.py undo /var/log/firebox-sync/sync-<stamp>.json
# revert it
sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/fw_sync.py undo /var/log/firebox-sync/sync-<stamp>.json --apply
```

Undo deletes what the run created and restores the previous value of what it updated, newest change first.
It needs the delete permission on the sync's NetBox user. Journals are kept for 30 days.

## Coverage

`tools/nb_coverage.py` lists the devices and virtual machines that no sync updates:

```bash
sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/tools/nb_coverage.py          # not updated
sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/tools/nb_coverage.py --all    # everything, with its source
```

## Secrets

- Every credential lives in `/etc/netbox-sync`, mode `0640`, owner `root:netbox-sync` (`fwconfig.cred`: `0600`).
- Tokens and passwords are removed from logs before they are attached to a report.
- Rotate a NetBox token by creating a new one for the same user, replacing it in the env file, and deleting
  the old one.
- Record the expiry of the Azure client secret; the sync fails at login the day it expires.

## Upgrades

- **NetBox:** after an upgrade, run each sync in shadow mode before the nightly run. API field changes show up
  as a long, repetitive plan. Copy `sso_roles.py` into the new NetBox tree.
- **netbox-sync:** check `settings.ini` against the new `settings-example.ini`.
- **Switch firmware / Fireware:** run `cx_probe.py` or `fw_tunnel_probe.py` on one device first.

## Adding to the guard limits

The limits are constants near the top of each script (`MAX_CHANGES`, `MAX_SERIALS`, `MAX_UNASSIGN`). Change
them there if 40 is too low for a normal night in your network; do not disable them.
