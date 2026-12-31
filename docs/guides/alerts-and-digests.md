# Alerts & Digests

LabWarden sends webhook notifications when new vulnerabilities appear, when operational problems arise, or as a daily/weekly fleet summary. You configure one webhook in `.env`, and can add up to 20 more [notification channels](#more-channels) under **Settings → Notifications**, each with its own filters. Webhook URLs often contain secrets, so they are never shown again or logged.

## How finding alerts work

After each stored scan or nightly Grype DB re-match, LabWarden compares the new findings against the target's previous scan and queues the new ones.

1. **Coalescing window:** Every `LABWARDEN_NOTIFY_WINDOW` (default `60s`, minimum `30s`), the server flushes queued alerts into compact messages:
   - Nightly DB re-match findings across all hosts are combined into **one** message.
   - Regular agent or central scan findings become **one message per host**.
2. **Filtering:** A finding alerts only if it passes every configured filter:
   - Severity is at or above `LABWARDEN_NOTIFY_MIN_SEVERITY` (default `Critical`), **or** the vulnerability is on the CISA KEV list and `LABWARDEN_NOTIFY_KEV=true`.
   - The host's group is listed in `LABWARDEN_NOTIFY_GROUPS` (when set).
   - A released fix exists when `LABWARDEN_NOTIFY_FIXABLE_ONLY=true`.
   - The vulnerability is **not** triaged as `ignored` or `false_positive` at flush time (globally, or for that group, host, or target).
3. **Deduplication & cap:** Each vulnerability appears once per target, KEV findings first, up to 10 items per message. A target's first scan treats all findings as new, except when the same agent already reported that image under another name, for example because [its tag moved](../concepts/scanning-and-sizing.md#images-that-share-a-tag): what was known about the image does not alert again, and an alert that still waits for delivery is sent under the new name.

   The same goes for going back to an earlier image. If a container returns to an image it ran within the past week, for example because an update failed, the findings already known for that image are open again without an alert, and the scan does not count them as new. Only findings published since then alert. Images from registry scans do alert again.
4. **Retries:** A failed delivery of findings is tried again after 1 minute, then after 2, 4 and so on, up to an hour apart, also after a server restart. After 30 tries, about a day, the alerts are dropped. As soon as another alert gets through, the waiting ones follow. **Activity → Log** has a warning for the first failure and one if alerts are dropped. Filters, triage and the host's group are checked again at every try, and findings fixed in the meantime are left out. If an image [changed its name](../concepts/scanning-and-sizing.md#images-that-share-a-tag) and has no result under the new one yet, its alerts wait for that for up to a week. If the server stops right after a delivery, that message can arrive twice.

## Configure a webhook

Add the variables you need to `.env` next to `docker-compose.yml` and apply with `docker compose up -d`:

```bash
# Required to enable alerts (keep only in .env, chmod 600)
LABWARDEN_NOTIFY_URL=https://hooks.example.com/services/...
LABWARDEN_NOTIFY_FORMAT=json           # json | ntfy
LABWARDEN_PUBLIC_URL=https://labwarden.example.lan

# Filtering
LABWARDEN_NOTIFY_MIN_SEVERITY=Critical # Critical | High | Medium | Low
LABWARDEN_NOTIFY_KEV=true
LABWARDEN_NOTIFY_GROUPS=prod,dmz       # optional comma-separated allowlist; also applies to operational alerts and digests
LABWARDEN_NOTIFY_FIXABLE_ONLY=false
LABWARDEN_NOTIFY_WINDOW=60s            # minimum 30s
```

### Supported formats

- **`json` (default):** Posts a JSON body containing `title`, `text`, `content`, `message`, `host`, `target`, `link`, and `findings`. Because it populates `text`, `content`, and `message`, it works directly with Slack, Discord, Mattermost, Gotify, and generic webhook receivers.
- **`ntfy`:** Posts plain text with native `ntfy` headers (`Title`, `Priority`, `Click`, `Tags`).

LabWarden does not follow HTTP redirects, so set `LABWARDEN_NOTIFY_URL` to the final address. For example, use `https://` if the receiver redirects `http://` there; otherwise the delivery fails with a `redirects are not followed` error.

### More channels

Besides the webhook in `.env`, you can add up to 20 channels under **Settings → Notifications**. Each has its own severity, group and event filters, and its own retries, so a failing receiver does not hold up the others. Changes apply at once, without a restart.

1. Click **Add channel**, give it a name and paste the webhook address.
2. Choose the format, what to send, which findings and which host groups.
3. Click **Add channel**, then **Test** in its row to check that a message arrives.

The switch in a channel's row turns it off and on. Turning it off, or deleting it, drops the alerts still waiting for it. The webhook from `.env` is listed too, but only changes in `.env`.

| Send | API event | What it sends |
|---|---|---|
| **New findings from scans** | `scan` | New findings of agent and central scans |
| **New findings from database updates** | `rematch` | New findings after a Grype DB update |
| **Host and server problems** | `op` | [Operational alerts](#operational-alerts) |
| **Summary** | `digest` | The [digest](#daily-and-weekly-digests): weekly if `LABWARDEN_NOTIFY_DIGEST=weekly`, otherwise daily, at `LABWARDEN_NOTIFY_DIGEST_AT` |

- A new channel gets only what happens from then on, not older findings. With **Host and server problems**, it does report hosts and images that have a problem now. Turning a channel or that choice off and on again does the same.
- All channels share `LABWARDEN_NOTIFY_WINDOW`.
- URLs are stored encrypted and are never shown again: only the scheme and host are. To change a URL, enter a new one; leave the field empty to keep it. See [Security architecture](../security-architecture.md#webhook-urls-and-where-alerts-may-go).
- The encryption key is the file `notify.key` in the data volume. [Back it up](./backups-and-upgrades.md#backing-up-the-dashboard) with the database: without it, stored channels stay off until you restore the file and restart LabWarden, or delete them and add them again. While a channel is off, its alerts are lost: the ones still waiting for a retry and any new ones are not sent later. Their findings stay in the dashboard.
- With `LABWARDEN_AUTH_DISABLED=true`, channels cannot be added, changed, tested or deleted. Stored ones keep working.

Scripts can manage channels too; see the [API reference](../reference/api.md#notification-channels).

## Operational alerts

Set `LABWARDEN_NOTIFY_OP=true` to send state-change alerts to the same webhook for:

- A host transitioning to **stale** or reporting a **failed** run (and again only after it recovers and fails anew)
- A running container image that is **both outdated upstream and has Critical or KEV findings**
- A Grype DB update that repeatedly fails

Each condition alerts on state change rather than repeating on every check. With `LABWARDEN_NOTIFY_GROUPS` set, only hosts in those groups, and images running on them, raise these alerts. Grype DB update failures always do.

## Daily and weekly digests

Enable periodic fleet summaries of new, fixed, and open exposure — including expired OS/target EOL counts whenever either is nonzero:

```bash
LABWARDEN_NOTIFY_DIGEST=daily          # off | daily | weekly (Mondays)
LABWARDEN_NOTIFY_DIGEST_AT=07:30       # HH:MM in TZ
TZ=Europe/Amsterdam
```

With `LABWARDEN_NOTIFY_GROUPS` set, the digest counts only the hosts in those groups.

## Verify delivery

Open **Settings → Notifications** and click **Test** in the row of a channel or of the webhook from `.env`. LabWarden sends a test notification immediately and reports delivery errors both in the UI and under **Activity → Log**.
