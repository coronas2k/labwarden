# Triage & Risk Management

Not every finding needs a patch right away: the vulnerable code may be unreachable, or you may be waiting for an upstream image rebuild. Triage rules record your decision, remove accepted findings from alerts and default views, and bring them back when the rule expires.

## Triage statuses

| Status | Meaning | Included in open counts? | Triggers finding alerts? |
|---|---|---|---|
| `open` | Default state for new findings | Yes | Yes |
| `acknowledged` | Reviewed and tracked; still represents active risk | Yes | Yes (already seen; new occurrences still alert) |
| `ignored` | Accepted risk for this scope | No | No |
| `false_positive` | Scanner match does not apply in practice | No | No |

## Scoping a decision

Every triage rule targets one vulnerability ID (CVE or GHSA) and applies to one of four scopes, from broadest to narrowest:

1. **Global** (`global`) — applies across your entire fleet.
2. **Group** (`group`) — applies only to hosts in a specific host group (for example `lab` vs `prod`).
3. **Host** (`host`) — applies to all targets on one host.
4. **Target** (`target`) — applies only to one scan target (such as a single container image or filesystem path). An older image that [shares its tag](../concepts/scanning-and-sizing.md#images-that-share-a-tag) with a newer one is a target of its own.

When multiple rules match a finding, the most specific active rule wins.

## Expiring exceptions

When you create a rule, you can set it to expire after a number of days or on a date (until 23:59 that day, in your browser's time zone). After it expires:

- The rule stops suppressing the finding automatically.
- The finding returns to active status; expired rules remain visible in the audit trail for 30 days before being pruned automatically.
- The **Decisions** queue on the **Findings** page (`/findings?view=exceptions`) filters rules that are expired or expire within 7 days (`GET /api/v1/triage?expired=true` or `?expired=soon`).

## Working through findings efficiently

1. **Start with Patch for fixable CISA KEV and Critical/High issues.** On **Patch**, select upgrades to see how many findings each one clears and copy the exact commands per host. The orange diamond marks known-exploited vulnerabilities.
2. **Inspect unfixable items by cause.** Switch **Patch** to **No fix to install** to separate end-of-life systems, upstream-unfixed packages, and won't-fix advisories so you can triage them deliberately.
   - **Waiting for a newer image:** no newer image has the fix. With `LABWARDEN_IMAGE_SCAN_NEWER=true`, LabWarden [scans newer images](../concepts/image-updates.md#scan-newer-images-to-see-what-they-fix) to know that.
   - **Newer image not checked:** the fix exists, but LabWarden could not compare the image with its registry. See [Image Update Tracking](../concepts/image-updates.md#what-this-means-on-the-patch-page).
   - **Version not exact:** a workflow uses an action as `v4`, and the fix is `4.1.3`. `v4` follows the newest 4.x release, so it may already include the fix. Pin an exact version or commit to be sure. If another finding of the same action needs a newer major version, both are listed under that upgrade.
   - **Comes with a system package:** a `deb`, `rpm` or `apk` package installed these files, so only its update can fix them. See [Package Inventory](../concepts/package-inventory.md#files-that-belong-to-a-system-package).
   - **Not in the host's repositories:** the distribution has a fix, but the host's package manager does not offer it. The fix may need a repository or subscription the host does not use (such as Ubuntu Pro), or a version pin keeps it back.
   - **Built by another publisher:** the package comes from another repository (such as Proxmox, Docker or a PPA), and the vulnerability data is about the distribution's own build. Check the publisher's changelog or advisories.
   - **No fix scheduled:** the distribution declined the fix, postponed it or rated the issue as minor. Its advisory says which.
   An upgrade of a system package says **May clear** instead of **Clears** when a host did not confirm that it can install the version. See [What a host can install](../concepts/package-inventory.md#what-a-host-can-install).
3. **Bulk triage related CVEs.** Select multiple rows in **Findings** to apply one status, scope, note, and expiry date in a single action.
4. **Review scan diffs.** Open **Activity → All scans** and inspect per-scan diffs to verify that newly patched packages actually cleared the expected findings.
