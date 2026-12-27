# Package Inventory & SBOM Export

LabWarden keeps the latest Syft JSON SBOM of every active target. You can search installed packages across all your hosts, including packages with no known CVE, and export SBOMs for audits or incident response.

## Fleet-wide package inventory

The **Packages** page (and `GET /api/v1/packages`) answers questions like *"Where is OpenSSL 3.0.x installed across all VMs and containers?"* or *"Which hosts run a specific npm or Python package?"*

Each row aggregates by **package name, version, and ecosystem (`pkg_type`)**, showing:

- Hosts and scan targets where it appears
- First representative installation path recorded by Syft
- Distinct active vulnerability and CISA KEV counts for that exact package version

Only installed packages count. Package files that are merely downloaded, such as `.deb` files left in `/var/cache/apt/archives` or `.rpm` files in a download folder, are left out of the inventory and of the findings. They stay in the raw SBOM.

### Files that belong to a system package

System packages often bring other software with them: a Go program carries its modules, and `python3-setuptools` carries Python libraries. Syft records which `deb`, `rpm` or `apk` package installed such files. When a vulnerability in one of them is fixed upstream, the **Patch** page lists it under **Comes with a system package** and names the package to update. It gives no `pip`, `npm` or replace-this-file command, because only the distribution's update can fix those files.

### Asynchronous indexing

Packages are indexed in the background, so indexing never delays vulnerability matching:

- Every newly stored agent or central SBOM is queued for indexing.
- On startup and every 5 minutes, the server queues up to 25 unindexed live targets so existing SBOMs are backfilled without re-scanning hosts.
- `GET /api/v1/packages` returns an `index_status` summary counting `indexed`, `pending`, and `failed` live targets.
- **Safety cap:** A malformed SBOM or one containing more than **50,000 artifacts** fails indexing without failing the vulnerability scan.

## Raw SBOM export

Any live target with a stored SBOM can be downloaded as raw Syft JSON from the host's page or via `GET /api/v1/targets/{id}/sbom`.

### Access and limits

- **Admin only:** an SBOM holds more detail than the package table, so read-only API tokens (`vxr_…`) receive `401` on this endpoint.
- **Size limit:** the file is decompressed as it downloads, up to a fixed limit. A corrupt or oversized file aborts the download.
- **File names:** the download name is built from the host and target names with quotes, line breaks and `..` removed.

## What a host can install

A vulnerability database knows which version has a fix, not whether your host can get it. On every run, the agent also asks the host's package manager which version of each installed system package it would install now:

- It reads the package lists already on the host. It downloads nothing and does not refresh the lists, so keep your regular `apt update` or `dnf` timer running.
- It works with `apt`, `dnf` and `apk`. Other package managers give no answer.
- It covers the host's own system (`/` in `LABWARDEN_SCAN_PATHS`), not container images or other directories. The Docker agent does not report it, because it cannot see the host's package manager.

The **Patch** page uses the answer like this:

| The host says | What you see |
|---|---|
| A version with the fix is on offer | An upgrade to exactly that version, marked **Clears** |
| No version with the fix is on offer, and its lists are at most 7 days old | **Not in the host's repositories** |
| The package comes from another publisher | **Built by another publisher**, or an upgrade marked **May clear** if the distribution has a fix and the publisher offers a newer version |
| Nothing, or its lists are older than 7 days | The upgrade from the vulnerability data, marked **May clear** |

Distributions publish a fix as a version of the *source* package, and some packages have a number of their own: Debian's `libldb2` 2.11.0 is built from `samba` 4.22.11. The agent therefore reports the source version of each newer version on offer, and LabWarden compares that one with the fix. An agent that does not report it yet leaves such an upgrade at **May clear**.

A package on hold (`apt-mark hold`) is still listed, with a note in the commands.
