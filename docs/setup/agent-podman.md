# Podman

LabWarden scans the containers of Podman the same way it scans Docker's: root's containers and those of every user who runs [rootless](https://github.com/containers/podman/blob/main/docs/tutorials/rootless_tutorial.md) Podman. There are two ways to set it up.

| | [Linux agent](#linux-agent) | [Agent in a container](#agent-in-a-container) |
|---|---|---|
| Scans | The machine's packages, root's containers and every user's | The containers of root, or of one user |
| Installs on the host | A script, Syft and a timer | Nothing |
| Choose it when | Several users run containers, or you want the host scanned too | You only want one Podman scanned |

Use one or the other on a host, not both under the same name.

## Turn on the Podman socket

Podman has no service running all the time. The agent reads it through its API socket, which is off by default on most systems.

For root's containers:

```bash
sudo systemctl enable --now podman.socket
```

For a user's containers, run this **as that user**. The second line keeps the socket, and the user's containers, running while nobody is logged in:

```bash
systemctl --user enable --now podman.socket
sudo loginctl enable-linger "$USER"
```

A user whose socket is off is skipped, without a warning. To check a socket, run this as the same user (with `sudo` and `/run/podman/podman.sock` for root's):

```bash
curl --unix-socket "$XDG_RUNTIME_DIR/podman/podman.sock" http://localhost/_ping
```

It answers `OK`.

## Linux agent

1. Install `jq` from your distribution. The agent needs it to read Podman. For users' containers it also needs `setpriv` from util-linux, which most distributions have. On Alpine, run `apk add jq setpriv`.
2. Turn on the socket of every user whose containers you want scanned, as above.
3. Install the agent with **Add host → Linux machine**. The [Linux agent guide](agent-linux.md) covers the rest.

There is nothing else to set. Each run looks for Docker's socket, root's Podman socket and every `/run/user/<uid>/podman/podman.sock`. The log of a run shows the images it found:

```bash
journalctl -u labwarden-agent -n 50
```

### How users' containers are shown

Two users can each have a container called `web`, or different images under the same tag. So a user's containers and images carry the user's name:

| | Container | Image on the host's page |
|---|---|---|
| root's | `web` | `docker.io/library/nginx:1.27` |
| alice's | `alice/web` | `docker.io/library/nginx:1.27 (alice)` |

If a machine runs both Docker and Podman as root, Podman's carry `podman` in the same way. The same goes for root's Podman when `/var/run/docker.sock` belongs to a rootless Docker.

### Read only some of them

Set `LABWARDEN_DOCKER_SOCK` to the sockets you want, separated by spaces. The agent then looks at no others:

```bash
sudo LABWARDEN_DOCKER_SOCK="/run/podman/podman.sock /run/user/1000/podman/podman.sock" sh lw-install.sh
```

If you name just one socket, its containers get no user name in front, whoever owns it.

`LABWARDEN_SCAN_DOCKER=false` turns container scanning off altogether.

## Agent in a container

**Add host → Podman host** shows the command for **root's** containers, with the address, token and pinned image filled in.

For **one user's** containers, turn on that user's socket, then run the same `podman run` command as that user, with three changes:

- without `sudo`
- without `--cpu-shares 256`, which many systems do not let a user set
- with this line for the socket:

```bash
  -v "$XDG_RUNTIME_DIR/podman/podman.sock:/var/run/docker.sock:ro" \
```

If you also run an agent for root, give each its own `LABWARDEN_HOST`: a name can hold only one agent credential.

To start the agent again after a reboot, turn on Podman's restart service, with `sudo` for root's or `--user` for a user's:

```bash
sudo systemctl enable podman-restart.service
```

The [options of the Docker agent](agent-docker.md#options) apply here too. To update, copy the current command from **Add host → Podman host**, remove the old container with `podman rm -f labwarden-agent` and run it again without `-e LABWARDEN_TOKEN=…`. Keep the `labwarden-agent-db` volume: it holds the credential.

## Security

- **A Podman socket is full control over that Podman**, even when it is mounted read-only. Root's socket is therefore root on the host. A user's socket gives no more than that user already has.
- **The command turns SELinux separation off for the agent's container** (`label=disable`). SELinux otherwise keeps containers from using a socket of the host. The Linux agent doesn't need this.
- **Users decide what their Podman answers.** The Linux agent runs as root, so it treats a user's Podman as untrusted: it only uses a socket that belongs to that user and is not a link, connects to it with that user's rights instead of root's, and reads images only as an exported file. The same goes for any other socket whose path leads through a user's directory, such as `/var/run/docker.sock` linked to a rootless Docker. An answer may take 60 seconds and 4 MiB. An image may take 15 minutes to export and 15 to scan. It may take up 20 GiB as exported and the same again during the scan, or 90% of the free disk space if that is less. The scan may use 4 GiB of memory, or 75% of what is available if that is less. The agent checks a scan every second, so it can go over for a moment. All users together get one hour of a run, after root's containers are done, and share the space for containers in the report equally.
- **A user can report false things about their own containers.** They can hide or invent containers, which always appear under their name. The Images page has one row per image and tag for all hosts, so an invented container that names an image root also runs can add findings to that row or make its build date older. It can't remove findings.
- **A user's broken Podman shows up as a failed run.** If a socket answers with an error, takes too long or lists too much, the run reports it and the dashboard keeps the host's last container list, root's part included. Root's images are still scanned. To stop reading that user's Podman, set `LABWARDEN_DOCKER_SOCK` as above.

## If containers are missing

| What you see | What to do |
|---|---|
| No containers of one user | Turn on their socket and lingering, as above. Without lingering, the socket goes away when they log out. |
| `jq is not installed` in the log | Install `jq` on the host. Until then the agent leaves out the Podman sockets it finds by itself and scans the rest. A socket set in `LABWARDEN_DOCKER_SOCK` makes the run fail instead. |
| `setpriv of util-linux is not installed` in the log | Install it (on Alpine: `apk add setpriv`). Until then the agent leaves out users' Podman sockets and scans the rest. A socket set in `LABWARDEN_DOCKER_SOCK`, or `/var/run/docker.sock` of a rootless Docker, makes the run fail instead. |
| `took too long` in the log | One image needs more than 15 minutes, or the users' containers together more than an hour. Read fewer of them with `LABWARDEN_DOCKER_SOCK` or `LABWARDEN_DOCKER_LABEL`. |
| `more than 200 containers` in the log | The agent reads up to 200 running containers per user. Limit them with `LABWARDEN_DOCKER_LABEL`. |
| `too many or too long for one report` in the log | A report holds up to 1000 containers and about 1 MB. The users share equally what root's containers leave. Limit them with `LABWARDEN_DOCKER_LABEL`. |
| `needs more than … to scan` in the log | A user's image goes over the limits [above](#security), or the host is short of disk space or memory. |
| Permission denied on the socket, agent in a container | Keep `--security-opt label=disable`, and run the agent as the user who owns the socket. |
