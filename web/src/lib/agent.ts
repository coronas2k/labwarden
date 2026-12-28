// What a user copies to connect a host: shared by the Add host sheet and the
// reference on the Settings page.

// A release build embeds the agent image published with it (release.yml passes
// AGENT_IMAGE to the Dockerfile). Other builds use this pin of the latest
// release: tag + multi-arch index digest (docker buildx imagetools inspect).
export const agentImage = import.meta.env.VITE_AGENT_IMAGE || "ghcr.io/coronas2k/labwarden-agent:0.7.3@sha256:e1df59d918e7dee0b1ba66577ed50993a5fd08039539597ba4fb311275fc1eae"

export const TTL_OPTIONS: [string, string][] = [
  ["1", "1 hour"],
  ["24", "24 hours"],
  ["168", "7 days"],
  ["0", "No end"],
]

export type AgentKind = "vm" | "docker" | "compose" | "podman"
export const AGENT_KINDS: { value: AgentKind; label: string; help: string }[] = [
  { value: "vm", label: "Linux machine", help: "A VM or bare metal. Installs the agent and a systemd timer. Also scans Docker and Podman containers, rootless ones included." },
  { value: "docker", label: "Docker host", help: "One container that scans the image of every running container through the Docker socket." },
  { value: "compose", label: "Docker Compose", help: "The same agent behind a read-only proxy, so it never holds the socket itself." },
  { value: "podman", label: "Podman host", help: "One container that scans the images of root's containers, or of one user's, through Podman's socket." },
]

// Download install.sh and check it against the SHA-256 from GET /system.
function installerDownload(sha256?: string): string {
  return `curl -fsSL -o lw-install.sh ${window.location.origin}/install.sh
echo "${sha256 || "<sha256>"}  lw-install.sh" | sha256sum -c`
}

// Updates an installed Linux agent: install.sh keeps the settings in
// /etc/labwarden/agent.env, URL included, and an enrolled host needs no token.
export function agentUpdateSnippet(sha256?: string): string {
  return `${installerDownload(sha256)}
sudo sh lw-install.sh`
}

// sha256 is of this dashboard's install.sh (GET /system); token is an
// enrollment token value. Both fall back to a placeholder the user replaces.
export function agentSnippets(opts: { sha256?: string; token?: string }): Record<AgentKind, string> {
  const url = window.location.origin
  const token = opts.token || "<token>"
  return {
    vm: `${installerDownload(opts.sha256)}
sudo LABWARDEN_URL=${url} LABWARDEN_TOKEN=${token} LABWARDEN_GROUP=homelab sh lw-install.sh`,
    docker: `docker run -d --name labwarden-agent --restart unless-stopped \\
  --read-only --tmpfs /tmp --cap-drop ALL --cap-add DAC_OVERRIDE \\
  --security-opt no-new-privileges:true --cpu-shares 256 \\
  -v /var/run/docker.sock:/var/run/docker.sock:ro \\
  -v labwarden-agent-db:/var/lib/labwarden \\
  -e LABWARDEN_URL=${url} -e LABWARDEN_TOKEN=${token} \\
  -e LABWARDEN_HOST=$(hostname) -e LABWARDEN_GROUP=homelab \\
  ${agentImage}`,
    // label=disable: SELinux keeps a container from using a mounted socket.
    podman: `sudo systemctl enable --now podman.socket
sudo podman run -d --name labwarden-agent --restart always \\
  --read-only --tmpfs /tmp --cap-drop ALL --cap-add DAC_OVERRIDE \\
  --security-opt no-new-privileges --security-opt label=disable --cpu-shares 256 \\
  -v /run/podman/podman.sock:/var/run/docker.sock:ro \\
  -v labwarden-agent-db:/var/lib/labwarden \\
  -e LABWARDEN_URL=${url} -e LABWARDEN_TOKEN=${token} \\
  -e LABWARDEN_HOST=$(hostname) -e LABWARDEN_GROUP=homelab \\
  ${agentImage}`,
    compose: `services:
  # Read-only Docker API: the agent never holds the socket itself.
  docker-proxy:
    image: tecnativa/docker-socket-proxy:lts@sha256:411fc62cb99f22a1f50d65d8afee6d8c45de5924fa716d1897bcadb5b8bbe19f
    restart: unless-stopped
    environment: { CONTAINERS: "1", IMAGES: "1", INFO: "1", POST: "0" }
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  labwarden-agent:
    image: ${agentImage}
    restart: unless-stopped
    depends_on: [docker-proxy]
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    cap_add: [DAC_OVERRIDE]         # unpack container filesystems
    security_opt: [no-new-privileges:true]
    cpu_shares: 256                 # yields CPU to other containers when the host is busy
    # cpus: "1"                     # optional hard cap: scans take about twice as long
    environment:
      LABWARDEN_URL: ${url}
      LABWARDEN_TOKEN: ${token}
      LABWARDEN_HOST: <host-name>      # name shown in the dashboard
      LABWARDEN_GROUP: homelab
      # LABWARDEN_IP: 192.0.2.10       # optional: this host's address, shown in the dashboard
      LABWARDEN_INTERVAL: "21600"    # seconds between scans
      LABWARDEN_DOCKER_URL: tcp://docker-proxy:2375
    volumes:
      - labwarden-agent-db:/var/lib/labwarden
volumes:
  labwarden-agent-db: {}`,
  }
}
