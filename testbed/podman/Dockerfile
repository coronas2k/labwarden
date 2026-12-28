# Testbed Podman host: root and one user each run an end-of-life Alpine, on
# engines of their own. Installs the agent with the dashboard's own install.sh.
# Needs privileged: containers in a container. NEVER reuse outside the testbed.
FROM quay.io/podman/stable:v6.2.1@sha256:0fd7ee6e169230c00b7e10ef26f3dd074c0a91c8e71667128e4bcae29296c870
RUN dnf -y -q install --setopt=install_weak_deps=False cronie jq util-linux >/dev/null && dnf -q clean all \
 && useradd -m -u 1500 alice \
 && printf 'alice:20000:10000\n' | tee /etc/subuid >/etc/subgid
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
