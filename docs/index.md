---
layout: home

hero:
  text: Vulnerability tracking for your homelab
  tagline: Agents on your Linux machines and Docker hosts report their installed packages to one server, which matches them with Grype and shows the results in one dashboard.
  actions:
    - theme: brand
      text: Quick Start
      link: /getting-started/quick-start
    - theme: alt
      text: Setup Guides
      link: /setup/
    - theme: alt
      text: Security Architecture
      link: /security-architecture

features:
  - title: One vulnerability database
    details: Only the server holds the Grype database. It checks for updates daily and matches every stored package list again when a new one arrives.
  - title: Push-only agents
    details: Agents on Linux machines and Docker hosts enroll once and send package lists (SBOMs). The server never connects to your hosts.
  - title: Patch-first remediation
    details: Group fixable findings into concrete upgrades with copyable commands, separate unfixable findings by cause, filter by KEV and severity, triage with expiring rules and compare scans.
  - title: Package inventory and SBOM export
    details: Search installed packages across all hosts, including those with no known vulnerabilities, and download the SBOM of any target.
  - title: Image updates and OS end of life
    details: See which running images have a newer build or version, and which operating systems are at or near end of life.
  - title: Alerts, API and metrics
    details: Receive webhook alerts and digests, query data with read-only API tokens and scrape Prometheus metrics.
---

<div class="lw-screenshot">
  <img
    class="lw-only-light"
    src="./images/overview-light.png"
    alt="LabWarden Patch workspace in light mode showing grouped upgrades across hosts, critical severity heat cells, CISA KEV markers, and copyable upgrade commands"
  />
  <img
    class="lw-only-dark"
    src="./images/overview-dark.png"
    alt="LabWarden Patch workspace in dark mode showing grouped upgrades across hosts, critical severity heat cells, CISA KEV markers, and copyable upgrade commands"
  />
</div>
