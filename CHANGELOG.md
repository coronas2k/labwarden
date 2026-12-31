# Changelog

## [0.8.0](https://github.com/coronas2k/labwarden/compare/v0.7.3...v0.8.0) (2026-12-31)


### Features

* advise only versions a host can install ([#169](https://github.com/coronas2k/labwarden/issues/169)) ([71284b3](https://github.com/coronas2k/labwarden/commit/71284b3c28a84337bfce2802c8ef2fae11308066))
* manage notification channels in Settings ([#177](https://github.com/coronas2k/labwarden/issues/177)) ([68121c1](https://github.com/coronas2k/labwarden/commit/68121c102b5173e68273c017a577c6c1702f59b6))
* scan Podman containers, rootless ones included ([#182](https://github.com/coronas2k/labwarden/issues/182)) ([f5012b0](https://github.com/coronas2k/labwarden/commit/f5012b076ba01c55a5b1f673dce643fd374da63e))
* show history per host and group, and scope Patch counts to the group ([#179](https://github.com/coronas2k/labwarden/issues/179)) ([e62b8ba](https://github.com/coronas2k/labwarden/commit/e62b8ba512702ff359c053a2b5013ae6bba05bf1))
* show what a newer image really fixes ([#178](https://github.com/coronas2k/labwarden/issues/178)) ([f4eb8bb](https://github.com/coronas2k/labwarden/commit/f4eb8bb3fe36ec51662b433ffda0424b0a2f499d))
* sign in through an OpenID Connect provider ([#181](https://github.com/coronas2k/labwarden/issues/181)) ([554dfe7](https://github.com/coronas2k/labwarden/commit/554dfe74d851aba8ac3acc471329c8fd3d325ef1))
* store notification channels with encrypted webhook URLs ([#175](https://github.com/coronas2k/labwarden/issues/175)) ([6b2bc42](https://github.com/coronas2k/labwarden/commit/6b2bc42f669ae7c9f4c8f122fe69bf0565719045))


### Bug Fixes

* **agent:** don't hang when a scan of a user's image ends at once ([#192](https://github.com/coronas2k/labwarden/issues/192)) ([09a0a49](https://github.com/coronas2k/labwarden/commit/09a0a499b390fd17da47f0498c35d8d13806288d))
* **agent:** end the run when it is stopped ([#193](https://github.com/coronas2k/labwarden/issues/193)) ([3d9fad2](https://github.com/coronas2k/labwarden/commit/3d9fad24615d5a4edb76d2f1f570954ff59c9b18))
* clear up removed registry images, unclear labels and small-screen layouts ([#196](https://github.com/coronas2k/labwarden/issues/196)) ([bdd0e4d](https://github.com/coronas2k/labwarden/commit/bdd0e4d98935a7b9d3bf77b2f200f940dbda6a39))
* deliver notifications to each channel independently ([#174](https://github.com/coronas2k/labwarden/issues/174)) ([e7d318c](https://github.com/coronas2k/labwarden/commit/e7d318ce4efc6276692ef83c9e6215f0f78ab9b9))
* **deps:** update Grype to 0.124.0 and Syft to 1.58.0 ([#173](https://github.com/coronas2k/labwarden/issues/173)) ([33cd8c1](https://github.com/coronas2k/labwarden/commit/33cd8c1a442f321c4680857bf34e7f9a20479bee))
* do not call an older image newer ([#165](https://github.com/coronas2k/labwarden/issues/165)) ([7a21dfc](https://github.com/coronas2k/labwarden/commit/7a21dfc3dd4f69b4928e5c635c6be8180fe749c2))
* ignore package files that are not installed ([#161](https://github.com/coronas2k/labwarden/issues/161)) ([0ea1a3d](https://github.com/coronas2k/labwarden/commit/0ea1a3d15b54f98665215f7b6ad7a8e4e28b63b1))
* install Alpine security updates in the images ([#171](https://github.com/coronas2k/labwarden/issues/171)) ([c5f4031](https://github.com/coronas2k/labwarden/commit/c5f4031a6608060c64c6ab44259d203d686cd431))
* judge offered versions by their source package ([#170](https://github.com/coronas2k/labwarden/issues/170)) ([319d28a](https://github.com/coronas2k/labwarden/commit/319d28a62f9ed6fe4636143997f2183201a21aa3))
* keep retrying finding alerts for a day while a receiver is down ([#176](https://github.com/coronas2k/labwarden/issues/176)) ([42df747](https://github.com/coronas2k/labwarden/commit/42df7470e2885a017b82653157277b06b6770839))
* keep the age of findings when an image is missing for a while ([#197](https://github.com/coronas2k/labwarden/issues/197)) ([047cac5](https://github.com/coronas2k/labwarden/commit/047cac5515859243165861c83cd190f9d140b6e5))
* keep the end date and the line breaks people enter ([#194](https://github.com/coronas2k/labwarden/issues/194)) ([0a94ba3](https://github.com/coronas2k/labwarden/commit/0a94ba304d3c6d6b35ac18b4b5fdaffb3e4da1a4))
* let an agent enroll on a host left over from registry scans ([#199](https://github.com/coronas2k/labwarden/issues/199)) ([28f4042](https://github.com/coronas2k/labwarden/commit/28f40426c32e3c8d41c778ce0743ce267f4bdbc0))
* offer the rebuilt image when a container is pinned by digest ([#168](https://github.com/coronas2k/labwarden/issues/168)) ([15cf76a](https://github.com/coronas2k/labwarden/commit/15cf76a71b529c93175bde522e98315b50dcc433))
* say "not checked" and "no fix scheduled" ([#162](https://github.com/coronas2k/labwarden/issues/162)) ([2dc04a0](https://github.com/coronas2k/labwarden/commit/2dc04a0bb743c4d8d676094a4537da07caf45d12))
* send owned files to the package that owns them ([#163](https://github.com/coronas2k/labwarden/issues/163)) ([4a050fd](https://github.com/coronas2k/labwarden/commit/4a050fd15c2a66d085976f5e7ca2f4774e930bad))
* show both images when two running ones share a tag ([#202](https://github.com/coronas2k/labwarden/issues/202)) ([541ffe7](https://github.com/coronas2k/labwarden/commit/541ffe762131bd1762d3294623815148a0a896bd))
* show the Docker host's own system ([#166](https://github.com/coronas2k/labwarden/issues/166)) ([929c0c4](https://github.com/coronas2k/labwarden/commit/929c0c4eaea772715a16c44f3c1c57a617f57f26))
* skip uploads that are no longer current ([#198](https://github.com/coronas2k/labwarden/issues/198)) ([b41a4f1](https://github.com/coronas2k/labwarden/commit/b41a4f1ea55ba4ca353c32f225668f9318bb6d31))
* tighten the sandbox of the Linux agent's systemd service ([#180](https://github.com/coronas2k/labwarden/issues/180)) ([8f688d9](https://github.com/coronas2k/labwarden/commit/8f688d9d56778ab458df8b74755beaa17f8d0c4c))


### Performance

* **agent:** don't catalog a container image again until it changes ([#191](https://github.com/coronas2k/labwarden/issues/191)) ([fc5bd53](https://github.com/coronas2k/labwarden/commit/fc5bd538fce579f43983702a2662720db7c7eae5))

## [0.7.3](https://github.com/coronas2k/labwarden/compare/v0.7.2...v0.7.3) (2026-12-25)


### Bug Fixes

* **deps:** bump docker-socket-proxy in the agent Compose snippet ([#115](https://github.com/coronas2k/labwarden/issues/115)) ([16b30c9](https://github.com/coronas2k/labwarden/commit/16b30c952cd5620dfa653361e88eb699b49bf41c))
* **deps:** bump the base-images group across 2 directories with 3 updates ([#138](https://github.com/coronas2k/labwarden/issues/138)) ([1b8da63](https://github.com/coronas2k/labwarden/commit/1b8da6363fc6a14830ba300524f4d1ceb110a3d2))
* **deps:** bump the go-modules group across 1 directory with 4 updates ([#137](https://github.com/coronas2k/labwarden/issues/137)) ([4f477a7](https://github.com/coronas2k/labwarden/commit/4f477a7a8713bd6384d1eb90f9693698e6c888d4))


### Performance

* build the Patch page without re-parsing versions ([#153](https://github.com/coronas2k/labwarden/issues/153)) ([ef17c29](https://github.com/coronas2k/labwarden/commit/ef17c2901608146708cde2e648604a594804d8ed))
* load each page's data in parallel ([#156](https://github.com/coronas2k/labwarden/issues/156)) ([7d970c3](https://github.com/coronas2k/labwarden/commit/7d970c336d0f8ab22541fb15317a88b1bf574d2b))
* load the Hosts and Images pages faster ([#155](https://github.com/coronas2k/labwarden/issues/155)) ([f52db21](https://github.com/coronas2k/labwarden/commit/f52db214b6dde9aa0fba175c7318447e79c53930))
* load the vulnerability list several times faster ([#154](https://github.com/coronas2k/labwarden/issues/154)) ([a82291f](https://github.com/coronas2k/labwarden/commit/a82291f490cba701a6d88b03c2290910949bd925))
* open vulnerability details without building the Patch page ([#157](https://github.com/coronas2k/labwarden/issues/157)) ([5b7f6c1](https://github.com/coronas2k/labwarden/commit/5b7f6c1ab29097597243022ee33598c73072de27))
* skip matching when the SBOM and vulnerability database are unchanged ([#151](https://github.com/coronas2k/labwarden/issues/151)) ([adf0c29](https://github.com/coronas2k/labwarden/commit/adf0c29d0be946aee918954db97a2cca1121e511))
* speed up image/vuln queries, isolate web chunks, and trim dead code ([#158](https://github.com/coronas2k/labwarden/issues/158)) ([0c22656](https://github.com/coronas2k/labwarden/commit/0c22656b58290aceb457b4f149838b312d642293))
* **store:** speed up packages, rollup, and metrics queries ([#159](https://github.com/coronas2k/labwarden/issues/159)) ([172137e](https://github.com/coronas2k/labwarden/commit/172137e0cf9443d70c976cbac9e628bdcace4b41))

## [0.7.2](https://github.com/coronas2k/labwarden/compare/v0.7.1...v0.7.2) (2026-12-25)


### Bug Fixes

* never serve a partial Patch page after an interrupted database read ([#147](https://github.com/coronas2k/labwarden/issues/147)) ([e19bade](https://github.com/coronas2k/labwarden/commit/e19badea2cbe0f2fa52a71e47a4a16e9aa3d4b33))
* stop the Patch page stalling on packages with thousands of findings ([#146](https://github.com/coronas2k/labwarden/issues/146)) ([8f93b5c](https://github.com/coronas2k/labwarden/commit/8f93b5c7ad798ef48213aa16ddbab82712102335))

## [0.7.1](https://github.com/coronas2k/labwarden/compare/v0.7.0...v0.7.1) (2026-12-25)


### Performance

* move patch aggregation, findings facets, and pagination server-side ([#141](https://github.com/coronas2k/labwarden/issues/141)) ([af7fadd](https://github.com/coronas2k/labwarden/commit/af7fadde1126dd911102b3a4601b9da6ba9f1b5a))

## [0.7.0](https://github.com/coronas2k/labwarden/compare/v0.6.0...v0.7.0) (2026-12-24)


### Features

* share package storage, limit scan history and add online backups ([32b92b9](https://github.com/coronas2k/labwarden/commit/32b92b9bc6373c55992ea608d3d81228cb1cecaa))
* **web:** replace dashboard with remediation-focused console ([820d540](https://github.com/coronas2k/labwarden/commit/820d540395472667cbec5732e00f3251c065fd44))


### Bug Fixes

* **server:** validate LABWARDEN_QUEUE_MAX and integer env settings ([51ca2ee](https://github.com/coronas2k/labwarden/commit/51ca2ee8a79da9af45a1035c339bccc5125c9ac2))
* **sqlite:** harden DSN configuration, auth write contention, input bounds and shutdown checkpointing ([2fc6112](https://github.com/coronas2k/labwarden/commit/2fc6112f08bb471cfa8428253d6ddabf9126e417))


### Performance

* **store,api,jobs:** read-only snapshots, query optimizations, streaming CSV export, and River batching ([562abc1](https://github.com/coronas2k/labwarden/commit/562abc15b04148052e07cd6d4f384ec51e4cbb78))
* **store:** decouple stats_daily refresh, add migration 14 indexes, and make triage/run-end atomic ([080f6b7](https://github.com/coronas2k/labwarden/commit/080f6b733d295f63fc1ee2cd2c0ae1535d5954f5))

## [0.6.0](https://github.com/coronas2k/labwarden/compare/v0.5.0...v0.6.0) (2026-12-16)


### Features

* add bearer-protected Prometheus /metrics endpoint ([38a9b86](https://github.com/coronas2k/labwarden/commit/38a9b86a2e3f906ba2d499228625018af7314640))
* add bearer-protected Prometheus /metrics endpoint ([280334b](https://github.com/coronas2k/labwarden/commit/280334b32ac33034f217dcb51f59d39904c3864b)), closes [#85](https://github.com/coronas2k/labwarden/issues/85)
* add fleet-wide package inventory search from stored SBOMs ([ec8dabd](https://github.com/coronas2k/labwarden/commit/ec8dabd393933d084822d10ef49e8a3d4891b893))
* add fleet-wide package inventory search from stored SBOMs ([7411b61](https://github.com/coronas2k/labwarden/commit/7411b619122829c7d03c249965d4e2f4cecba85f)), closes [#84](https://github.com/coronas2k/labwarden/issues/84)
* add OS and container base-image end-of-life (EOL) tracking ([63e6fd6](https://github.com/coronas2k/labwarden/commit/63e6fd605e552bab51488b10781db6322db81b81))
* add OS and container base-image end-of-life (EOL) tracking ([be1d56d](https://github.com/coronas2k/labwarden/commit/be1d56d0cba6d3a4d860caf433df3448d80d80b6)), closes [#86](https://github.com/coronas2k/labwarden/issues/86)
* add scoped read-only API tokens (vxr_) ([d61c710](https://github.com/coronas2k/labwarden/commit/d61c710311ac34e38c3b28f1c35a3bc7f1b3ea6e))
* add scoped read-only API tokens (vxr_) ([d5190e9](https://github.com/coronas2k/labwarden/commit/d5190e9085ee727a6b0582b9c282f461bcb3273f)), closes [#85](https://github.com/coronas2k/labwarden/issues/85)
* add streaming Syft JSON SBOM export per target ([3d018da](https://github.com/coronas2k/labwarden/commit/3d018dab9882e6942cd530ba741c05702c0bc8df))
* add streaming Syft JSON SBOM export per target ([dd019b1](https://github.com/coronas2k/labwarden/commit/dd019b1de0aeaea93092ee99b22dd4ba304f266d)), closes [#84](https://github.com/coronas2k/labwarden/issues/84)


### Bug Fixes

* abort HTTP transfer when SBOM streaming fails ([1018002](https://github.com/coronas2k/labwarden/commit/10180025004380d45c79fb464507450340b44ad3))
* guard rematch against superseded SBOMs and test corrupt export stream ([dd13c16](https://github.com/coronas2k/labwarden/commit/dd13c1673ff6eda049f1aedc36c8350d4e4f5ca3))
* handle Grype distro aliases, SLES cycles, digest fallback and EOL badges ([a55f879](https://github.com/coronas2k/labwarden/commit/a55f879d003928c3c81b6d45dc67aff9aa1bcf5f))
* preserve dotted EOL cycles, propagate GetHost errors, avoid redundant Summary EOL work ([f582808](https://github.com/coronas2k/labwarden/commit/f5828088e5c10e39d870a6767433307a62767706))
* preserve UTC calendar day in shortDate and reject invalid calendar dates ([dde67b8](https://github.com/coronas2k/labwarden/commit/dde67b87411fd0747ebbe178ac8b660628b4dbe9))
* preserve UTC calendar day in shortDate and reject rolled-over triage dates ([8cda534](https://github.com/coronas2k/labwarden/commit/8cda534b7caad4c742d586c3948abc583ed385aa))
* preserve valid package indexes, prioritize exact matches and clear version drafts ([23c9618](https://github.com/coronas2k/labwarden/commit/23c9618216e534e5d34de1fea1966de9058658ec))
* propagate api token lookup errors and bound usage writes strictly by time ([8d79f04](https://github.com/coronas2k/labwarden/commit/8d79f0460bd6abe71afc7d39d61878118e83770b))
* read metrics in one snapshot and enforce Bearer lockout rules ([f08aa1e](https://github.com/coronas2k/labwarden/commit/f08aa1e1c7e264d09a336926cade66164ce4c46c))
* scope inventory drill-down by version, skip identical re-index, clear pending drafts ([185b803](https://github.com/coronas2k/labwarden/commit/185b8032aa4d0b2c80dcc418806a1c294cc08a8c))

## [0.5.0](https://github.com/amanahlab/Labwarden/compare/v0.4.0...v0.5.0) (2026-12-12)


### Features

* add alert coalescing, scoping filters, digests and operational alerts ([ecf634e](https://github.com/amanahlab/Labwarden/commit/ecf634ecde85fde0c5a221e0a55a1aed154e235d))
* add alert coalescing, scoping filters, digests and operational alerts ([235e36f](https://github.com/amanahlab/Labwarden/commit/235e36f2ffd1990ab13bf6184b8e7a7de10a0e49)), closes [#80](https://github.com/amanahlab/Labwarden/issues/80)
* add expiring, scoped and bulk triage with exceptions view ([c12105d](https://github.com/amanahlab/Labwarden/commit/c12105dba02d2344bea45b9a64cc2a31bcd6d521))
* add expiring, scoped and bulk triage with exceptions view ([fb8e4bf](https://github.com/amanahlab/Labwarden/commit/fb8e4bfabfd8ea9b44c40764aec9f4181cad393d)), closes [#83](https://github.com/amanahlab/Labwarden/issues/83)
* add remediation-first by-package vulnerability view ([8eb4c09](https://github.com/amanahlab/Labwarden/commit/8eb4c093ad4401f559c4c8c433168ab84bbd0cc9))
* add remediation-first by-package vulnerability view ([521847e](https://github.com/amanahlab/Labwarden/commit/521847e51456bf6709ce544c38c2a2861841d953)), closes [#82](https://github.com/amanahlab/Labwarden/issues/82)
* add scan diff view and first-seen/package filters ([4241860](https://github.com/amanahlab/Labwarden/commit/4241860e523ff13719053330fa20932a5304bbb0))
* add scan diff view and first-seen/package filters ([a324f52](https://github.com/amanahlab/Labwarden/commit/a324f525008729207ae9ce9121d389c0e27a3830)), closes [#81](https://github.com/amanahlab/Labwarden/issues/81)
* link running container images to vulnerability findings ([686baef](https://github.com/amanahlab/Labwarden/commit/686baef5f1beeffcf92c7738d4c04f7a28672069))
* link running container images to vulnerability findings ([ec01408](https://github.com/amanahlab/Labwarden/commit/ec014086361836f7f9e845fc0f5fc1f9d0532891)), closes [#79](https://github.com/amanahlab/Labwarden/issues/79)
* mark hosts that run an outdated agent ([dc9aa29](https://github.com/amanahlab/Labwarden/commit/dc9aa29fb07e87d12f1c4da806a91b7fb604229f))
* mark hosts that run an outdated agent ([d05f610](https://github.com/amanahlab/Labwarden/commit/d05f610fd71657b6b85f503c05c7cf6863ed675b))
* show the update command for an installed Linux agent in Settings ([38c33f9](https://github.com/amanahlab/Labwarden/commit/38c33f95de042180812f032eacc35e741a2f483e))
* **store:** add phase 1 schema migrations for image links, triage rules and alerts ([335d45d](https://github.com/amanahlab/Labwarden/commit/335d45dc5aa02914175426be1d7421a52f5d2a2e))
* **store:** add phase 1 schema migrations for image links, triage rules and alerts ([66308c6](https://github.com/amanahlab/Labwarden/commit/66308c6d5896f7e3720363e01d442bb127729a6d))


### Bug Fixes

* **deps:** bump golang image to 1.27.5 and fix shellcheck SC2115 ([d6a0a0b](https://github.com/amanahlab/Labwarden/commit/d6a0a0b3b3d13d708b9816bd182efdf90ddb7254))
* **deps:** bump golang image to 1.27.5 and guard rm -rf in agent-selftest ([485e4dd](https://github.com/amanahlab/Labwarden/commit/485e4dd162bb7194c25018f68be38ec1044edb0d))
* **deps:** bump the base-images group across 1 directory with 2 updates ([77d5aed](https://github.com/amanahlab/Labwarden/commit/77d5aed3c44abfb699cef925f4778d31fa06080c))
* **deps:** bump the base-images group across 2 directories with 1 update ([98bf77e](https://github.com/amanahlab/Labwarden/commit/98bf77e2371848bc513164588a28cd4dec30e3be))
* **deps:** bump the base-images group across 2 directories with 1 update ([e99771e](https://github.com/amanahlab/Labwarden/commit/e99771e91b01ca6eee6efccde74b6bb311479889))
* **deps:** bump the go-modules group across 1 directory with 2 updates ([44f97c9](https://github.com/amanahlab/Labwarden/commit/44f97c997c66529065dd2465af94df513c07cea8))
* **deps:** bump the go-modules group across 1 directory with 2 updates ([05c853f](https://github.com/amanahlab/Labwarden/commit/05c853fcf2e1db557539d42ee9b7fc653c184dd3))
* **deps:** bump the go-modules group across 1 directory with 2 updates ([c950422](https://github.com/amanahlab/Labwarden/commit/c9504228972ac09f39a22aa46a921b2ddf5b079c))
* **deps:** bump the web group across 1 directory with 10 updates ([46c4aa8](https://github.com/amanahlab/Labwarden/commit/46c4aa80436193c8200381a273ce1eafc360dc4f))
* **deps:** bump the web group across 1 directory with 10 updates ([11c283f](https://github.com/amanahlab/Labwarden/commit/11c283fd250bd51b8d1541610f6e754be6bcd21b))
* **deps:** bump the web group across 1 directory with 5 updates ([a886c8d](https://github.com/amanahlab/Labwarden/commit/a886c8d25023109e4af952ee2186e893164876f7))
* **deps:** pin tecnativa/docker-socket-proxy to lts everywhere ([5558200](https://github.com/amanahlab/Labwarden/commit/5558200456d0adb9873356f830a4469ea78ee674))
* **deps:** pin the socket proxy to its lts image everywhere ([2d419a3](https://github.com/amanahlab/Labwarden/commit/2d419a381ec0f38468707db9018a65b6eee2ed69))
* explain a login whose session cookie the browser dropped ([688a9aa](https://github.com/amanahlab/Labwarden/commit/688a9aa97ad2b4f6011e9eb5bb4da400b68d2aba))
* explain a login whose session cookie the browser dropped ([21ff3c5](https://github.com/amanahlab/Labwarden/commit/21ff3c529e68b25efca525e7bf50e48d3b5a990b)), closes [#11](https://github.com/amanahlab/Labwarden/issues/11)
* keep an installed agent's settings when install.sh runs again ([29f4696](https://github.com/amanahlab/Labwarden/commit/29f46969b2321725d28e8f4d9d3d7892262e044a))
* keep an installed agent's settings when install.sh runs again ([fe966e0](https://github.com/amanahlab/Labwarden/commit/fe966e045e9e7e1c8c77da9365a1eb201591ca35))
* keep central scan targets and enrolled hosts from sharing a name ([3e7cf04](https://github.com/amanahlab/Labwarden/commit/3e7cf044abaf7e9703a0b0667a8032871f2abce9))
* keep central scan targets and enrolled hosts from sharing a name ([0e3941a](https://github.com/amanahlab/Labwarden/commit/0e3941aba159d97db8c10b75825dd43cd3435156)), closes [#9](https://github.com/amanahlab/Labwarden/issues/9)
* let a valid agent credential through while its address is locked out ([397449a](https://github.com/amanahlab/Labwarden/commit/397449ae081a319b6536f3ba1a1d28df81bf35e6))
* let a valid agent credential through while its address is locked out ([af53660](https://github.com/amanahlab/Labwarden/commit/af53660449585f5edf8a27f2c2a68fd9f2312bae)), closes [#8](https://github.com/amanahlab/Labwarden/issues/8)
* log a malformed X-Forwarded-For hop from a trusted proxy ([60cfe51](https://github.com/amanahlab/Labwarden/commit/60cfe51d5a1101f16773bf5d2e1104467671fcd7)), closes [#13](https://github.com/amanahlab/Labwarden/issues/13)
* name the Reset credential button as the dashboard shows it ([9ec56ec](https://github.com/amanahlab/Labwarden/commit/9ec56ecd62c82a2888beb3c0e05735ec3a297372)), closes [#18](https://github.com/amanahlab/Labwarden/issues/18)
* probe the configured listen address in the healthcheck ([52303b5](https://github.com/amanahlab/Labwarden/commit/52303b5d49ec74d5137241bd9a85ea9b59f2a0a0))
* probe the configured listen address in the healthcheck ([39d32ee](https://github.com/amanahlab/Labwarden/commit/39d32ee4a58f7ee83bac1c85a6fb49a58a48138a)), closes [#10](https://github.com/amanahlab/Labwarden/issues/10)
* report a failed container export instead of scanning an empty tree ([34ba666](https://github.com/amanahlab/Labwarden/commit/34ba6660d869e0b69185a9350d31250f33c44782))
* report a failed container export instead of scanning an empty tree ([d451f0c](https://github.com/amanahlab/Labwarden/commit/d451f0c0b059cccc4dacddff0454ea0d37edab6f)), closes [#66](https://github.com/amanahlab/Labwarden/issues/66)
* tell Docker agent users to drop the token placeholder when updating ([4df45d2](https://github.com/amanahlab/Labwarden/commit/4df45d217a6a547b0e560908e526f4daf1299f6e))


### Performance

* read the Grype DB's build date from its metadata instead of hashing it ([961b922](https://github.com/amanahlab/Labwarden/commit/961b9225cb1d2cc83f43afacd01a021064ca478e))
* read the Grype DB's build date from its metadata instead of hashing it ([78933ab](https://github.com/amanahlab/Labwarden/commit/78933ab7eb8a97ea541dbdb9e91c8f74e4f3c3a8))

## [0.4.0](https://github.com/amanahlab/Labwarden/compare/v0.3.0...v0.4.0) (2026-11-26)


### Features

* **agent:** report the LabWarden release version ([712744b](https://github.com/amanahlab/Labwarden/commit/712744b6cdcdacf3b85084a69ef68ebb71687cc9))
