## [0.73.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.73.0...v0.73.1) (2026-12-30)

### Bug Fixes

* **images:** raise grpc-gateway to v2.29.0 in the OpenTofu 1.12 image ([0128385](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0128385fe3f5251ff428ceecc3e6aca6f65ababe))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.6.1 | yes |
| `hegemony-transport-support` | 0.73.1 | yes, for the new `hegemony-step-sdk` version |
| `hegemony-steps-general` | 0.69.1 |  |
| `hegemony-steps-probe` | 0.73.0 |  |
| `hegemony-steps-netcli` | 0.73.0 |  |
| `hegemony-steps-evidence` | 0.73.0 |  |
| `hegemony-steps-container` | 0.73.0 |  |
| `hegemony-steps-flow` | 0.73.0 |  |
| `hegemony-steps-shell` | 0.73.0 |  |
| `hegemony-steps-monitor` | 0.73.0 |  |
| `hegemony-steps-ansible` | 0.73.0 |  |
| `hegemony-steps-tf` | 0.73.1 | yes |
| `hegemony-steps-http` | 0.73.0 |  |
| `hegemony-steps-secret` | 0.69.1 |  |
| `hegemony-steps-inventory` | 0.69.1 |  |
| `hegemony-steps-netbox` | 0.73.0 |  |
| `hegemony-steps-jira` | 0.73.0 |  |
| `hegemony-steps-servicenow` | 0.73.0 |  |
| `hegemony-steps-glpi` | 0.73.0 |  |
| `hegemony-steps-git` | 0.73.0 |  |
| `hegemony-steps-netconf` | 0.73.0 |  |
| `hegemony-steps-gnmi` | 0.73.0 |  |
| `hegemony-steps-napalm` | 0.69.1 |  |
| `hegemony-probe-net` | 0.69.1 |  |
| `hegemony-transport-netmiko` | 0.73.1 | yes, for the new `hegemony-step-sdk` and `hegemony-transport-support` versions |
| `hegemony-transport-scrapli` | 0.73.1 | yes, for the new `hegemony-step-sdk` and `hegemony-transport-support` versions |
| `hegemony-transport-asyncssh` | 0.73.1 | yes, for the new `hegemony-step-sdk` and `hegemony-transport-support` versions |
| `hegemony-transport-napalm` | 0.73.1 | yes, for the new `hegemony-step-sdk` and `hegemony-transport-netmiko` versions |

## [0.73.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.72.0...v0.73.0) (2026-12-19)

### Features

* **steps:** group step settings and say what an empty box means ([13cae1e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/13cae1ef5fc3edf5336ea807dbde4e6f6c6103fb))

### Bug Fixes

* **deps:** lock grpcio 1.85.5 for CVE-2026-149818 ([faee2de](https://github.com/hegemony-sh/hegemony-step-plugins/commit/faee2dee0f7a11132017b041e0c099418b54144c))
* **steps:** name the empty failure list, not the only way a wait fails ([b311583](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b3115838e1d6190b3d26f6d31ceb6d6fd3557a98))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.6.0 |  |
| `hegemony-transport-support` | 0.72.0 |  |
| `hegemony-steps-general` | 0.69.1 |  |
| `hegemony-steps-probe` | 0.73.0 | yes |
| `hegemony-steps-netcli` | 0.73.0 | yes |
| `hegemony-steps-evidence` | 0.73.0 | yes |
| `hegemony-steps-container` | 0.73.0 | yes |
| `hegemony-steps-flow` | 0.73.0 | yes |
| `hegemony-steps-shell` | 0.73.0 | yes |
| `hegemony-steps-monitor` | 0.73.0 | yes |
| `hegemony-steps-ansible` | 0.73.0 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-tf` | 0.73.0 | yes |
| `hegemony-steps-http` | 0.73.0 | yes |
| `hegemony-steps-secret` | 0.69.1 |  |
| `hegemony-steps-inventory` | 0.69.1 |  |
| `hegemony-steps-netbox` | 0.73.0 | yes |
| `hegemony-steps-jira` | 0.73.0 | yes |
| `hegemony-steps-servicenow` | 0.73.0 | yes |
| `hegemony-steps-glpi` | 0.73.0 | yes |
| `hegemony-steps-git` | 0.73.0 | yes |
| `hegemony-steps-netconf` | 0.73.0 | yes |
| `hegemony-steps-gnmi` | 0.73.0 | yes |
| `hegemony-steps-napalm` | 0.69.1 |  |
| `hegemony-probe-net` | 0.69.1 |  |
| `hegemony-transport-netmiko` | 0.72.0 |  |
| `hegemony-transport-scrapli` | 0.72.0 |  |
| `hegemony-transport-asyncssh` | 0.72.0 |  |
| `hegemony-transport-napalm` | 0.72.0 |  |

## [0.72.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.71.0...v0.72.0) (2026-12-17)

### Features

* **gnmi:** add a per-device port and confirmed commits ([eef4f99](https://github.com/hegemony-sh/hegemony-step-plugins/commit/eef4f9925d86ed877e7638bcf70c1e42064f912a))
* **gnmi:** add the gnmi steps: get and set ([76dfab1](https://github.com/hegemony-sh/hegemony-step-plugins/commit/76dfab18b42aee32a5452ca4e0416fd5ecb9bbdb))

### Bug Fixes

* **container:** keep proxy settings for a loopback registry's token service ([346a9a9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/346a9a905901d7ef6bc6628d1f302a969ea83b97))
* **container:** read image IDs from a loopback registry over plain HTTP ([b545265](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b545265e929b459b034133ca746f96e72d60ad0d))
* **container:** try HTTPS first on a loopback registry, then plain HTTP ([f81b020](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f81b02053fa2979b64a11bc298ef8056f5b46c0a))
* **gnmi:** address the review findings on paths, values and sessions ([1b673ad](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1b673ada84b73624284851cacae2779ccbe6a43f))
* **gnmi:** require grpcio 1.76 and protobuf 6.33.5 at least ([9a62033](https://github.com/hegemony-sh/hegemony-step-plugins/commit/9a620332cdfc454059aead4f451bcc9a7d64955f))
* **http:** refuse NAT64 and 6to4 forms of blocked IPv4 addresses ([97799fb](https://github.com/hegemony-sh/hegemony-step-plugins/commit/97799fb6ba1cc0a51a486a2f9335dc6e416dd2c4))
* **images:** build OpenTofu with Go 1.26.12/1.27.5 and golang.org/x/net v0.64.0 ([3fe7829](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3fe78293d404a4a4274e6f74a1453ac0b347bd5d))
* **images:** raise golang.org/x/crypto and x/text for x/net v0.64.0 ([ab29a51](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ab29a51a7f77852c8441c3585814b311925b525d))
* **images:** raise golang.org/x/mod to v0.42.0 for x/text v0.44.0 ([f43fe74](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f43fe74acc4d013a3b190846871ab583b5a59bd0))
* **netcli:** fail a command that Nokia SR Linux refuses ([2ce5c65](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2ce5c650406667b468e13255196d9354cc079f8a))
* **scrapli:** ask for a terminal size, so SR Linux shows its prompt ([149bb2f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/149bb2fd9f7492c5f3b0c7180307f3c5cdeb63ff))
* **scrapli:** send each command and its Enter in one write ([3758964](https://github.com/hegemony-sh/hegemony-step-plugins/commit/375896456c081b42fc752eacf9732a91c6d407f9))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.6.0 |  |
| `hegemony-transport-support` | 0.72.0 | yes |
| `hegemony-steps-general` | 0.69.1 |  |
| `hegemony-steps-probe` | 0.69.1 |  |
| `hegemony-steps-netcli` | 0.69.1 |  |
| `hegemony-steps-evidence` | 0.69.1 |  |
| `hegemony-steps-container` | 0.72.0 | yes |
| `hegemony-steps-flow` | 0.69.1 |  |
| `hegemony-steps-shell` | 0.71.0 |  |
| `hegemony-steps-monitor` | 0.69.1 |  |
| `hegemony-steps-ansible` | 0.72.0 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-tf` | 0.72.0 | yes |
| `hegemony-steps-http` | 0.72.0 | yes |
| `hegemony-steps-secret` | 0.69.1 |  |
| `hegemony-steps-inventory` | 0.69.1 |  |
| `hegemony-steps-netbox` | 0.72.0 | yes, for the new `hegemony-steps-http` version |
| `hegemony-steps-jira` | 0.72.0 | yes, for the new `hegemony-steps-http` version |
| `hegemony-steps-servicenow` | 0.72.0 | yes, for the new `hegemony-steps-http` version |
| `hegemony-steps-glpi` | 0.72.0 | yes, for the new `hegemony-steps-http` version |
| `hegemony-steps-git` | 0.72.0 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-netconf` | 0.69.1 |  |
| `hegemony-steps-gnmi` | 0.72.0 | yes |
| `hegemony-steps-napalm` | 0.69.1 |  |
| `hegemony-probe-net` | 0.69.1 |  |
| `hegemony-transport-netmiko` | 0.72.0 | yes |
| `hegemony-transport-scrapli` | 0.72.0 | yes |
| `hegemony-transport-asyncssh` | 0.72.0 | yes, for the new `hegemony-transport-support` version |
| `hegemony-transport-napalm` | 0.72.0 | yes, for the new `hegemony-transport-netmiko` version |

## [0.71.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.70.0...v0.71.0) (2026-12-16)

### Features

* **shell:** download files to Windows hosts in shell.file_download ([37cb7e4](https://github.com/hegemony-sh/hegemony-step-plugins/commit/37cb7e40b4c7bbb2b6469cf74ea1399236b262c5))

### Bug Fixes

* **shell:** refuse Windows device names in shell.file_download ([0b61114](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0b6111467cf5469667d1882126fcf52fbb06a303))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.6.0 |  |
| `hegemony-transport-support` | 0.69.1 |  |
| `hegemony-steps-general` | 0.69.1 |  |
| `hegemony-steps-probe` | 0.69.1 |  |
| `hegemony-steps-netcli` | 0.69.1 |  |
| `hegemony-steps-evidence` | 0.69.1 |  |
| `hegemony-steps-container` | 0.69.1 |  |
| `hegemony-steps-flow` | 0.69.1 |  |
| `hegemony-steps-shell` | 0.71.0 | yes |
| `hegemony-steps-monitor` | 0.69.1 |  |
| `hegemony-steps-ansible` | 0.69.1 |  |
| `hegemony-steps-tf` | 0.69.1 |  |
| `hegemony-steps-http` | 0.69.1 |  |
| `hegemony-steps-secret` | 0.69.1 |  |
| `hegemony-steps-inventory` | 0.69.1 |  |
| `hegemony-steps-netbox` | 0.69.1 |  |
| `hegemony-steps-jira` | 0.69.1 |  |
| `hegemony-steps-servicenow` | 0.69.1 |  |
| `hegemony-steps-glpi` | 0.70.0 |  |
| `hegemony-steps-git` | 0.69.1 |  |
| `hegemony-steps-netconf` | 0.69.1 |  |
| `hegemony-steps-napalm` | 0.69.1 |  |
| `hegemony-probe-net` | 0.69.1 |  |
| `hegemony-transport-netmiko` | 0.69.1 |  |
| `hegemony-transport-scrapli` | 0.69.1 |  |
| `hegemony-transport-asyncssh` | 0.69.1 |  |
| `hegemony-transport-napalm` | 0.69.1 |  |

## [0.70.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.69.1...v0.70.0) (2026-12-16)

### Features

* **steps-glpi:** add GLPI change steps and approval provider ([07dc43d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/07dc43d5a1056eb8cc4a9a2a4c8663427dbe8db9))

### Bug Fixes

* **shell:** say default takes no values on Windows in the Commands hint ([952021c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/952021c1a250c8ba3984b953fd9eb35857de883b))
* **steps-glpi:** check an update's answer before scrubbing its change-id key ([5a078de](https://github.com/hegemony-sh/hegemony-step-plugins/commit/5a078de12f4ea95083e6b5afd6477d3d51246996))
* **steps-glpi:** drop the session when the entity cannot be made active ([44a385d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/44a385dc218728e9dc0c7a44d6d7ff657ab95b55))
* **steps-glpi:** read every approval request page and keep ids and passwords intact ([0d643af](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0d643af9a3c83244af5206eaf660d8b33c58730e))
* **steps-glpi:** refuse a paged list whose row count changes while it is read ([aa78c8a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/aa78c8a81ab9c46382f0c9ac782daf50e7a66c88))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.6.0 |  |
| `hegemony-transport-support` | 0.69.1 |  |
| `hegemony-steps-general` | 0.69.1 |  |
| `hegemony-steps-probe` | 0.69.1 |  |
| `hegemony-steps-netcli` | 0.69.1 |  |
| `hegemony-steps-evidence` | 0.69.1 |  |
| `hegemony-steps-container` | 0.69.1 |  |
| `hegemony-steps-flow` | 0.69.1 |  |
| `hegemony-steps-shell` | 0.70.0 | yes |
| `hegemony-steps-monitor` | 0.69.1 |  |
| `hegemony-steps-ansible` | 0.69.1 |  |
| `hegemony-steps-tf` | 0.69.1 |  |
| `hegemony-steps-http` | 0.69.1 |  |
| `hegemony-steps-secret` | 0.69.1 |  |
| `hegemony-steps-inventory` | 0.69.1 |  |
| `hegemony-steps-netbox` | 0.69.1 |  |
| `hegemony-steps-jira` | 0.69.1 |  |
| `hegemony-steps-servicenow` | 0.69.1 |  |
| `hegemony-steps-glpi` | 0.70.0 | yes |
| `hegemony-steps-git` | 0.69.1 |  |
| `hegemony-steps-netconf` | 0.69.1 |  |
| `hegemony-steps-napalm` | 0.69.1 |  |
| `hegemony-probe-net` | 0.69.1 |  |
| `hegemony-transport-netmiko` | 0.69.1 |  |
| `hegemony-transport-scrapli` | 0.69.1 |  |
| `hegemony-transport-asyncssh` | 0.69.1 |  |
| `hegemony-transport-napalm` | 0.69.1 |  |

## [0.69.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.69.0...v0.69.1) (2026-12-16)

### Bug Fixes

* **shell:** refuse cmd.exe lines with template values on Windows ([9fe8838](https://github.com/hegemony-sh/hegemony-step-plugins/commit/9fe8838cdd279cb5f6008f2f248734696041d8e0))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.6.0 | yes |
| `hegemony-transport-support` | 0.69.1 | yes |
| `hegemony-steps-general` | 0.69.1 | yes |
| `hegemony-steps-probe` | 0.69.1 | yes |
| `hegemony-steps-netcli` | 0.69.1 | yes |
| `hegemony-steps-evidence` | 0.69.1 | yes |
| `hegemony-steps-container` | 0.69.1 | yes |
| `hegemony-steps-flow` | 0.69.1 | yes |
| `hegemony-steps-shell` | 0.69.1 | yes |
| `hegemony-steps-monitor` | 0.69.1 | yes |
| `hegemony-steps-ansible` | 0.69.1 | yes |
| `hegemony-steps-tf` | 0.69.1 | yes |
| `hegemony-steps-http` | 0.69.1 | yes |
| `hegemony-steps-secret` | 0.69.1 | yes |
| `hegemony-steps-inventory` | 0.69.1 | yes |
| `hegemony-steps-netbox` | 0.69.1 | yes |
| `hegemony-steps-jira` | 0.69.1 | yes |
| `hegemony-steps-servicenow` | 0.69.1 | yes |
| `hegemony-steps-git` | 0.69.1 | yes |
| `hegemony-steps-netconf` | 0.69.1 | yes |
| `hegemony-steps-napalm` | 0.69.1 | yes |
| `hegemony-probe-net` | 0.69.1 | yes |
| `hegemony-transport-netmiko` | 0.69.1 | yes |
| `hegemony-transport-scrapli` | 0.69.1 | yes |
| `hegemony-transport-asyncssh` | 0.69.1 | yes |
| `hegemony-transport-napalm` | 0.69.1 | yes |

## [0.69.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.68.0...v0.69.0) (2026-12-15)

### Features

* **shell:** run shell steps on Windows hosts reached over WinRM ([c2f3e95](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c2f3e95051fc78559dc12b73567aae3178a6963d))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.5.1 | yes |
| `hegemony-transport-support` | 0.69.0 | yes |
| `hegemony-steps-general` | 0.66.0 |  |
| `hegemony-steps-probe` | 0.66.0 |  |
| `hegemony-steps-netcli` | 0.66.0 |  |
| `hegemony-steps-evidence` | 0.66.0 |  |
| `hegemony-steps-container` | 0.68.0 |  |
| `hegemony-steps-flow` | 0.66.0 |  |
| `hegemony-steps-shell` | 0.69.0 | yes |
| `hegemony-steps-monitor` | 0.66.0 |  |
| `hegemony-steps-ansible` | 0.68.0 |  |
| `hegemony-steps-tf` | 0.68.0 |  |
| `hegemony-steps-http` | 0.66.0 |  |
| `hegemony-steps-secret` | 0.66.0 |  |
| `hegemony-steps-inventory` | 0.66.0 |  |
| `hegemony-steps-netbox` | 0.66.0 |  |
| `hegemony-steps-jira` | 0.66.0 |  |
| `hegemony-steps-servicenow` | 0.66.0 |  |
| `hegemony-steps-git` | 0.68.0 |  |
| `hegemony-steps-netconf` | 0.66.0 |  |
| `hegemony-steps-napalm` | 0.66.1 |  |
| `hegemony-probe-net` | 0.66.0 |  |
| `hegemony-transport-netmiko` | 0.69.0 | yes |
| `hegemony-transport-scrapli` | 0.69.0 | yes |
| `hegemony-transport-asyncssh` | 0.69.0 | yes |
| `hegemony-transport-napalm` | 0.69.0 | yes |

## [0.68.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.67.0...v0.68.0) (2026-12-14)

### Features

* **tf,container:** keep the JSON plan for checks before apply ([2608f4e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2608f4e634cb5ee9bd4c8c42d8becea4f9435100))

### Bug Fixes

* **container:** read a rendered read-only setting as a boolean ([b98e57c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b98e57cb4b575de226217d03420fc78e0cac68c6))
* **container:** skip staging only when the read-only mount exists ([cfb9717](https://github.com/hegemony-sh/hegemony-step-plugins/commit/cfb9717f4bb1a98d07e9056201218c04d204a085))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.5.0 |  |
| `hegemony-transport-support` | 0.66.0 |  |
| `hegemony-steps-general` | 0.66.0 |  |
| `hegemony-steps-probe` | 0.66.0 |  |
| `hegemony-steps-netcli` | 0.66.0 |  |
| `hegemony-steps-evidence` | 0.66.0 |  |
| `hegemony-steps-container` | 0.68.0 | yes |
| `hegemony-steps-flow` | 0.66.0 |  |
| `hegemony-steps-shell` | 0.66.0 |  |
| `hegemony-steps-monitor` | 0.66.0 |  |
| `hegemony-steps-ansible` | 0.68.0 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-tf` | 0.68.0 | yes |
| `hegemony-steps-http` | 0.66.0 |  |
| `hegemony-steps-secret` | 0.66.0 |  |
| `hegemony-steps-inventory` | 0.66.0 |  |
| `hegemony-steps-netbox` | 0.66.0 |  |
| `hegemony-steps-jira` | 0.66.0 |  |
| `hegemony-steps-servicenow` | 0.66.0 |  |
| `hegemony-steps-git` | 0.68.0 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-netconf` | 0.66.0 |  |
| `hegemony-steps-napalm` | 0.66.1 |  |
| `hegemony-probe-net` | 0.66.0 |  |
| `hegemony-transport-netmiko` | 0.66.0 |  |
| `hegemony-transport-scrapli` | 0.66.0 |  |
| `hegemony-transport-asyncssh` | 0.66.0 |  |
| `hegemony-transport-napalm` | 0.66.1 |  |

## [0.67.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.66.2...v0.67.0) (2026-12-14)

### Features

* **ansible:** galaxy servers, sudo with the login password, syntax check ([0e467e9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0e467e987a7df96cf1c18b6ccbe716ef9fab30f9))
* **tf:** templated state names, private Git modules and org CAs ([be1439c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/be1439c974ed158e1cf120ba1937cd65367ec134))

### Bug Fixes

* **tf,ansible:** address review of the Git logins, CAs and Galaxy tokens ([b4456d8](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b4456d82cb802d4ba9104056b1e57b0b8b1dc2ac))
* **tf:** drop the Git logins once init has fetched the modules ([2dc6c1b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2dc6c1b5ad0a0d741b12aa2809bd70de85014d05))
* **tf:** hold Git SSH keys until host keys come from the organization ([77fee7a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/77fee7aa50828d61e3079953a36043c4400ca42e))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.5.0 |  |
| `hegemony-transport-support` | 0.66.0 |  |
| `hegemony-steps-general` | 0.66.0 |  |
| `hegemony-steps-probe` | 0.66.0 |  |
| `hegemony-steps-netcli` | 0.66.0 |  |
| `hegemony-steps-evidence` | 0.66.0 |  |
| `hegemony-steps-container` | 0.67.0 | yes |
| `hegemony-steps-flow` | 0.66.0 |  |
| `hegemony-steps-shell` | 0.66.0 |  |
| `hegemony-steps-monitor` | 0.66.0 |  |
| `hegemony-steps-ansible` | 0.67.0 | yes |
| `hegemony-steps-tf` | 0.67.0 | yes |
| `hegemony-steps-http` | 0.66.0 |  |
| `hegemony-steps-secret` | 0.66.0 |  |
| `hegemony-steps-inventory` | 0.66.0 |  |
| `hegemony-steps-netbox` | 0.66.0 |  |
| `hegemony-steps-jira` | 0.66.0 |  |
| `hegemony-steps-servicenow` | 0.66.0 |  |
| `hegemony-steps-git` | 0.67.0 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-netconf` | 0.66.0 |  |
| `hegemony-steps-napalm` | 0.66.1 |  |
| `hegemony-probe-net` | 0.66.0 |  |
| `hegemony-transport-netmiko` | 0.66.0 |  |
| `hegemony-transport-scrapli` | 0.66.0 |  |
| `hegemony-transport-asyncssh` | 0.66.0 |  |
| `hegemony-transport-napalm` | 0.66.1 |  |

## [0.66.2](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.66.1...v0.66.2) (2026-12-13)

### Bug Fixes

* **container:** revoke source links even when cleanup is cancelled ([d113c2d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/d113c2d6c8297c8aa0653ac123bef50fe8179816))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.5.0 |  |
| `hegemony-transport-support` | 0.66.0 |  |
| `hegemony-steps-general` | 0.66.0 |  |
| `hegemony-steps-probe` | 0.66.0 |  |
| `hegemony-steps-netcli` | 0.66.0 |  |
| `hegemony-steps-evidence` | 0.66.0 |  |
| `hegemony-steps-container` | 0.66.2 | yes |
| `hegemony-steps-flow` | 0.66.0 |  |
| `hegemony-steps-shell` | 0.66.0 |  |
| `hegemony-steps-monitor` | 0.66.0 |  |
| `hegemony-steps-ansible` | 0.66.2 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-tf` | 0.66.2 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-http` | 0.66.0 |  |
| `hegemony-steps-secret` | 0.66.0 |  |
| `hegemony-steps-inventory` | 0.66.0 |  |
| `hegemony-steps-netbox` | 0.66.0 |  |
| `hegemony-steps-jira` | 0.66.0 |  |
| `hegemony-steps-servicenow` | 0.66.0 |  |
| `hegemony-steps-git` | 0.66.2 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-netconf` | 0.66.0 |  |
| `hegemony-steps-napalm` | 0.66.1 |  |
| `hegemony-probe-net` | 0.66.0 |  |
| `hegemony-transport-netmiko` | 0.66.0 |  |
| `hegemony-transport-scrapli` | 0.66.0 |  |
| `hegemony-transport-asyncssh` | 0.66.0 |  |
| `hegemony-transport-napalm` | 0.66.1 |  |

## [0.66.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.66.0...v0.66.1) (2026-12-13)

### Bug Fixes

* **napalm:** fail a refused EOS diff instead of reading it as no change ([bc0f186](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bc0f18610eed33f229b1f42098555a7cdc91506d))
* **napalm:** leave a change that goes pending just before the commit alone ([923ff03](https://github.com/hegemony-sh/hegemony-step-plugins/commit/923ff03d695bfdba38d86ca53c36d2b319538c7f))
* **napalm:** leave another pending confirmed change alone ([3e66d54](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3e66d54a2f45089bbe19c6244faa622b57171be4))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.5.0 |  |
| `hegemony-transport-support` | 0.66.0 |  |
| `hegemony-steps-general` | 0.66.0 |  |
| `hegemony-steps-probe` | 0.66.0 |  |
| `hegemony-steps-netcli` | 0.66.0 |  |
| `hegemony-steps-evidence` | 0.66.0 |  |
| `hegemony-steps-container` | 0.66.0 |  |
| `hegemony-steps-flow` | 0.66.0 |  |
| `hegemony-steps-shell` | 0.66.0 |  |
| `hegemony-steps-monitor` | 0.66.0 |  |
| `hegemony-steps-ansible` | 0.66.0 |  |
| `hegemony-steps-tf` | 0.66.0 |  |
| `hegemony-steps-http` | 0.66.0 |  |
| `hegemony-steps-secret` | 0.66.0 |  |
| `hegemony-steps-inventory` | 0.66.0 |  |
| `hegemony-steps-netbox` | 0.66.0 |  |
| `hegemony-steps-jira` | 0.66.0 |  |
| `hegemony-steps-servicenow` | 0.66.0 |  |
| `hegemony-steps-git` | 0.66.0 |  |
| `hegemony-steps-netconf` | 0.66.0 |  |
| `hegemony-steps-napalm` | 0.66.1 | yes |
| `hegemony-probe-net` | 0.66.0 |  |
| `hegemony-transport-netmiko` | 0.66.0 |  |
| `hegemony-transport-scrapli` | 0.66.0 |  |
| `hegemony-transport-asyncssh` | 0.66.0 |  |
| `hegemony-transport-napalm` | 0.66.1 | yes |

## [0.66.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.65.0...v0.66.0) (2026-12-13)

### Features

* **container:** take file-repository sources, by copy or by link ([2a5cdf2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2a5cdf20d0f4f7809e5cd8c2fd65c4df29d83fb8))
* **sdk:** read file-repository run sources, copied or linked ([81b94de](https://github.com/hegemony-sh/hegemony-step-plugins/commit/81b94de3a71fd43f2670b449566d6845f145e946))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.5.0 | yes |
| `hegemony-transport-support` | 0.66.0 | yes |
| `hegemony-steps-general` | 0.66.0 | yes |
| `hegemony-steps-probe` | 0.66.0 | yes |
| `hegemony-steps-netcli` | 0.66.0 | yes |
| `hegemony-steps-evidence` | 0.66.0 | yes |
| `hegemony-steps-container` | 0.66.0 | yes |
| `hegemony-steps-flow` | 0.66.0 | yes |
| `hegemony-steps-shell` | 0.66.0 | yes |
| `hegemony-steps-monitor` | 0.66.0 | yes |
| `hegemony-steps-ansible` | 0.66.0 | yes |
| `hegemony-steps-tf` | 0.66.0 | yes |
| `hegemony-steps-http` | 0.66.0 | yes |
| `hegemony-steps-secret` | 0.66.0 | yes |
| `hegemony-steps-inventory` | 0.66.0 | yes |
| `hegemony-steps-netbox` | 0.66.0 | yes |
| `hegemony-steps-jira` | 0.66.0 | yes |
| `hegemony-steps-servicenow` | 0.66.0 | yes |
| `hegemony-steps-git` | 0.66.0 | yes |
| `hegemony-steps-netconf` | 0.66.0 | yes |
| `hegemony-steps-napalm` | 0.66.0 | yes, for the new `hegemony-step-sdk` version |
| `hegemony-probe-net` | 0.66.0 | yes |
| `hegemony-transport-netmiko` | 0.66.0 | yes |
| `hegemony-transport-scrapli` | 0.66.0 | yes |
| `hegemony-transport-asyncssh` | 0.66.0 | yes |
| `hegemony-transport-napalm` | 0.66.0 | yes, for the new `hegemony-step-sdk` and `hegemony-transport-netmiko` versions |

## [0.65.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.64.0...v0.65.0) (2026-12-13)

### Features

* **sdk,napalm:** add NAPALM sessions, the napalm transport and napalm steps ([64d8126](https://github.com/hegemony-sh/hegemony-step-plugins/commit/64d81261455a3b2cc394ca3403fcc037920fa1c9))

### Bug Fixes

* **napalm:** address the CodeRabbit review of the napalm steps ([58cae10](https://github.com/hegemony-sh/hegemony-step-plugins/commit/58cae10d92e1ddeddfe880b65be0645bcfe2e07b))
* **napalm:** cancel a pending confirmed commit without NAPALM's rollback fallback ([0adf0a9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0adf0a97e1608f024b8fcf0d42bd4042ac249970))
* **napalm:** confirm on the device that a pending commit was cancelled ([1f3d4ef](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1f3d4ef441668a495db85b446bc688adc2b251b7))
* **napalm:** keep IOS candidates in the secured session and getters free of secrets ([f402ca8](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f402ca873ace783636d957de0dd53988df9b3141))
* **napalm:** keep IOS file prompt cleanup right through confirmed commits ([3e08ccf](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3e08ccf390db6f600dedccef4f0287b93f047f5a))
* **napalm:** keep IOS file prompt, check refused commands, hide escaped commands in timeouts ([81c5f79](https://github.com/hegemony-sh/hegemony-step-plugins/commit/81c5f799b9c0d18cdebbb5891a7866650611a1aa))
* **napalm:** keep the session's file prompt quiet out of IOS saves, cap the IOS timer ([06de74a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/06de74aba6103024f1250de587e392274c576995))
* **napalm:** mask a cleartext enable password and find NAPALM's templates ([71c5afa](https://github.com/hegemony-sh/hegemony-step-plugins/commit/71c5afae112351b53f92a6b804e42b7e0e8fcab7))
* **napalm:** recover a failed timed commit and count only changes that stay ([6e7aea9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6e7aea970be49bee72474ac4b41d0e4f64b96e02))
* **napalm:** report the cancellation when a cancelled driver call then fails ([c35315c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c35315ce2d429bc85d9b8421a8e81e0e9007973e))
* **napalm:** treat an IOS pending-commit state it cannot read as unknown ([a21f2b5](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a21f2b525fb9c404433fd6b1f1ab7f212b33d006))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.4.0 | yes |
| `hegemony-transport-support` | 0.65.0 | yes |
| `hegemony-steps-general` | 0.65.0 | yes |
| `hegemony-steps-probe` | 0.65.0 | yes |
| `hegemony-steps-netcli` | 0.65.0 | yes |
| `hegemony-steps-evidence` | 0.65.0 | yes |
| `hegemony-steps-container` | 0.65.0 | yes |
| `hegemony-steps-flow` | 0.65.0 | yes |
| `hegemony-steps-shell` | 0.65.0 | yes |
| `hegemony-steps-monitor` | 0.65.0 | yes |
| `hegemony-steps-ansible` | 0.65.0 | yes |
| `hegemony-steps-tf` | 0.65.0 | yes |
| `hegemony-steps-http` | 0.65.0 | yes |
| `hegemony-steps-secret` | 0.65.0 | yes |
| `hegemony-steps-inventory` | 0.65.0 | yes |
| `hegemony-steps-netbox` | 0.65.0 | yes |
| `hegemony-steps-jira` | 0.65.0 | yes, for the new `hegemony-step-sdk` and `hegemony-steps-http` versions |
| `hegemony-steps-servicenow` | 0.65.0 | yes, for the new `hegemony-step-sdk` and `hegemony-steps-http` versions |
| `hegemony-steps-git` | 0.65.0 | yes |
| `hegemony-steps-netconf` | 0.65.0 | yes |
| `hegemony-steps-napalm` | 0.65.0 | yes |
| `hegemony-probe-net` | 0.65.0 | yes |
| `hegemony-transport-netmiko` | 0.65.0 | yes |
| `hegemony-transport-scrapli` | 0.65.0 | yes |
| `hegemony-transport-asyncssh` | 0.65.0 | yes |
| `hegemony-transport-napalm` | 0.65.0 | yes |

## [0.64.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.63.0...v0.64.0) (2026-12-13)

### Features

* **container:** ask the flow editor for a Git sources picker ([43da35d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/43da35d1d56c609aebe9a84d2d2ec0c4141e1010))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.3.0 |  |
| `hegemony-transport-support` | 0.63.0 |  |
| `hegemony-steps-general` | 0.63.0 |  |
| `hegemony-steps-probe` | 0.63.0 |  |
| `hegemony-steps-netcli` | 0.63.0 |  |
| `hegemony-steps-evidence` | 0.63.0 |  |
| `hegemony-steps-container` | 0.64.0 | yes |
| `hegemony-steps-flow` | 0.63.0 |  |
| `hegemony-steps-shell` | 0.63.0 |  |
| `hegemony-steps-monitor` | 0.63.0 |  |
| `hegemony-steps-ansible` | 0.64.0 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-tf` | 0.64.0 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-http` | 0.63.0 |  |
| `hegemony-steps-secret` | 0.63.0 |  |
| `hegemony-steps-inventory` | 0.63.0 |  |
| `hegemony-steps-netbox` | 0.63.0 |  |
| `hegemony-steps-jira` | 0.63.0 |  |
| `hegemony-steps-servicenow` | 0.63.0 |  |
| `hegemony-steps-git` | 0.64.0 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-netconf` | 0.63.0 |  |
| `hegemony-probe-net` | 0.63.0 |  |
| `hegemony-transport-netmiko` | 0.63.0 |  |
| `hegemony-transport-scrapli` | 0.63.0 |  |
| `hegemony-transport-asyncssh` | 0.63.0 |  |

## [0.63.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.62.2...v0.63.0) (2026-12-13)

### Features

* **container:** mount Git sources in container, Ansible and tf steps ([4ed8e70](https://github.com/hegemony-sh/hegemony-step-plugins/commit/4ed8e70e49ea98bc4a8f630f8d3894b0dfde9619))
* **sdk:** read Git run sources the platform pins ([664cb67](https://github.com/hegemony-sh/hegemony-step-plugins/commit/664cb67ffc8efa1ca179ab50c5d294776a2852d6))

### Bug Fixes

* **container:** copy only each source's tree and match pinned paths ([d0898a0](https://github.com/hegemony-sh/hegemony-step-plugins/commit/d0898a0e054ed68ee96b98859ceda7a06e6b7c5f))
* **container:** keep Git sources off the step's own paths and links ([8207066](https://github.com/hegemony-sh/hegemony-step-plugins/commit/820706655b4a64bc3ebd1feb46ff36514c3fe095))
* **container:** keep sources off mounted folders and Dockerfile links in ([91c636c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/91c636c4514872ca2dc6fcd4e79c661c3c977d03))
* **container:** keep sources off the attached Docker socket ([1ee7305](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1ee73058e144accc9158dde944034f5c3ad9b34a))
* **container:** name the Git source in a build's log and evidence ([3a79d39](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3a79d39f9b7a5342c0abd69313c58216854abf89))
* **tests:** give the steps the Docker daemon the runner scripts used ([db20dd9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/db20dd99eab9cca4c00025e4ada98ca196a6cd29))
* **tests:** read the OpenTofu state through a root container ([93ed92c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/93ed92ca3715ea1f970889327fd15bf271a89193))
* **tests:** serve built runner images from a loopback registry ([9803b32](https://github.com/hegemony-sh/hegemony-step-plugins/commit/9803b329ff49d4c76f15d8453f75df14154043b6))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.3.0 | yes |
| `hegemony-transport-support` | 0.63.0 | yes |
| `hegemony-steps-general` | 0.63.0 | yes |
| `hegemony-steps-probe` | 0.63.0 | yes |
| `hegemony-steps-netcli` | 0.63.0 | yes |
| `hegemony-steps-evidence` | 0.63.0 | yes |
| `hegemony-steps-container` | 0.63.0 | yes |
| `hegemony-steps-flow` | 0.63.0 | yes |
| `hegemony-steps-shell` | 0.63.0 | yes |
| `hegemony-steps-monitor` | 0.63.0 | yes |
| `hegemony-steps-ansible` | 0.63.0 | yes |
| `hegemony-steps-tf` | 0.63.0 | yes |
| `hegemony-steps-http` | 0.63.0 | yes |
| `hegemony-steps-secret` | 0.63.0 | yes |
| `hegemony-steps-inventory` | 0.63.0 | yes |
| `hegemony-steps-netbox` | 0.63.0 | yes |
| `hegemony-steps-jira` | 0.63.0 | yes |
| `hegemony-steps-servicenow` | 0.63.0 | yes |
| `hegemony-steps-git` | 0.63.0 | yes |
| `hegemony-steps-netconf` | 0.63.0 | yes |
| `hegemony-probe-net` | 0.63.0 | yes |
| `hegemony-transport-netmiko` | 0.63.0 | yes |
| `hegemony-transport-scrapli` | 0.63.0 | yes |
| `hegemony-transport-asyncssh` | 0.63.0 | yes |

## [0.62.2](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.62.1...v0.62.2) (2026-12-13)

### Bug Fixes

* **images:** raise klauspost/compress to 1.20.2 in the OpenTofu runner ([b2e4e99](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b2e4e990d36a84a373be00181ac2fb72d6e905c5))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.2.1 |  |
| `hegemony-transport-support` | 0.61.1 |  |
| `hegemony-steps-general` | 0.60.0 |  |
| `hegemony-steps-probe` | 0.60.0 |  |
| `hegemony-steps-netcli` | 0.60.0 |  |
| `hegemony-steps-evidence` | 0.60.0 |  |
| `hegemony-steps-container` | 0.61.0 |  |
| `hegemony-steps-flow` | 0.60.0 |  |
| `hegemony-steps-shell` | 0.60.0 |  |
| `hegemony-steps-monitor` | 0.60.0 |  |
| `hegemony-steps-ansible` | 0.61.0 |  |
| `hegemony-steps-tf` | 0.62.2 | yes |
| `hegemony-steps-http` | 0.60.0 |  |
| `hegemony-steps-secret` | 0.60.0 |  |
| `hegemony-steps-inventory` | 0.60.0 |  |
| `hegemony-steps-netbox` | 0.60.0 |  |
| `hegemony-steps-jira` | 0.61.1 |  |
| `hegemony-steps-servicenow` | 0.62.1 |  |
| `hegemony-steps-git` | 0.61.0 |  |
| `hegemony-steps-netconf` | 0.60.0 |  |
| `hegemony-probe-net` | 0.60.0 |  |
| `hegemony-transport-netmiko` | 0.61.1 |  |
| `hegemony-transport-scrapli` | 0.61.1 |  |
| `hegemony-transport-asyncssh` | 0.61.1 |  |

## [0.62.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.62.0...v0.62.1) (2026-12-13)

### Bug Fixes

* **steps-servicenow:** name a shared change number and prefer the sys_id ([4698ec2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/4698ec20eb8bdcf0496332cfb7292de3edb61839))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.2.1 |  |
| `hegemony-transport-support` | 0.61.1 |  |
| `hegemony-steps-general` | 0.60.0 |  |
| `hegemony-steps-probe` | 0.60.0 |  |
| `hegemony-steps-netcli` | 0.60.0 |  |
| `hegemony-steps-evidence` | 0.60.0 |  |
| `hegemony-steps-container` | 0.61.0 |  |
| `hegemony-steps-flow` | 0.60.0 |  |
| `hegemony-steps-shell` | 0.60.0 |  |
| `hegemony-steps-monitor` | 0.60.0 |  |
| `hegemony-steps-ansible` | 0.61.0 |  |
| `hegemony-steps-tf` | 0.61.0 |  |
| `hegemony-steps-http` | 0.60.0 |  |
| `hegemony-steps-secret` | 0.60.0 |  |
| `hegemony-steps-inventory` | 0.60.0 |  |
| `hegemony-steps-netbox` | 0.60.0 |  |
| `hegemony-steps-jira` | 0.61.1 |  |
| `hegemony-steps-servicenow` | 0.62.1 | yes |
| `hegemony-steps-git` | 0.61.0 |  |
| `hegemony-steps-netconf` | 0.60.0 |  |
| `hegemony-probe-net` | 0.60.0 |  |
| `hegemony-transport-netmiko` | 0.61.1 |  |
| `hegemony-transport-scrapli` | 0.61.1 |  |
| `hegemony-transport-asyncssh` | 0.61.1 |  |

## [0.62.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.61.1...v0.62.0) (2026-12-12)

### Features

* **steps-servicenow:** add ServiceNow change steps and approval provider ([c666b11](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c666b119979cd2046cc3cf8ac1a6a76b17a26387))

### Bug Fixes

* **steps-servicenow:** bound wait reads and match patterns in full ([cad01e0](https://github.com/hegemony-sh/hegemony-step-plugins/commit/cad01e0c33722d1b3b314c418ebc1dbfa383bd4d))
* **steps-servicenow:** close gaps found in review ([ff4d7bb](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ff4d7bb03be9ab2d247f032579341998b4b64f78))
* **steps-servicenow:** let a fail list win over an until list in wait ([658ed89](https://github.com/hegemony-sh/hegemony-step-plugins/commit/658ed89905a5bd5ff8dd6b64884db81f576f2eba))
* **steps-servicenow:** prefer state values and guard state-verdict actors ([66ff116](https://github.com/hegemony-sh/hegemony-step-plugins/commit/66ff1161cac27655ee19f2e009854b81aa808dbc))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.2.1 |  |
| `hegemony-transport-support` | 0.61.1 |  |
| `hegemony-steps-general` | 0.60.0 |  |
| `hegemony-steps-probe` | 0.60.0 |  |
| `hegemony-steps-netcli` | 0.60.0 |  |
| `hegemony-steps-evidence` | 0.60.0 |  |
| `hegemony-steps-container` | 0.61.0 |  |
| `hegemony-steps-flow` | 0.60.0 |  |
| `hegemony-steps-shell` | 0.60.0 |  |
| `hegemony-steps-monitor` | 0.60.0 |  |
| `hegemony-steps-ansible` | 0.61.0 |  |
| `hegemony-steps-tf` | 0.61.0 |  |
| `hegemony-steps-http` | 0.60.0 |  |
| `hegemony-steps-secret` | 0.60.0 |  |
| `hegemony-steps-inventory` | 0.60.0 |  |
| `hegemony-steps-netbox` | 0.60.0 |  |
| `hegemony-steps-jira` | 0.61.1 |  |
| `hegemony-steps-servicenow` | 0.62.0 | yes |
| `hegemony-steps-git` | 0.61.0 |  |
| `hegemony-steps-netconf` | 0.60.0 |  |
| `hegemony-probe-net` | 0.60.0 |  |
| `hegemony-transport-netmiko` | 0.61.1 |  |
| `hegemony-transport-scrapli` | 0.61.1 |  |
| `hegemony-transport-asyncssh` | 0.61.1 |  |

## [0.61.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.61.0...v0.61.1) (2026-12-11)

### Bug Fixes

* **jira:** let a templated decision option pass the check at commit ([c48d04d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c48d04d37463bc718927c37e4879462090ebeb9b))
* **jira:** refuse a decision node whose statuses pick no option ([55cd83e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/55cd83e9e8b1609543424636f6c23d460be6ddf4))
* **sdk:** let validate_config see the node's kind and options ([bb89327](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bb89327c586891da62201042518e5a0e363f8e10))
* **transports:** accept any trusted jump-host key; close and report a refused SCP connection ([f402386](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f402386c4415aff2db1e0400b7573a024c52d666))
* **transports:** ask the host for a trusted key's type first ([69eebcb](https://github.com/hegemony-sh/hegemony-step-plugins/commit/69eebcb61288f8eb96faa95f6d2de6548989f805))
* **transports:** hold netmiko's SCP connection to the login's host keys and jump host ([2ab4537](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2ab45376a8f44d37f3afd984bcd0bb3605e5c3af))
* **transports:** keep every trusted host key of one type, as the login does ([38fd7ee](https://github.com/hegemony-sh/hegemony-step-plugins/commit/38fd7ee93e11dc21355ee4149f89316d40717cbc))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.2.1 | yes |
| `hegemony-transport-support` | 0.61.1 | yes |
| `hegemony-steps-general` | 0.60.0 |  |
| `hegemony-steps-probe` | 0.60.0 |  |
| `hegemony-steps-netcli` | 0.60.0 |  |
| `hegemony-steps-evidence` | 0.60.0 |  |
| `hegemony-steps-container` | 0.61.0 |  |
| `hegemony-steps-flow` | 0.60.0 |  |
| `hegemony-steps-shell` | 0.60.0 |  |
| `hegemony-steps-monitor` | 0.60.0 |  |
| `hegemony-steps-ansible` | 0.61.0 |  |
| `hegemony-steps-tf` | 0.61.0 |  |
| `hegemony-steps-http` | 0.60.0 |  |
| `hegemony-steps-secret` | 0.60.0 |  |
| `hegemony-steps-inventory` | 0.60.0 |  |
| `hegemony-steps-netbox` | 0.60.0 |  |
| `hegemony-steps-jira` | 0.61.1 | yes |
| `hegemony-steps-git` | 0.61.0 |  |
| `hegemony-steps-netconf` | 0.60.0 |  |
| `hegemony-probe-net` | 0.60.0 |  |
| `hegemony-transport-netmiko` | 0.61.1 | yes |
| `hegemony-transport-scrapli` | 0.61.1 | yes |
| `hegemony-transport-asyncssh` | 0.61.1 | yes |

## [0.61.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.60.0...v0.61.0) (2026-12-11)

### Features

* **ansible:** color Ansible's live output, store it as plain text ([cf5678c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/cf5678c996ab1d7614380c482fd85bb111b09b7d))

### Bug Fixes

* **container:** strip string controls and private CSI sequences whole ([d38ac0a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/d38ac0a09b47edf78dd2dc99e24dd9303d0817c0))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.2.0 |  |
| `hegemony-transport-support` | 0.60.0 |  |
| `hegemony-steps-general` | 0.60.0 |  |
| `hegemony-steps-probe` | 0.60.0 |  |
| `hegemony-steps-netcli` | 0.60.0 |  |
| `hegemony-steps-evidence` | 0.60.0 |  |
| `hegemony-steps-container` | 0.61.0 | yes |
| `hegemony-steps-flow` | 0.60.0 |  |
| `hegemony-steps-shell` | 0.60.0 |  |
| `hegemony-steps-monitor` | 0.60.0 |  |
| `hegemony-steps-ansible` | 0.61.0 | yes |
| `hegemony-steps-tf` | 0.61.0 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-http` | 0.60.0 |  |
| `hegemony-steps-secret` | 0.60.0 |  |
| `hegemony-steps-inventory` | 0.60.0 |  |
| `hegemony-steps-netbox` | 0.60.0 |  |
| `hegemony-steps-jira` | 0.60.0 |  |
| `hegemony-steps-git` | 0.61.0 | yes, for the new `hegemony-steps-container` version |
| `hegemony-steps-netconf` | 0.60.0 |  |
| `hegemony-probe-net` | 0.60.0 |  |
| `hegemony-transport-netmiko` | 0.60.0 |  |
| `hegemony-transport-scrapli` | 0.60.0 |  |
| `hegemony-transport-asyncssh` | 0.60.0 |  |

## [0.60.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.59.2...v0.60.0) (2026-12-11)

### Features

* **sdk,flow:** add approval providers and the approval watch step ([4eb040a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/4eb040a21637ef06021612b7f9a0f71956d869a2))
* **sdk:** let the approval watch report checks through run access ([2ba08f5](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2ba08f547b396469527627c4a404031018b3e011))
* **steps-jira:** add Jira issue steps and a Jira approval provider ([c503956](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c5039564d1c6d76ebf0d38462633f1e943614a47))

### Bug Fixes

* **sdk:** harden approval provider loading and check reports ([36dfc18](https://github.com/hegemony-sh/hegemony-step-plugins/commit/36dfc18454b408bbe543b275860e637d660de720))
* **steps-flow:** read the approval watch's settings from its parsed config ([996590d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/996590d156036eaf71ee5b6d5ec464ad235fa0eb))
* **steps-http:** retry a host name the resolver could not look up yet ([49c4139](https://github.com/hegemony-sh/hegemony-step-plugins/commit/49c41396f06a0392910acae2baab280f61812a9f))
* **steps-jira:** never reject a decision node; it takes only an option ([128c910](https://github.com/hegemony-sh/hegemony-step-plugins/commit/128c9102bf7b4befca2269e333358779bc76ab50))
* **steps-jira:** refuse keyless search hits and say when fields are too large ([08d824a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/08d824a49cc97378d548a383afaa0f9cb6ec13fb))
* **steps-jira:** refuse unclear search answers and cap failure evidence ([fbdb199](https://github.com/hegemony-sh/hegemony-step-plugins/commit/fbdb199788d3ad520c6da1c3c01262d3effb6bc7))
* **steps-jira:** search older changelog pages for who decided ([85567ba](https://github.com/hegemony-sh/hegemony-step-plugins/commit/85567babb34d2140dd1e2e4161f4f7230d73e156))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-step-sdk` | 1.2.0 | yes |
| `hegemony-transport-support` | 0.60.0 | yes |
| `hegemony-steps-general` | 0.60.0 | yes |
| `hegemony-steps-probe` | 0.60.0 | yes |
| `hegemony-steps-netcli` | 0.60.0 | yes |
| `hegemony-steps-evidence` | 0.60.0 | yes |
| `hegemony-steps-container` | 0.60.0 | yes |
| `hegemony-steps-flow` | 0.60.0 | yes |
| `hegemony-steps-shell` | 0.60.0 | yes |
| `hegemony-steps-monitor` | 0.60.0 | yes |
| `hegemony-steps-ansible` | 0.60.0 | yes |
| `hegemony-steps-tf` | 0.60.0 | yes |
| `hegemony-steps-http` | 0.60.0 | yes |
| `hegemony-steps-secret` | 0.60.0 | yes |
| `hegemony-steps-inventory` | 0.60.0 | yes |
| `hegemony-steps-netbox` | 0.60.0 | yes |
| `hegemony-steps-jira` | 0.60.0 | yes |
| `hegemony-steps-git` | 0.60.0 | yes |
| `hegemony-steps-netconf` | 0.60.0 | yes |
| `hegemony-probe-net` | 0.60.0 | yes |
| `hegemony-transport-netmiko` | 0.60.0 | yes |
| `hegemony-transport-scrapli` | 0.60.0 | yes |
| `hegemony-transport-asyncssh` | 0.60.0 | yes |

## [0.59.2](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.59.1...v0.59.2) (2026-12-03)

### Bug Fixes

* **container:** fall back to docker pull on a size no daemon sends ([f5d06e5](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f5d06e57c2e0e63abac0e01e4023c08c1724022c))
* **container:** measure pulls that open with the Pulling from banner ([9ff959c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/9ff959c9291b23acbbfec5f93b6f3f71d26648e3))
* **deps:** require asyncssh 2.24.2 for CVE-2026-138376 ([23dfbef](https://github.com/hegemony-sh/hegemony-step-plugins/commit/23dfbef37799bae7cf6838fd5aa59311919b2f72))
* **netconf:** keep inherited namespaces when deep data is compared or shown ([f43405c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f43405ca3d6bed9c5ff694644e90dde589028939))
* **netconf:** show and compare deeply nested data instead of failing ([2992b0d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2992b0dc48e2737ab7b26a74c30b1bf2ca0caf6c))
* **probe:** keep the socks_proxy value out of the scheme error ([f0f1e37](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f0f1e372d7253fcd28caf16a475450d58aca337a))

## [0.59.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.59.0...v0.59.1) (2026-11-29)

### Bug Fixes

* match release files against SHA256SUMS exactly ([ff33268](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ff33268dd1170b792f812b3ecbdb413e16e59d94))

## [0.59.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.58.0...v0.59.0) (2026-11-26)

### Features

* **sdk:** give steps a file's tags and attributes ([dc4bfb2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/dc4bfb289ecbfd4fbcb8817812ad747d824dd189))

## [0.58.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.57.2...v0.58.0) (2026-11-26)

### Features

* **netcli:** add netcli.wait_for ([c1a764c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c1a764c3d4a78e1f8b5763ca24d9acb4988b9dab))
* **shell:** add shell.wait_for ([3035528](https://github.com/hegemony-sh/hegemony-step-plugins/commit/303552884bf6516024045f262db842165d9e89b7))
* **transports:** keep one login across execute_commands calls ([53e2372](https://github.com/hegemony-sh/hegemony-step-plugins/commit/53e237287f09f4563a6aa8271647e8a68be01352))

### Bug Fixes

* **netcli,shell,transports:** address the second review of the wait_for steps ([fae276c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/fae276c974f45277b5de9c260e25607a252cc936))
* **netcli,shell:** output too long to search never meets the condition ([0a9202d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0a9202dbf5a6414b4fe58722647cf2ccfc85304e))
* **netcli,shell:** poll once on a short wait; never pass cut-off output ([dd7decf](https://github.com/hegemony-sh/hegemony-step-plugins/commit/dd7decffe664a1469fc9f16c11c9e6c75b650d63))
* **netcli,shell:** refuse an omitted pattern; keep device output out of errors ([b151e28](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b151e28ebc3e4d55019dd15c0933a481439f2796))

## [0.57.2](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.57.1...v0.57.2) (2026-11-26)

### Bug Fixes

* **transport-scrapli:** keep the transport read timeout at least the command timeout ([708ac77](https://github.com/hegemony-sh/hegemony-step-plugins/commit/708ac77ea577bf93f1c0c0996bb8271455f8718c))

## [0.57.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.57.0...v0.57.1) (2026-11-26)

### Bug Fixes

* **git:** accept a templated repository URL or branch when a flow is saved ([f484a59](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f484a59a46ce7bfec110eb92f8b58e01c017a662))
* **git:** refuse an unrendered repository URL before the step runs ([6f6d683](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6f6d6833720859785460b89476976a3feeb82e2f))

## [0.57.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.56.0...v0.57.0) (2026-11-24)

### Features

* **evidence:** expose extracted values in evidence.assert output ([a3e2856](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a3e2856d66019c258c38e3587a1c17f56f2a3547))

## [0.56.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.55.0...v0.56.0) (2026-11-24)

### ⚠ BREAKING CHANGES

* **sdk:** hegemony-step-sdk is now 1.0.0, not the release version,
and the plugin wheels require it as >=1.0,<2 instead of ==<release>. The
platform's floors, plugin pins and Dockerfiles that assume one shared
version must change before they pin this release.

### Features

* **sdk:** give the SDK its own version ([0e9d71b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0e9d71b6da4a75ab2d175dde9c997ce7f380acc2))
* **sdk:** let the internal transport interface change with a minor ([7af4a66](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7af4a661da671f54cd1e19188761f1eef706a907)), closes [#145](https://github.com/hegemony-sh/hegemony-step-plugins/issues/145)

### Bug Fixes

* **sdk:** catch more incompatible SDK changes in the version check ([f134dc9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f134dc92fc00e165f17f24910ed8545313aed7cc))

## [0.55.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.54.1...v0.55.0) (2026-11-24)

### Features

* **netconf:** confirm past the committing session's lock; live log ([66e11e4](https://github.com/hegemony-sh/hegemony-step-plugins/commit/66e11e4d68475ef1853bc603085f9aab97c7580a))

### Bug Fixes

* **netconf:** say which phase timed out when a session is slow to open ([2dd6e02](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2dd6e024ef4573ca6e4c999dc39801494ecf0c7b))

## [0.54.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.54.0...v0.54.1) (2026-11-24)

### Bug Fixes

* **netcli:** leave skipped commands out of the live log ([1be556f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1be556f71a060a686efb1ce165a160f9094aadc5))
* **netcli:** log each command in the live view, even with no output ([fb02a53](https://github.com/hegemony-sh/hegemony-step-plugins/commit/fb02a53c1fc76739acd0b39368c11a8484648aa0))

## [0.54.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.53.1...v0.54.0) (2026-11-24)

### Features

* **netconf:** add the netconf steps: get, edit_config, commit, cancel_commit, rpc ([427f799](https://github.com/hegemony-sh/hegemony-step-plugins/commit/427f799e067db819a94cdc6a8865976f3a3afc07))
* **sdk:** add open_netconf and the NetconfChannel protocol ([ef35907](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ef35907e48bae44819562330e136889204638a7e))

### Bug Fixes

* **netconf:** check for a pending commit only on a retry, and add to it ([8364c62](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8364c62a09c7d8f0df1e8db2443b46cdb2f826c0))
* **netconf:** compare what values mean, decode inherited namespaces, keep ids on any lost reply ([20927bc](https://github.com/hegemony-sh/hegemony-step-plugins/commit/20927bcdcf2863c231353538e2957374da193cf3))
* **netconf:** fail closed on prefixed values, unclear refusals and channel errors ([58aeb71](https://github.com/hegemony-sh/hegemony-step-plugins/commit/58aeb718d53229d23feca69b2aa08e6f8c05311d))
* **netconf:** keep a pending commit findable on retry, and confirm only what is pending ([6de829a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6de829af9b1375287d05cf5cb123652f89c2e226))
* **netconf:** keep inherited namespaces, save under the lock, match devices by id ([580f44f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/580f44f082cb6f264a53e7e7138d67e0fb9c4d92))
* **netconf:** read non-ASCII prefixes on the enclosing reply tags ([d34dfdb](https://github.com/hegemony-sh/hegemony-step-plugins/commit/d34dfdbc84eb139807ba8445cf773d83a93aa2c4))
* **netconf:** read only real namespace declarations, keep mixed whitespace ([bc0290f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bc0290ff3b3f328d0fddd4ee27480ccf954bcbd6))
* **netconf:** read only the reply's own <data> child ([ce921df](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ce921df865c09cd325e172431677eff2138fd9c0))
* **netconf:** recover a pending commit before locking running ([ef4858d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ef4858d1354900e1078d600c35f38228910e7deb))
* **netconf:** recover and save on retries, fail closed on more value shapes ([557f196](https://github.com/hegemony-sh/hegemony-step-plugins/commit/557f196596b7c87cea352516352452734729abe3))
* **netconf:** say why the device closed the session when the host knows ([718aea8](https://github.com/hegemony-sh/hegemony-step-plugins/commit/718aea848ca7dadc1fa88c9561a5803c3f74d11f))
* **netconf:** skip quoted '>' in tags, keep same-line whitespace ([a5d42fd](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a5d42fdd118169aeae58cdbfc0614651557eefac))
* **netconf:** stop using a session after a timeout, and reassemble replies in place ([bda013e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bda013ed293250669c483ff61e31b6740a0209c5))
* **netconf:** word the partial-diff note for any partial read, not only a filter ([55cd6bb](https://github.com/hegemony-sh/hegemony-step-plugins/commit/55cd6bb657b46510a6e374ef548856eb97502290))

## [0.53.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.53.0...v0.53.1) (2026-11-23)

### Bug Fixes

* **container:** refuse a cached copy when the ARM variant is unknown ([cf38321](https://github.com/hegemony-sh/hegemony-step-plugins/commit/cf383212ef7f13dc4036989b26c982a1605d8c80))
* **container:** refuse an image index with two entries for the platform ([a9147ad](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a9147ad2a4b105b1bcc52f221d6db63f454784bd))
* **container:** verify a cached base image against its upstream digest ([79628e2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/79628e21ed834decd4d7bcb91a513ef18246d06a)), closes [#137](https://github.com/hegemony-sh/hegemony-step-plugins/issues/137)

## [0.53.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.52.1...v0.53.0) (2026-11-23)

### Features

* **sdk:** named run access for plugins, and a central_only handler flag ([6d7c8c6](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6d7c8c6866e760ed1f0e7733d8a1659e5968c3f3))

### Bug Fixes

* **sdk:** raise PlatformRequestError on every host, not only the fallback ([73f68ca](https://github.com/hegemony-sh/hegemony-step-plugins/commit/73f68cacd0f38a4246645dc268cbabd77ee6ee5e))
* **sdk:** refuse a notification destination id that is not a UUID ([1822e4a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1822e4af13548af2f1c56441d3ddcdcc44e79913))
* **sdk:** report network errors of run_access fallbacks as PlatformRequestError ([0b6b3ca](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0b6b3ca6c9afd2b9f16cb3c7f676525d79179d9f))
* **sdk:** use the fallback on hosts that subclass HandlerServices ([0d3395f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0d3395f48456206a95058eb3ff3ab5e90fa6c80a))

## [0.52.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.52.0...v0.52.1) (2026-11-21)

### Bug Fixes

* **tf:** build OpenTofu 1.12 with Go 1.26.11 ([76c36ec](https://github.com/hegemony-sh/hegemony-step-plugins/commit/76c36ecb277b4b5957c642a3a3677b6792ab07b4))

## [0.52.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.51.0...v0.52.0) (2026-11-21)

### Features

* **ansible,tf:** let a step choose its ansible-core or OpenTofu series ([6c28424](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6c284242079f29d2f7abd05e7af9b768597cacd5))

### Bug Fixes

* **ansible,tf:** build the runner images on ansible-core 2.19.15 and OpenTofu 1.12.12 ([5370df0](https://github.com/hegemony-sh/hegemony-step-plugins/commit/5370df02045b3139f18bb1e299977f01f135f561))
* **ansible:** let a flow saved with an earlier default image name a series ([0bc12a2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0bc12a2992c3c168c82e1069de4ecb1c68c874f1))

## [0.51.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.50.0...v0.51.0) (2026-11-21)

### Features

* **ansible,tf:** report the tool version every run used ([dd3f7da](https://github.com/hegemony-sh/hegemony-step-plugins/commit/dd3f7da7e49b26ef06226db5fd0551a406a29c46))

### Bug Fixes

* **tf:** close three gaps in the tool version reporting and its release check ([31a539f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/31a539fd2c05ce990727f1d7f312ceec672e12ee))

## [0.50.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.49.0...v0.50.0) (2026-11-21)

### Features

* **evidence:** compare an extracted part of the content in evidence.assert ([52dbb45](https://github.com/hegemony-sh/hegemony-step-plugins/commit/52dbb451d5efbb144bf0da9e2f0f9d9f2a2abd87))
* **netcli:** allow netcli.execute's last command to end the session ([25da9bb](https://github.com/hegemony-sh/hegemony-step-plugins/commit/25da9bbb1ea78e881417aee59e1dceb3f8fe0c03))
* **probe:** add probe.wait_unreachable to wait for targets to go down ([efda758](https://github.com/hegemony-sh/hegemony-step-plugins/commit/efda75878093723c13880d3bffac5e84568f9d34))

### Bug Fixes

* **netcli:** allow a disconnect only where the whole output is read ([755a32d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/755a32dfb767dc3c31156fe6c44dbdc1cc1f343f))
* **netcli:** count a closed session only after the command went out ([e224433](https://github.com/hegemony-sh/hegemony-step-plugins/commit/e22443327cf894207a9770a963fc66edf34e04fb))
* **netcli:** count only a closed-session error as a disconnect ([f103352](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f10335286865dd02375e63089d4918f4e1c9a818))
* **netcli:** keep cancellations, device errors and read errors failures ([8c2c781](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8c2c781f3d0ef607e851cc8e3210f8777fa4c87a))
* **netcli:** keep the output when an answer meets a closed session ([6d6f1cf](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6d6f1cf484bf8c2d47d2bb906b1aa7475a6e95c7))
* **netcli:** report only a session the device closed from scrapli ([a52482c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a52482c5ed91b839cdf1ff4f508a01aa5c052a85))
* **probe:** blame the proxy for a stall after CONNECT succeeded ([a97efe6](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a97efe6840d893b1e4b9f8d1ccb5d781ccefc2e9))
* **probe:** count a target down only on real evidence ([f4ccf73](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f4ccf73de7509139f98c1d6319c9f730e55657c2))
* **probe:** never blame the target for a stalled SOCKS proxy ([5d620f4](https://github.com/hegemony-sh/hegemony-step-plugins/commit/5d620f4f17fa278211b4cf14b289715f459387a1))
* **probe:** report a target that never answers the proxy as a timeout ([253ac99](https://github.com/hegemony-sh/hegemony-step-plugins/commit/253ac9901fb72c4af8ca77c8680101384b52d76e))

## [0.49.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.48.0...v0.49.0) (2026-11-21)

### Features

* **git:** add git.commit, which commits a step's evidence to a Git repository ([b2f7b8e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b2f7b8e8a639a686035e6caaaf11732065cfdd7d))
* **probe:** add probe.snmp, a read-only SNMP get and walk step ([79e6f32](https://github.com/hegemony-sh/hegemony-step-plugins/commit/79e6f321cd3766f23ba1febea9c7522fc220793d))

### Bug Fixes

* **git,probe:** harden git.commit's environment and reports, keep SNMP Unicode text ([1058e23](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1058e2385e1b6b96d9a0e54b316eda66ce169009))

## [0.48.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.47.0...v0.48.0) (2026-11-19)

### Features

* **ansible,container:** declare the output fields for the variable picker ([0b0bcdf](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0b0bcdf3126b39c353739df085b994659491f494))
* **netbox,http,evidence:** declare the output fields for the variable picker ([3ba3efc](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3ba3efc6a26969fae22d7929b18db349ba5f386a))
* **netcli,shell,secret,inventory:** declare the output fields for the variable picker ([c48d9b6](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c48d9b60a0f049935fd0fe9d5ca2b1085b975fca))
* **probe:** declare the output fields for the variable picker ([f3604db](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f3604db498c688f871f76358169be58b19e40d64))
* **tf,flow,general:** declare the output fields for the variable picker ([6ed1e97](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6ed1e970c1d7431dbe07abc2e5438d7301fc15e1))

### Bug Fixes

* **netbox:** correct two output type hints and the allocate failure docs ([171df93](https://github.com/hegemony-sh/hegemony-step-plugins/commit/171df939f5fd73411732896bfe1369f49dc257b5))
* **tf:** describe cache_image as the setting, and check plan keys both ways ([0a79ac9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0a79ac99a3f17474207434f5493482303eb53698))

## [0.47.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.46.1...v0.47.0) (2026-11-19)

### Features

* **file-download:** declare the output fields for the variable picker ([7ce19ef](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7ce19ef01828145b1f689c49fcaaf03be31e983f))
* **sdk:** let a handler declare its output fields ([f9bc031](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f9bc031f68ff280a2b66f0f6b65a6265830e1c9e))

## [0.46.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.46.0...v0.46.1) (2026-11-18)

### Bug Fixes

* **container:** read the image ID on Docker 29 ([ea6adc4](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ea6adc41b185af271b5c1ac6062a7bb1d7e6df86))

## [0.46.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.45.0...v0.46.0) (2026-11-18)

### Features

* **file-download:** name the file by repository and path, and report it in the output ([bbaeaf0](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bbaeaf0ebb0026418c4b6a98e10643f0f0e8229b))

### Bug Fixes

* **file-download:** evidence falls back to the configured file reference ([3ba5487](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3ba5487ae96050bb5f2c1a1b6a8b4f0f84d8f958))
* **file-download:** one file for every target, and the reference in evidence ([7b01e3f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7b01e3f347ac584827e2367194d4b8e25c81c055))
* **sdk:** keep spaces in a file reference's path ([3c9f8c8](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3c9f8c88b14cbd43c3b52b90a1f01701b671c89c))

## [0.45.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.44.0...v0.45.0) (2026-11-18)

### Features

* **netcli:** answer the questions a command asks, as the step lists them ([da74718](https://github.com/hegemony-sh/hegemony-step-plugins/commit/da74718c225e7bfcc041aba1b0604fe7963e0660))
* **netcli:** edit a step's answers in the step form ([e026679](https://github.com/hegemony-sh/hegemony-step-plugins/commit/e0266790727393da107739a4657ed46232ca94d9))

### Bug Fixes

* **netcli:** keep a pending question from taking the next command ([f5fdd6d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f5fdd6d68f7299d9c91da0eeae9baee0a461f51d))
* **netcli:** keep a save's own answers beside the step's prompts ([8ce1dcf](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8ce1dcf84e798b617b5224e0eb219e1bec6648d7))

## [0.44.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.43.2...v0.44.0) (2026-11-18)

### ⚠ BREAKING CHANGES

* **sdk:** hegemony_step_sdk.ssh no longer exports configure_paramiko,
paramiko_algorithm_lists, asyncssh_algorithms, asyncssh_algorithm_lists,
asyncssh_security_options or validate_asyncssh_client_key. A deprecated
re-export is not possible without the SDK importing
hegemony-transport-support. Import them from hegemony_transport_support.ssh
(internal, no stability promise), or apply the SDK's algorithm_policy and
validate_ssh_public_key directly.

### Code Refactoring

* **sdk:** move SSH library glue into hegemony-transport-support ([d923cf2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/d923cf29f2a0486b5108ad1436d3be8c7049448b))

## [0.43.2](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.43.1...v0.43.2) (2026-11-18)

### Bug Fixes

* **transport-netmiko:** judge a copy's progress on complete lines only ([f4c9aeb](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f4c9aebedab13aea37407bb705b1d14ba5fc8e17))
* **transport-netmiko:** read a copy's outcome without the inputs it echoes ([7d601e5](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7d601e5096dbbd2165f617dfc626bd34a76b8375))
* **transport-netmiko:** strip a copy's file name only where it is echoed ([45db016](https://github.com/hegemony-sh/hegemony-step-plugins/commit/45db0169f7e03e04e36cc29ba08ac54dae829f18))
* **transport-scrapli:** judge a copy's progress on complete lines only ([39c08ab](https://github.com/hegemony-sh/hegemony-step-plugins/commit/39c08ab2a36249ec4b89a4e88ba66c540f76dbec))
* **transport-scrapli:** strip a copy's file name only where it is echoed ([417dc39](https://github.com/hegemony-sh/hegemony-step-plugins/commit/417dc392d8c3cd4858eba944a4b021a95044f758))

## [0.43.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.43.0...v0.43.1) (2026-11-17)

### Bug Fixes

* **container:** compare images by configuration digest only, and read it once ([70e4f66](https://github.com/hegemony-sh/hegemony-step-plugins/commit/70e4f66d02fefdc1631a53bffbbc40c9f421ba31))
* **container:** keep the image store question to the step's deadline ([d42fba9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/d42fba92073b35b09b99a6b45a84c8e6eb7d739a))
* **container:** let tf.apply match a locally built image by its daemon ID ([aa1ec07](https://github.com/hegemony-sh/hegemony-step-plugins/commit/aa1ec079112c8d25e3d7cea7cfc8db10c2faaf0a))
* **container:** never record a manifest digest as an image's configuration ID ([a4ec112](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a4ec11244cea62f2e953af3e1fbd79919b6b0f64))
* **container:** read a missing platform variant as the architecture's default ([372708c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/372708cecfc3ef69aa121431f9e6fdd948b1aec4))
* **container:** read the image ID the same way on the containerd image store ([f95d0d2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f95d0d2a0ad9b8fd44374c754f29e238355e1cdc))

## [0.43.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.42.4...v0.43.0) (2026-11-16)

### Features

* **transport-scrapli:** stage files over HTTP with the device's copy ([88c861d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/88c861d3c83d7f5db6de8856e5269d60574ed7a0))

### Bug Fixes

* **steps-evidence:** leave the platform's connection records out of a compare ([92519ee](https://github.com/hegemony-sh/hegemony-step-plugins/commit/92519ee6fa61687d17bcce08ae412cc4a00d9aba))
* **transport-scrapli:** keep the session open while a device is quiet ([ca2e003](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ca2e003cc128edbc73d2429fe5799ea046df37f6))
* **transport-scrapli:** read a copy's outcome without the inputs it echoes ([9b17e21](https://github.com/hegemony-sh/hegemony-step-plugins/commit/9b17e213e705186d02f5866ab4d9d30708aa71b5))

## [0.42.4](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.42.3...v0.42.4) (2026-11-16)

### Bug Fixes

* **container:** check a cached copy against its registry before it runs ([3ef71fa](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3ef71fa4ccd370224950715faad76a24c248db7c))
* **container:** check the cached copy the step runs, not its tag ([05ed11e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/05ed11e2df923feec92fca9580549d1110528afc))

## [0.42.3](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.42.2...v0.42.3) (2026-11-16)

### Bug Fixes

* **container:** run an image without a digest by the ID that was checked ([bcb84fe](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bcb84fec40047528f28e55ddbdc955cb23bf6b42))
* **tf:** apply only the image its plan ran, checked by image ID ([b52a6ac](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b52a6ac26094fff599f69173bea3e9cf3f6673f4))

## [0.42.2](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.42.1...v0.42.2) (2026-11-16)

### Bug Fixes

* **step-sdk:** report a device-to-client MAC mismatch beside an AEAD cipher ([0ea382f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0ea382f8d3b0ec691b840fe92234a964ca52c365))
* **transport-netmiko:** name both sides' algorithms when SSH negotiation fails ([7237f21](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7237f212669d16d36fb9d086ec4b7563e572649b))
* **transport-netmiko:** say to choose another transport when none can match ([a0d1471](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a0d1471356cfd1a16440427b766b3421657a0d8a))

## [0.42.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.42.0...v0.42.1) (2026-11-16)

### Bug Fixes

* **transport-scrapli:** cap scrapli below the scrapli 2 rewrite ([6c57ae8](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6c57ae8b3ce6917ebf1a977c0b87fd003298d33e))

## [0.42.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.41.1...v0.42.0) (2026-11-15)

### ⚠ BREAKING CHANGES

* **evidence:** the evidence.compare comparison_result artifact no
longer has a "match" field. Read "passed" instead; it has the same
value.

### Bug Fixes

* **release:** release a breaking change of any commit type ([f9ce608](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f9ce608fee0a205b4c3f65b377a8e99d4cc5925b))

### Code Refactoring

* **evidence:** drop the compare artifact's legacy match field ([a89b7ff](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a89b7ff0f5ab86c1cb1da0545b7f3392a24752db))

## [0.41.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.41.0...v0.41.1) (2026-11-15)

### Bug Fixes

* **deps:** require dnspython 2.9.2 for CVE-2026-128089 ([f349649](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f3496493c5680ebc43964a99726b2bbdd6fd5349))

## [0.41.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.40.0...v0.41.0) (2026-11-13)

### Features

* **shell:** add shell.file_download for Linux and Unix hosts ([ebbe3fc](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ebbe3fc86d848c848dabcee3ab13d16435475edd))

### Bug Fixes

* **shell:** confirm the downloaded file is in place and state the limits ([e49db2f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/e49db2fe861d8244ea3847e8d242b6a443a9f523))
* **shell:** make the staged download safe against other runs and odd names ([f28bfba](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f28bfba25ce7f2257b94cec243ca49aaaa691e86))

## [0.40.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.39.0...v0.40.0) (2026-11-13)

### Features

* **netcli:** file_download, a device downloads a file-repository file ([08ed62f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/08ed62f714d475249ec751339c21757637eafb4e))
* **sdk:** open_file_download, a download link to a file-repository file ([2dd9e90](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2dd9e9097e04e64c63efee794518e54b3d3113b1))

### Bug Fixes

* **netcli:** fail at once on an unknown copy command and correct output references ([2b97265](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2b9726569a1b06cf07bceb135e893fee708ab8a4))
* **netcli:** keep a downloaded file under its destination ([dc4506c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/dc4506c036a8d52007d74b6aba2ccae02745d35b))
* **netcli:** refuse a question mark in the destination; longer links in parallel ([0cd2a46](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0cd2a46ba1e9033227701e1e11ab3ed30cf5ae71))
* **netcli:** refuse a transfer destination that holds a control character ([f52817b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f52817b9b9798b0644ef6c78361621fd314847cd))

## [0.39.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.38.1...v0.39.0) (2026-11-10)

### Features

* **ssh:** allow legacy SSH per host from the inventory ([89d007e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/89d007ed85a756c4436beaa0d6f665fd90e5aae3))

### Bug Fixes

* **ssh:** keep the agreed algorithms when the host key cannot be classified ([50b013b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/50b013b4bd6e16e034f7de0832e82bb64b11954d))
* **ssh:** name the hop instead of matching its address ([50c6256](https://github.com/hegemony-sh/hegemony-step-plugins/commit/50c62567a8319c6e16f6d58fb578220aa78985d1))

## [0.38.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.38.0...v0.38.1) (2026-11-09)

### Bug Fixes

* **ssh:** offer every secure algorithm before any legacy one ([1375e15](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1375e15be51246403d920f38b85dccb7a7b66198))
* **ssh:** put secure non-default algorithms ahead of weak defaults too ([f71d5a7](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f71d5a753a258eacf99f4564ac48b89a952b1bed))

## [0.38.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.37.0...v0.38.0) (2026-11-09)

### Features

* **ssh:** publish what the legacy opt-in allows, and what it let through ([5f342a2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/5f342a27b38d701e19b1f75157d50d904e055454))

### Bug Fixes

* **ssh:** count a name as legacy only when the opt-in adds it ([50ee308](https://github.com/hegemony-sh/hegemony-step-plugins/commit/50ee308ac7675deb3c42b8c22e9b11a469f5a5ba))
* **ssh:** name the help marker x_help, like the other field extras ([c9b3a8d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c9b3a8d98b9eba4fee4d51b5aa0b0af61d971a67))

## [0.37.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.36.0...v0.37.0) (2026-11-08)

### Features

* **shell:** add the allow_legacy_ssh setting to shell.execute ([41ce8d2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/41ce8d285a20b78203a614a5990bc36c37a32bd2))

## [0.36.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.35.0...v0.36.0) (2026-11-08)

### Features

* **netmiko:** keep DH group exchange with a 2048-bit group minimum ([01c2851](https://github.com/hegemony-sh/hegemony-step-plugins/commit/01c2851e004537d1e50a4d43b4a1959f2e2cc19f))

## [0.35.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.34.1...v0.35.0) (2026-11-08)

### ⚠ BREAKING CHANGES

* **ssh:** Peers offering only DH group exchange require allow_legacy_ssh.
This opt-in can permit groups below 2048 bits; prefer a fixed safe exchange.

### Bug Fixes

* **ssh:** disable unbounded DH group exchange by default ([aee53fb](https://github.com/hegemony-sh/hegemony-step-plugins/commit/aee53fbd3f212d080c64f16c986288fbc4966a72))

## [0.34.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.34.0...v0.34.1) (2026-11-07)

### Bug Fixes

* **ssh:** derive algorithms from the library and name only weak ones ([05bd386](https://github.com/hegemony-sh/hegemony-step-plugins/commit/05bd3860110c2aa19b79e17a821136a3bff86659))
* **ssh:** enforce strength of discovered client identities ([102a819](https://github.com/hegemony-sh/hegemony-step-plugins/commit/102a819381e6e2419f89f6058a67cd47b314a72e))
* **ssh:** keep X.509 signatures out of AsyncSSH lists ([b46f4a5](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b46f4a55268261ea617ac607e32eea36d7b9e94c))

## [0.34.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.33.4...v0.34.0) (2026-11-06)

### ⚠ BREAKING CHANGES

* **transports:** Legacy-only peers require an explicit allow_legacy_ssh setting.
Algorithms removed by the installed SSH library remain unavailable.

### Bug Fixes

* **deps:** require paramiko 5.1.0 or later in the netmiko transport ([53fde24](https://github.com/hegemony-sh/hegemony-step-plugins/commit/53fde24b0ca6d77a09bd4975a5e6a0346ce69c96))
* **transports:** preserve secure SSH authentication and diagnostics ([824b7f2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/824b7f2e5dbf5f9985d6b43a037c4bfc9b6f518c))
* **transports:** secure SSH defaults with per-step legacy opt-in ([52408ee](https://github.com/hegemony-sh/hegemony-step-plugins/commit/52408eed5ce7b0c2a194389ca8b5e2e026637966))

## [0.33.4](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.33.3...v0.33.4) (2026-11-06)

### Bug Fixes

* **images:** raise golang.org/x/crypto and x/text with x/net v0.62.0 ([c7ebfbf](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c7ebfbf9fd3f42ef68553fc2b7789a07b6af315d))
* **images:** raise golang.org/x/net to v0.62.0 in the OpenTofu runner ([cdb556d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/cdb556de1297a381f04e901bfc1532e78902d4eb))

## [0.33.3](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.33.2...v0.33.3) (2026-11-06)

### Bug Fixes

* **container:** handle malformed Dockerfile stage indexes ([c266d49](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c266d497f461973e7f6a186bc5063e232e43e3be))
* **fuzz:** skip documents nested deeper than json.loads handles ([4b437a7](https://github.com/hegemony-sh/hegemony-step-plugins/commit/4b437a760c186f93c169c8b3fd35abf1d3662f9f))
* **http:** reject an over-long list index as a malformed path ([a774a3a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a774a3af28fdf6a78442929182dddb25ca462ecf))

## [0.33.2](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.33.1...v0.33.2) (2026-11-06)

### Bug Fixes

* **images:** raise go-jose in opentofu-runner so the release image publishes ([cbe3010](https://github.com/hegemony-sh/hegemony-step-plugins/commit/cbe3010bce5c7eb10b4f1c2cbf63f624465190c6))

## [0.33.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.33.0...v0.33.1) (2026-11-05)

### Bug Fixes

* **steps:** give evidence and probe steps an output later steps can read ([e0f5838](https://github.com/hegemony-sh/hegemony-step-plugins/commit/e0f58386630efc26b242c6c1394bdc1d73f934a9))
* **steps:** keep step outputs whole-line, collision-safe and bounded ([41b57b6](https://github.com/hegemony-sh/hegemony-step-plugins/commit/41b57b6a6e5e73b8087d8bbd6d2c1f9ed364f843))

## [0.33.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.32.5...v0.33.0) (2026-10-24)

### ⚠ BREAKING CHANGES

* **steps-cisco-iosxe:** hegemony-steps-cisco-iosxe is no longer built or
released, and the cisco.iosxe.upgrade.preflight, .stage, .install,
.verify and .cleanup step types no longer exist. They had not been tested
recently enough to ship. A flow that uses one of them fails validation on
a platform that runs this release; earlier releases keep the wheel.


### Features

* **steps-cisco-iosxe:** remove the IOS XE upgrade steps ([0a1c964](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0a1c964b8e985c87e9c2897173ea1270ed564301))

## [0.32.5](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.32.4...v0.32.5) (2026-10-24)

### Bug Fixes

* **deps:** move to dnspython 2.9.0 and filelock 4.2.4 for two advisories ([f3e2809](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f3e28092589ea38f21b7be547a1cf2d0282bb60e))
* **deps:** raise the asyncssh and dnspython floors past their advisories ([f998e29](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f998e29f95b64dbb31fc4bcffc65779c4c980ce3))

## [0.32.4](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.32.3...v0.32.4) (2026-10-24)

### Bug Fixes

* **deps:** move to netmiko 4.8.0 and paramiko 5.1.0 for CVE-2026-44405 ([19e1f4d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/19e1f4d569693e9acd529536acb9dd1889547ab1))
* **deps:** upgrade virtualenv to 21.14.13 for CVE-2026-113713 ([7bfef8b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7bfef8b4363dd6dc722b7d242ec02c343b467165))
* **release:** stop release comments from failing a published release ([056148a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/056148a94184d6c94cca579ff1137370bf1c544e))

## [0.32.3](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.32.2...v0.32.3) (2026-10-22)

### Bug Fixes

* **container:** keep the tool's exit status when a stop request reaches timeout ([8d9502c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8d9502c002e3456146fef7d01bb4fcc3e87a2050))

## [0.32.2](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.32.1...v0.32.2) (2026-10-22)

### Bug Fixes

* **images:** raise Go and klauspost/compress in opentofu-runner for two HIGH advisories ([bff1744](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bff1744da6cee1e30976d159ac630a039f3598da))

## [0.32.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.32.0...v0.32.1) (2026-10-22)

### Bug Fixes

* **images:** raise Go and klauspost/compress in opentofu-runner for two HIGH advisories ([f525dd9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f525dd9bbffc5b2e34d2d39dcb1217ce99217698))

## [0.32.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.31.2...v0.32.0) (2026-10-18)

### Features

* **sdk,steps:** trust the run organization's CAs in TLS checks ([8445846](https://github.com/hegemony-sh/hegemony-step-plugins/commit/844584672fad0c85928c35258784bd0938ea6606))

### Bug Fixes

* **steps:** send plain HTTP when the organization's CA list is unavailable ([ce0ca33](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ce0ca338212af0227e3a92f419cfa76cefbf1fcf))

## [0.31.2](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.31.1...v0.31.2) (2026-10-16)

### Bug Fixes

* **netcli:** say why each device failed in collect_evidence's error ([940259f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/940259f5b831dc980f937843366c80c7a702dcc5))

## [0.31.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.31.0...v0.31.1) (2026-10-16)

### Bug Fixes

* **transports:** name a refused login in timing mode ([b821f0d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b821f0d2493378546a80eb5a63e5f29d1dac9c1a))

## [0.31.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.30.0...v0.31.0) (2026-10-14)

### Features

* **http:** let other handlers send through http.request's client ([3ef263f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3ef263f0e0882521e84b3184bb0cf4a316120812))
* **netbox:** add NetBox steps: request, ipam allocate/release, render_config ([8a723e0](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8a723e01ff57bb80c0ac04d08723d127fafd368e))

### Bug Fixes

* **http:** find a refused TLS handshake behind httpcore's from None ([7cde73b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7cde73b7ac68ee713282453645c510659116e64f))
* **netbox:** check NetBox's match count, and refuse a get of a whole list ([6422010](https://github.com/hegemony-sh/hegemony-step-plugins/commit/64220107d625d8d1116bbc50569a13354ac03036))
* **netbox:** honour Retry-After dates and zero, keep render keys unique ([6bd9b9c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6bd9b9cebb06c4e243707dc20b2af417c946848d))
* **netbox:** read every match before acting, check bulk Data when saved ([640559e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/640559ed983766bad3eb0cfc93eeb0f6460cd620))
* **netbox:** refuse null bulk Data, a countless list, and a TLS retry ([cf304cb](https://github.com/hegemony-sh/hegemony-step-plugins/commit/cf304cb52a57c4c629a11cc9815633e543801acb))
* **netbox:** refuse to act on matches that shifted while they were paged ([b30403f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b30403faa3fad68dd046717ddfcbdbaa6b6da87b))

## [0.30.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.29.1...v0.30.0) (2026-10-14)

### Features

* **inventory:** add inventory.sync, a step that syncs an inventory provider ([bbcd360](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bbcd3603855bac12e3cb33cc31a9323b9c73d224))

### Bug Fixes

* **inventory:** agree on unexpected errors, document the overlap case ([925e158](https://github.com/hegemony-sh/hegemony-step-plugins/commit/925e1583c58883e6301b5fc9acc4a932a37abc3e))
* **inventory:** one host-error table, and a host TimeoutError is unexpected ([609f36d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/609f36d3a0e4692151bb5c2fb5477c659ccccea8))
* **inventory:** wait through the whole window and report only time spent waiting ([35a1265](https://github.com/hegemony-sh/hegemony-step-plugins/commit/35a1265b8c4d6280099df77e491f0905314c7799))

## [0.29.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.29.0...v0.29.1) (2026-10-14)

### Bug Fixes

* **flow:** pass a template field mapping whatever it renders to ([31b31fd](https://github.com/hegemony-sh/hegemony-step-plugins/commit/31b31fd33ed8a525f4bb61731970072316fd54e5))

## [0.29.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.28.1...v0.29.0) (2026-10-13)

### Features

* **transports:** report the SSH algorithms each hop agreed on ([6417bd5](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6417bd57994d7a724587e62e338c1bee40e029c0))

### Bug Fixes

* **sdk:** treat RFC 5647's AES-GCM names as ciphers with integrity built in ([43c02cf](https://github.com/hegemony-sh/hegemony-step-plugins/commit/43c02cf6ec1af9611912579c94fac5804e7aeeca))

## [0.28.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.28.0...v0.28.1) (2026-10-10)

### Bug Fixes

* **images:** raise golang.org/x/net to v0.60.0 in the OpenTofu runner ([e82c6a3](https://github.com/hegemony-sh/hegemony-step-plugins/commit/e82c6a3b17415e73b994bf1302b19b7f326c8164))

## [0.28.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.27.1...v0.28.0) (2026-10-10)

### Features

* **sdk:** add HostKeyVerifier, the host's SSH host-key trust for transports ([35caf80](https://github.com/hegemony-sh/hegemony-step-plugins/commit/35caf80af9c8584a3125bfb6dd99030dbe75d353))
* **transports:** check SSH host keys on both hops through the host's verifier ([fac188c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/fac188c2d5dd4a64d3c0acb6941370739fa99ef4))
* **transports:** refuse to connect without a host-key verifier ([0ff376b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0ff376bd5a8e1d09bb8f5f33017d5b95df5fa52c))

## [0.27.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.27.0...v0.27.1) (2026-10-10)

### Bug Fixes

* **container:** let any image user write the files to harvest ([6fece30](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6fece301e2e054095bd322cbd3609b9ca7046eb8))

## [0.27.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.26.2...v0.27.0) (2026-10-09)

### Features

* **container:** build on the organization's cached copies of the base images ([54b4e88](https://github.com/hegemony-sh/hegemony-step-plugins/commit/54b4e883c2a39ce7c3b628b2a05f97a883eec999))
* **tf,ansible:** put image_digest in tf.plan, tf.apply and ansible.playbook metrics ([80c9c7a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/80c9c7a5a3df42ab370142d85490f9f893b1034b))

### Bug Fixes

* **container:** run the image by the digest its own pull reported ([0981367](https://github.com/hegemony-sh/hegemony-step-plugins/commit/09813674aa196fc23c117f2cd55982a216b5582a))
* **container:** serve only the base images the target's stages use, for one platform ([de85d9a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/de85d9a4bd47adaf799e14ae42a55c4b6fa3543e)), closes [#56](https://github.com/hegemony-sh/hegemony-step-plugins/issues/56)
* **container:** split Dockerfile instructions on any whitespace, tabs included ([aa9c797](https://github.com/hegemony-sh/hegemony-step-plugins/commit/aa9c79724c7038c890fb12dc32fc79860092ecb6))

## [0.26.2](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.26.1...v0.26.2) (2026-10-09)

### Bug Fixes

* **images:** build tofu with Go 1.26.9 ([3f54618](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3f54618ea77a23e0503ff8ab65ce5f1b64cd49f7))

## [0.26.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.26.0...v0.26.1) (2026-10-09)

### Bug Fixes

* **images:** build tofu with Go 1.26.9 ([dd2074c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/dd2074ceeb58754c1c98534d133861594d200ebf))

## [0.26.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.25.0...v0.26.0) (2026-10-08)

### Features

* **container:** name the image digest every container step runs by in its log ([a73cdb0](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a73cdb019d498ce45202ceb8211fd3a2e190158b))

## [0.25.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.24.0...v0.25.0) (2026-10-08)

### Features

* **container:** run every container step by its image digest and record it ([c52e08c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c52e08c0ab2f1a5f0f9b1fcf6e319f03d8be9582))

## [0.24.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.23.0...v0.24.0) (2026-10-07)

### Features

* **sdk:** let a step end only a state hold a given step took ([84f7a35](https://github.com/hegemony-sh/hegemony-step-plugins/commit/84f7a350bfdc94afa199511e12d4716bca1e6001))

### Bug Fixes

* **tf:** end only the state hold the plan step's own lock took ([7e073a5](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7e073a5ed7222f47eb8dee912167913185b242db))

## [0.23.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.22.0...v0.23.0) (2026-10-07)

### ⚠ BREAKING CHANGES

* **shell:** refuse values in lines whose interpreter is a template
* **transports:** stop a config block at the first line the device rejects
* **iosxe:** compare IOS-XE versions as releases, not substrings
* **iosxe:** wait in the install step until a reloading device goes down
* **iosxe:** read upgrade step settings through their config models
* **flow:** read flow.run's settings through its model, so a rendered "false" stops waiting
* **container:** read a rendered cache_image as a boolean and a blank working_dir as /workspace
* **evidence:** fail evidence.compare when the precheck capture failed
* **evidence:** fail evidence.assert on a capture that failed
* **evidence:** fail evidence.assert ordering checks on values that are not numbers
* **container:** refuse templates in the command of a host-access step
* **shell:** keep template values out of PowerShell commands
* **shell:** refuse environment variable names that are not identifiers
* **shell:** refuse whitespace control in command templates

### Bug Fixes

* **ansible:** escape a leading [#jinja2](https://github.com/hegemony-sh/hegemony-step-plugins/issues/jinja2): header in values Ansible reads ([927ee41](https://github.com/hegemony-sh/hegemony-step-plugins/commit/927ee41b93d1bfbb416f84109f2b279a6dae138c))
* **ansible:** say when the target roles match no device ([e2243e1](https://github.com/hegemony-sh/hegemony-step-plugins/commit/e2243e12b62c3fa63b78ce0dd924fd05d075b4c6))
* **container:** keep the output of a container stopped at its timeout ([bbe231a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bbe231abc82a412cbaf36e87972136bf56002ff6))
* **container:** read a rendered cache_image as a boolean and a blank working_dir as /workspace ([14ed35f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/14ed35fb5d0c16cd894f19ec04016fa2712a26b9))
* **container:** refuse templates in the command of a host-access step ([1c5ad9a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1c5ad9a105ac8f7818b3098f367c42ebb3736032))
* **evidence:** fail evidence.assert on a capture that failed ([eb81b53](https://github.com/hegemony-sh/hegemony-step-plugins/commit/eb81b5344ecc170e27c95e0b9dd30ae638d5c9f7))
* **evidence:** fail evidence.assert ordering checks on values that are not numbers ([e949b8c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/e949b8c5b5e7e72c1a56e04cd09ff1f1568edd4d))
* **evidence:** fail evidence.compare when the precheck capture failed ([b30408c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b30408cac1447b3d108efe4103b8b838545909fc))
* **flow:** read flow.run's settings through its model, so a rendered "false" stops waiting ([856acea](https://github.com/hegemony-sh/hegemony-step-plugins/commit/856acea7b81fee583842b9567ae83128649021c5))
* **iosxe:** answer each install-mode question exactly once ([1b5af88](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1b5af88c9c08e3e02c7d0d2865e0aabc6bf20afd))
* **iosxe:** compare IOS-XE versions as releases, not substrings ([d52d52e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/d52d52ec8a7714e0463b403ff8fcabda2f379202))
* **iosxe:** end each reload check by the end of Reload Wait ([1e69c47](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1e69c47cfcee43231dfdd23dafebf168ca7b0fb4))
* **iosxe:** fetch a fresh repository download URL for each staged device ([059b51f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/059b51f5030e484abc02893aa0c908396d93c272))
* **iosxe:** read upgrade step settings through their config models ([74c0520](https://github.com/hegemony-sh/hegemony-step-plugins/commit/74c0520f34219bbd5dcaadf510472bcaefca66b6))
* **iosxe:** title verify's poll interval setting Poll Interval ([caf9433](https://github.com/hegemony-sh/hegemony-step-plugins/commit/caf9433e217a533f3b2fe2dad73d973a54819275))
* **iosxe:** undo the boot change when its save or read-back fails ([dcbdfbc](https://github.com/hegemony-sh/hegemony-step-plugins/commit/dcbdfbc511aba4af2d4b2bba61474a8f5f7facd8))
* **iosxe:** wait in the install step until a reloading device goes down ([32ad428](https://github.com/hegemony-sh/hegemony-step-plugins/commit/32ad4289f9147d14e56fe6f92bf1665d79a15cb7))
* **monitor:** default the HTTP Health port to 80 and declare ping_count ([e924313](https://github.com/hegemony-sh/hegemony-step-plugins/commit/e924313906c4a10217d31be09bf4886e39149601))
* **netcli:** find a configuration session after leading blank lines ([cb65762](https://github.com/hegemony-sh/hegemony-step-plugins/commit/cb657623a8f48dbaa56d581668d511f1c14b1fa0))
* **netmiko:** answer a timing command's prompt only once ([3a82490](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3a82490de75cf61282f1a96325b0e12da3b48c2f))
* **probe:** await the host's egress check on the step's own event loop ([2c57f9f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2c57f9f215551c6e2318419b999b9c88e883e240))
* **probe:** fail only the probe.http target whose request cannot be made ([7c8f2d9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7c8f2d9d6c3c10d978c928d4e420d3396f445de1))
* **probe:** let probe.wait_reachable's HTTP Health check request any path ([42af963](https://github.com/hegemony-sh/hegemony-step-plugins/commit/42af963803879bbb094ac2ff2d83adfcd92bb1ca))
* **probe:** refuse a probe.wait_reachable window as long as the wait ([7a36299](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7a36299ddee414069d670998b136ed52ccbbb684))
* **probe:** run the probe.http and probe.dns egress checks off the event loop ([a99e238](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a99e2386714db477d115ea5880f02e664b5eb301))
* **shell:** keep template values out of PowerShell commands ([38bc245](https://github.com/hegemony-sh/hegemony-step-plugins/commit/38bc2459d197c569ad61e5821c2adccc0ceab49d))
* **shell:** refuse environment variable names that are not identifiers ([197f30c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/197f30c88ff7250dbf9b29d8ededa91a56fc22ef))
* **shell:** refuse values in lines whose interpreter is a template ([51f4c65](https://github.com/hegemony-sh/hegemony-step-plugins/commit/51f4c6537e3f3e4d290b65650b1e6b061eed0d9a))
* **shell:** refuse whitespace control in command templates ([e01d3ea](https://github.com/hegemony-sh/hegemony-step-plugins/commit/e01d3ea14719014aa0957c0863e457678e7add7d)), closes [#-](https://github.com/hegemony-sh/hegemony-step-plugins/issues/-)
* **tf:** end the run's hold on managed state when tf.plan fails ([f406789](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f406789669bdb59a0c0c1b647f2605afb64b1973))
* **tf:** let tf.apply succeed on a plan with no changes without a shared workspace ([dd74dc7](https://github.com/hegemony-sh/hegemony-step-plugins/commit/dd74dc79db70a45609cf15f702b570b1254203b6))
* **tf:** read tf.plan's plan modes as the plan does, and refuse refresh_only with replace ([71e37a4](https://github.com/hegemony-sh/hegemony-step-plugins/commit/71e37a4c87e8cb15fdc04e95fe8d94f8956e4dbf))
* **transports:** answer a prompt that a channel read cut in two ([416492c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/416492c4e3832785a8efcc449305903934de54c5))
* **transports:** answer the questions of a copy to startup-config ([dbce1da](https://github.com/hegemony-sh/hegemony-step-plugins/commit/dbce1dae935b8934c5e6e3e7969dffb1aaee992c))
* **transports:** keep command and configuration text out of the logs ([8090c5e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8090c5e4cf67c0667572814b865661e9b791f477))
* **transports:** stop a config block at the first line the device rejects ([9de4ea7](https://github.com/hegemony-sh/hegemony-step-plugins/commit/9de4ea71f0981e2dca921d8fec49ab80bc969fa3))

## [0.22.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.21.0...v0.22.0) (2026-10-06)

### Features

* **sdk:** add secret store services for steps ([f0ad301](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f0ad301ff3240d29936e388e57b66a71c6b2e3fe))
* **secret:** add secret.write to store, swap or delete a secret ([08c5337](https://github.com/hegemony-sh/hegemony-step-plugins/commit/08c5337d7119254b3f7af2ee4b94cbf77e13d889))

### Bug Fixes

* **sdk:** default the secret store services to NotImplementedError ([e80f2be](https://github.com/hegemony-sh/hegemony-step-plugins/commit/e80f2be21d57d31950f09391000bc836ed0291ce))
* **secret:** never remove a file written in a source file's place; full output on failure ([a2c4dc3](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a2c4dc3dc42cf2ed8d7935443954bea0bf8e208a))
* **secret:** settle a cancelled swap before the cancellation propagates ([42ebb54](https://github.com/hegemony-sh/hegemony-step-plugins/commit/42ebb544f8ee203345e78d3f130475a4cbf5a773))
* **secret:** settle failed secret writes from what the store holds ([9926c0f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/9926c0f6ddf2a487710195f1fe495f3c3e65e29f))

## [0.21.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.20.0...v0.21.0) (2026-10-06)

### Features

* **probe:** add probe.tls to inspect served TLS certificates ([a060ac2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a060ac20f5a9c8205f87e1fcdd53934c17b3fc64))
* **probe:** check certificate revocation lists in probe.tls ([4f2a24c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/4f2a24cd50a0fba0035faaee09db4ed7d8c5821b))

### Bug Fixes

* **probe:** apply the Netscape certificate type in probe.tls offline checks ([bcd0970](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bcd0970f2e6c1a379d09a5d91e26bd76c2b02df4))
* **probe:** bound each probe.tls revocation request by the attempt timeout ([52ce17a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/52ce17ad19fbb6112a1cbb065ae21949311ffc66))
* **probe:** bound the age of an OCSP response or CRL without a next update ([b8d3e72](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b8d3e72fff0d332749f6af35527f7f96db05eea1))
* **probe:** bound the offline chain search in probe.tls ([623e149](https://github.com/hegemony-sh/hegemony-step-plugins/commit/623e1493df605d4a028efe02fadb0b5f1723a2dd))
* **probe:** call probe.tls parallelism max_parallel_devices like every handler ([a3a61e6](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a3a61e6fba73817ca60794b72da09798123b9288))
* **probe:** keep a certificate probe.tls cannot read with its endpoint ([0ee9f11](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0ee9f116d546d2d635b82b9e00a6dac123e62ac9))
* **probe:** keep an unreadable OCSP response or CRL to its own endpoint ([66f591a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/66f591a1df82e15ea924cee75b36b33fb89c080c))
* **probe:** limit what probe.tls downloads for revocation checks ([8c8653a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8c8653a4f2739781364f47a92a77c3e5442cf87a))
* **probe:** match OpenSSL in probe.tls offline checks and harden OCSP ([75f9dd2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/75f9dd2d03aa70a873733eda9f09d00d49d0af1e))
* **probe:** match OpenSSL's CA and name-constraint rules in probe.tls offline checks ([fc130ba](https://github.com/hegemony-sh/hegemony-step-plugins/commit/fc130bab686b71653588eeb413d29f5f3bae5e20))
* **probe:** name probe.tls evidence after the server name too ([cb8012e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/cb8012ef87a6e9535b7e9715bd15f5c06bb33e19))
* **probe:** parse PEM text in linear time in probe.tls ([015083a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/015083ad7a9eac7ee2f0ff9938725dcd32afe9cd))
* **probe:** read probe.tls revocation responses uncompressed ([7a255ea](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7a255ea0e1be901dc5be1a3f6db7a7cd9cb410d6))
* **probe:** read the served chain in probe.tls before Python 3.13 ([1265bda](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1265bdaa72130aef3fd91854bffc584c5d675c4a))
* **probe:** refuse TLS connections when no egress gate can check them ([5b43b86](https://github.com/hegemony-sh/hegemony-step-plugins/commit/5b43b86ffba348073a20931ed60bc12b58f7643d))
* **probe:** report no chain verdict for a certificate probe.tls did not verify ([6fc4b66](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6fc4b666e4cfb91211ec36b67a897ba7b8615a2e))

## [0.20.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.19.0...v0.20.0) (2026-10-06)

### Features

* **http:** add http.request to call HTTP APIs from a flow ([aa1de08](https://github.com/hegemony-sh/hegemony-step-plugins/commit/aa1de0899ecf54d1cffa62932d27935ac0bcc7dc))

### Bug Fixes

* **http:** bound decompression, refuse short secrets, tighten pagination ([a36bdf7](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a36bdf765aaf510e251c54066f11951f40e2bdb2))
* **http:** check the dialled host name and harden http.request responses ([7c1c8dc](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7c1c8dc0848c3ef7ffb7c103764b6a8d97070101))
* **http:** redact the whole body before cutting previews; redact numeric echoes ([be40c68](https://github.com/hegemony-sh/hegemony-step-plugins/commit/be40c68bf9242bd1343ab30b76fd73e6bdb38b82))
* **http:** refuse to send credentials to a plain http:// URL ([47ef0e4](https://github.com/hegemony-sh/hegemony-step-plugins/commit/47ef0e4a05460e142aa7ba0a81a61be05f5592f8))
* **http:** refuse to send when no egress gate can check the request ([9299df4](https://github.com/hegemony-sh/hegemony-step-plugins/commit/9299df4bfe55d725207192830dbe1496d067956f))

## [0.19.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.18.0...v0.19.0) (2026-10-06)

### ⚠ BREAKING CHANGES

* **steps:** run each step with its model's settings, and fit its own time limit

### Features

* **sdk:** read step settings through the model, and declare a step's own time limit ([2c98cb9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2c98cb9ac25346c44d69e2e44dfe96794f5bc153))

### Bug Fixes

* **sdk:** check a value given under an old name, and keep verify's wait per device ([003f081](https://github.com/hegemony-sh/hegemony-step-plugins/commit/003f081721765462e75b9b4df6d81d2bda6fe27c))
* **steps:** run each step with its model's settings, and fit its own time limit ([b4f7c58](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b4f7c58a909e337bb2d236fdde247a7be2016527))

## [0.18.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.17.0...v0.18.0) (2026-10-06)

### ⚠ BREAKING CHANGES

* **tf:** tf.apply refuses a plan made by the previous version of
tf.plan, which recorded no digest. Plan again after upgrading.


### Features

* **sdk:** let a step end its run's hold on a managed state ([91c4f3a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/91c4f3ab8aaa0849b50abaf5287ced3d20bf75ad))

### Bug Fixes

* **container:** cap live output ([fe2be08](https://github.com/hegemony-sh/hegemony-step-plugins/commit/fe2be0862eaec29af740a7b7d5d9f1fb31d83129))
* **container:** count the live log as emitted, and mark output dropped at the budget ([7bbce80](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7bbce8061a32afeac0959127f254b0b4daae7146))
* **container:** stop long output lines from hanging container.run ([a059c6b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a059c6be49e59cdd10f8ffe284b0c9fa137d77bf))
* **tf:** end the state hold when there is nothing to apply ([a0a025e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a0a025eb3da287d343283c52639a484f9c8174f3))
* **tf:** refuse to apply a plan file that changed after planning ([7eeaac7](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7eeaac738e32e102d1fdb82585c23fed247bb215))
* **tf:** take the plan's digest and readable forms from one private file ([6adbd29](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6adbd295075c1eb1c5ef5c6ecdd8a42a8fcf6db5))

## [0.17.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.16.0...v0.17.0) (2026-10-06)

### ⚠ BREAKING CHANGES

* **iosxe:** the install step no longer sets the boot variable to
packages.conf by itself. Flows that relied on the automatic boot rewrite
must enable fix_boot_config.


### Bug Fixes

* **iosxe:** change the boot setting only when asked ([0c35d82](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0c35d82c0366780ed34af0c5e3c48d22cd9dc7dc))
* **iosxe:** check every command's result ([3b8e1da](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3b8e1da5a5e76986e4b720c712ba33aae1c03e11))
* **iosxe:** fail the MD5 check unless the device confirms the hash ([93ab133](https://github.com/hegemony-sh/hegemony-step-plugins/commit/93ab1334b573e1db9428ded4ab9116cd60ee9fd0))
* **iosxe:** let cancelling a run close device sessions ([7a34c4d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7a34c4db81d39a61fab0e5922323cf3319c777c5))
* **iosxe:** read the whole verify /md5 answer and check its file ([f66ee3e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f66ee3e2f27a17e272aba012063c23fff63ab1b6))
* **iosxe:** report a failed install as failed ([59c5f3e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/59c5f3e44779d87ce02e8fc00d1e78df51049288))
* **iosxe:** send bundle-mode boot changes in one session ([55d7978](https://github.com/hegemony-sh/hegemony-step-plugins/commit/55d79781bd4cf58f089350e76ef7a84c7eb45071))
* **iosxe:** undo a boot change that failed part-way ([f878813](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f878813e5760b9b8958ab9a2397cb2e78adccb30))

## [0.16.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.15.0...v0.16.0) (2026-10-06)

### ⚠ BREAKING CHANGES

* **probe:** a probe.connectivity step using DNS Resolve with an IP
address in Hostname to Resolve passed before and now fails. Set Hostname
to Resolve to a DNS name.

* **probe:** a probe.connectivity step or monitor.connectivity
monitor using DNS Resolve on an IP address target without Hostname to
Resolve passed before and now fails. Set Hostname to Resolve, or target
a device by its name.


### Features

* **probe:** wait_reachable port, check type and proxy ([f9c3e69](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f9c3e69ab130f1328d56ddf286ebf1bb3926b65e))
* **sdk:** let max_parallel_from_config take a default ([a32375b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a32375bea39f554fea166569645a9ea1a28889e7))

### Bug Fixes

* **probe:** bracket IPv6 addresses in the HTTP health check ([6f82c55](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6f82c552843fa15599a2946d9df78cc03e2aaddf))
* **probe:** check targets in parallel ([695b44a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/695b44a1b68931fb6a530ba3435943a6516f0087))
* **probe:** declare wait_reachable's connect timeout ([8e270af](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8e270af8af42d230fac3168317de79ab68c6d254))
* **probe:** default the HTTP health port to 80 ([4bfd227](https://github.com/hegemony-sh/hegemony-step-plugins/commit/4bfd2275ee767bfc24f54fef92e37bdc7eb7c32d))
* **probe:** kill the ping child when icmp_ping is cancelled ([3ea3b09](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3ea3b096fece20061b65ee37dc42f69254ef6691))
* **probe:** measure wait_reachable stability per target ([f0c4e3f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f0c4e3ff209ac210512531297203c647db493aa6))
* **probe:** refuse a DNS check of an IP target without a host name ([c6d2369](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c6d2369a785689688cbd0911175fb1b26dd03f42))
* **probe:** refuse an IP address as the DNS check's host name ([99b468f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/99b468f01879775a03201d5f65f594f6b9b28660))
* **probe:** report an invalid SOCKS proxy setting as config_error ([8a422d7](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8a422d7e3e96d6ef1a015a68ed140a857312d701))

## [0.15.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.14.0...v0.15.0) (2026-10-05)

### ⚠ BREAKING CHANGES

* **evidence:** evidence.compare fails when a precheck item has no
postcheck pair or its postcheck capture failed; these used to be
skipped. On text, subset and superset now compare lines (subset used to
need identical text, and superset always failed).


### Features

* **netcli:** per-command timeout ([a85fff6](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a85fff672100b5ab0ce6d3c50ca202ef0647a81f))

### Bug Fixes

* **evidence:** fail a comparison when items are missing ([dd200d4](https://github.com/hegemony-sh/hegemony-step-plugins/commit/dd200d491582232da19758f5e652e05fad0ee4db))
* **evidence:** find command output by its full text ([75bc623](https://github.com/hegemony-sh/hegemony-step-plugins/commit/75bc623991e70dece95f7bef22356988f6710bd6))
* **evidence:** match old artifact names without surrounding whitespace ([c31ff40](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c31ff40231556770cf74dab014d4dd90b21ec2ee))
* **netcli:** collect_evidence targets roles only ([0ccc58d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/0ccc58dd32f5e4506e525fab2b16e5570add4c87))
* **netcli:** let cancelling a run close device sessions ([c9d4206](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c9d4206611d968025f2d98a7f50f7b5325e0589b))
* **transports:** run config blocks as written and stop after a failure ([b65d1fb](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b65d1fbcbc8b2895f2432e516d88900771e8fbe8))
* **transports:** say a command was skipped because the run was cancelled ([61010d5](https://github.com/hegemony-sh/hegemony-step-plugins/commit/61010d5238b1cd3c1db1ca198ea592916f493da1))

### Performance Improvements

* **evidence:** fetch the run's artifacts once per step ([44a77fa](https://github.com/hegemony-sh/hegemony-step-plugins/commit/44a77fa761e5ab12dbca8cdb60d66d9a7bb5f5c0))

## [0.14.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.13.1...v0.14.0) (2026-10-05)

### ⚠ BREAKING CHANGES

* **monitor:** the monitor.start and monitor.stop step handlers no
longer exist. A flow that still has one of these steps is refused on
save as an unknown handler, and a run that reaches such a step fails it.
Use monitor.connectivity instead before upgrading.

* **flow:** the flow.git_sync step handler no longer exists. A flow
that still has a flow.git_sync step is refused on save as an unknown
handler, and a run that reaches such a step fails it. Remove those steps
before upgrading.


### Features

* **flow:** remove the flow.git_sync step handler ([5652ee5](https://github.com/hegemony-sh/hegemony-step-plugins/commit/5652ee50b1e0ebf05db8c88e33087e2c73d0b9cf))
* **monitor:** remove the monitor.start and monitor.stop step handlers ([070765a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/070765a0349e6204c1bea70d33bf4d70d5b8b01b))

## [0.13.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.13.0...v0.13.1) (2026-10-05)

### Bug Fixes

* **images:** patch the ansible-runner image so its release scan passes ([4ab14d6](https://github.com/hegemony-sh/hegemony-step-plugins/commit/4ab14d642620beee9bec35fa2fe73112195a4346))

## [0.13.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.12.0...v0.13.0) (2026-10-05)

### ⚠ BREAKING CHANGES

* **ansible:** Ansible no longer templates extra variable values. Write
Ansible expressions in the playbook instead.

* **shell:** a shell.execute step whose commands insert a {{ }} value
without | quote now fails before contacting any host. Add | quote, or
pass the value under Environment Variables and read it as "$NAME". With
the default interpreter environment variables are exported, which needs a
POSIX login shell. The | quote filter ships with the platform release that
calls template_errors.


### Features

* **sdk:** let a handler refuse unsafe templates before they are rendered ([2c6ec1a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2c6ec1aa903891962b480917006edc9db2027838))

### Bug Fixes

* **ansible:** stage extra variables as data, not templates ([8ad452d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8ad452df9b4ca1b1ee1fee436bc3e57703a81578))
* **probe:** put the DNS check's chosen resolver through the egress policy ([5ffa0b4](https://github.com/hegemony-sh/hegemony-step-plugins/commit/5ffa0b4be6849136435e63989983e1885480ac9c))
* **probe:** refuse a chosen resolver when no egress gate can check it ([fad2b50](https://github.com/hegemony-sh/hegemony-step-plugins/commit/fad2b501c50a3ef74a3d888530647feb39900292))
* **shell:** check where a quoted value stands, with Jinja's parser ([85d7a63](https://github.com/hegemony-sh/hegemony-step-plugins/commit/85d7a63e7f2e719ff7fc671d0ac9be8634ac23b7))
* **shell:** refuse unquoted template values in commands, make env work ([a5d7795](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a5d7795d578a45c7e15024ac6b0365c3decf4161))

## [0.12.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.11.0...v0.12.0) (2026-10-05)

### ⚠ BREAKING CHANGES

* **netcli:** the netcli.poll_until step handler no longer exists. A flow
that still has a netcli.poll_until step is refused on save as an unknown
handler, and a run that reaches such a step fails it. Replace those steps
before upgrading.


### Features

* **netcli:** remove netcli.poll_until ([da5863d](https://github.com/hegemony-sh/hegemony-step-plugins/commit/da5863df607d7c8522c7e057f6c062b1fe82884d))

## [0.11.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.10.0...v0.11.0) (2026-10-05)

### Features

* **container:** build without the platform registry, or push to another registry ([609ce0e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/609ce0e1b674b77330388450e31c82917526bce5))
* **sdk:** let a build step build without the platform registry or push elsewhere ([67f2235](https://github.com/hegemony-sh/hegemony-step-plugins/commit/67f2235c712eacdf68702afca708117f1cb1a248))

### Bug Fixes

* **container:** drop pushed-elsewhere names as the build ends, lowercase hosts ([748c69b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/748c69b1c7e38ec7f5a26734b1979803bfe1e9f8))
* **container:** refuse the platform registry named with a default port ([6ad6126](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6ad61267fb6406d03fa168510811dedbc140c678))

## [0.10.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.9.2...v0.10.0) (2026-10-03)

### Features

* **container:** add container.build to build and push images ([d788fa5](https://github.com/hegemony-sh/hegemony-step-plugins/commit/d788fa5435d9f6d343481679464060eaca997d86))
* **sdk:** describe where a building step pushes its image ([6bf5d7f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6bf5d7fe6d26766104a31dd815f48401c8ffc3db))

### Bug Fixes

* **container:** pin the build's digest, read long output, scope cache mounts ([55c8503](https://github.com/hegemony-sh/hegemony-step-plugins/commit/55c8503c42e4bef6125839364e87db8c313b819e))
* **container:** read the build context folder however it is spelled ([eb4e876](https://github.com/hegemony-sh/hegemony-step-plugins/commit/eb4e876b2e5305abf75cc0d36706091ecfe042dc))

## [0.9.2](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.9.1...v0.9.2) (2026-10-02)

### Bug Fixes

* **container:** name the cache key tag sha256_<digest>, not sha256-<digest> ([770d7ab](https://github.com/hegemony-sh/hegemony-step-plugins/commit/770d7ab01853782d9b45f5e2e3563d0a868adccf))

## [0.9.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.9.0...v0.9.1) (2026-10-01)

### Bug Fixes

* **container:** never cache an image from a registry named without a dot ([bf66b0f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bf66b0fcae649d3ee2351a5ca05328076bcbe7a0))

## [0.9.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.8.0...v0.9.0) (2026-10-01)

### Features

* **container:** cache pulled images in the platform registry ([c1770a7](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c1770a74c97b2a52154d2e822a6cbec24c55ba38))

### Bug Fixes

* **container:** pull the checked digest, keep denials out of the cache, bound the lookups ([66a9740](https://github.com/hegemony-sh/hegemony-step-plugins/commit/66a974053d54ad64ace5f08a784c482d4658faf3))
* **container:** write a registry port with an underscore in a copy's path ([8b75fbc](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8b75fbc00250d1ae6cac95130fb296cecff7a5a9))

## [0.8.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.7.1...v0.8.0) (2026-10-01)

### Features

* **container:** honour a per-step Docker config directory ([e3a9909](https://github.com/hegemony-sh/hegemony-step-plugins/commit/e3a9909324ca0af770d136feae557a97ccedfc74))

### Bug Fixes

* **container:** record a digest-qualified image reference as the digest ([25d277c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/25d277c5df10e6c68ce61d48b7f0c83499dd26c2))

## [0.7.1](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.7.0...v0.7.1) (2026-09-30)

### Bug Fixes

* **release:** commit the runner image tags and publish the images when the release is published ([acef84c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/acef84cedf776ef06c65215fb20fa4595adfc0a1))

## [0.7.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.6.0...v0.7.0) (2026-09-30)

### Features

* **ansible:** publish the default execution image with every release ([672bdca](https://github.com/hegemony-sh/hegemony-step-plugins/commit/672bdca4dace04782920f5d028356817c5f46696))
* **licensing:** review every image component and ship notices in ansible-runner ([850af50](https://github.com/hegemony-sh/hegemony-step-plugins/commit/850af508c8f5ada693291ce29dc58dee9ea0d2c3))
* **licensing:** ship the licence texts in every wheel ([c7e853f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c7e853f12b3b0493ac3fb7b1d677f6731235ec2c))
* **tf:** hold a managed state from a plan until its run applies ([b61fd60](https://github.com/hegemony-sh/hegemony-step-plugins/commit/b61fd60d1da1728688b6cadad4f63035deac508b))
* **tf:** let a cancelled plan or apply stop cleanly ([15f7c0a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/15f7c0a1e84d3e8127bfc7aaf03863faf77c3401))
* **tf:** publish opentofu-runner as the OpenTofu default and apply the plan's image by digest ([f33ddc4](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f33ddc4cd491d6253c336264bdceda40ee7a1f66))

### Bug Fixes

* **ansible:** build the runner image on ansible-core 2.19.13 ([71616b1](https://github.com/hegemony-sh/hegemony-step-plugins/commit/71616b1046328b0fc864d0479a1bf5e66e6a5e8a))
* **container:** finish the graceful stop through a second cancellation ([ec29f9c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ec29f9c933c39ce18dd94574dc3816ee1afa27ca))
* **images:** build opentofu-runner's tofu from source with fixed Go modules ([434e938](https://github.com/hegemony-sh/hegemony-step-plugins/commit/434e9389f09a2c2fb921bf73dab629ccf4b38068))
* **images:** ship the Go licence texts in opentofu-runner and name the runners' real licences ([c13cd1c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c13cd1cd6f6f9379eda59dc58d82bf1537a023a6))
* **licensing:** refuse image installs from a requirements file ([badfe90](https://github.com/hegemony-sh/hegemony-step-plugins/commit/badfe90e6c400994160acc895dadeeffebf13759))
* **runner:** pass on only the first stop request to the tool ([a9f9b57](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a9f9b57c067680d9e12cb6c39259b4baa1ba983b))
* **runner:** start nothing after a stop request that came while preparing ([a9ea9a6](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a9ea9a6ada52d52b7d2df95597026d315b2f2c6c))
* **tf:** let the kill at the deadline wait out the whole stop grace ([81d90e2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/81d90e2daf92c1bf41df53a8b044d968b67e0001))

## [0.6.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.5.0...v0.6.0) (2026-09-28)

### Features

* ansible.playbook step with inventory from Hegemony ([f0028b8](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f0028b8669c63005324064a369d12dd7543baa9d))
* **ansible:** name the failed and unreachable hosts in the step error ([9667945](https://github.com/hegemony-sh/hegemony-step-plugins/commit/96679457a5b9a59029cba65773fc9595a40a7e56))
* managed state for tf.plan and tf.apply ([933eef5](https://github.com/hegemony-sh/hegemony-step-plugins/commit/933eef512180bdb8d825582ff11182f04a136751))
* reusable container runner for tool handlers ([3c26d1e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3c26d1e795532801ba1efb36d25f96e5f6f945f4))
* **sdk:** node_scoped_state for handlers whose run state is keyed by node id ([8e9c5fa](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8e9c5faf6313cb0e370a05b1af4d3e4f9fa0e7b0))
* tf.plan and tf.apply for OpenTofu and Terraform ([a5fc685](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a5fc685649d02de142e447716c0284528006f0d5))

### Bug Fixes

* **ansible:** device ansible_vars can no longer set connection variables ([8028af4](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8028af4fefb4d4decbc6e7e0dd9fac0e03fa35eb))
* **ansible:** leave forks unset by default, and indent multi-line diffs ([5d8fad9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/5d8fad90372ea5a0236b18224ca0b4450bce7b9b))
* **ansible:** never read missing results as "nothing changed" ([8d06010](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8d0601087b9dbdcef5a1005a894ef6d370a9ec87))
* **ansible:** pass device data and secrets to Ansible as data, never as templates ([6e9e722](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6e9e7223a523393423146f713e74b5dc152a3f0f))
* **ansible:** quote the jump host ProxyCommand and refuse unplain jump host fields ([9ec8885](https://github.com/hegemony-sh/hegemony-step-plugins/commit/9ec888528c9ac6087f7162075c359e3d11765058))
* **ansible:** refuse device addresses ssh could read as options ([714b459](https://github.com/hegemony-sh/hegemony-step-plugins/commit/714b4591eb9c4ba4dadc34e581043a05a914ee53))
* **ansible:** refuse IPv6 zones that are not interface names ([31c5b51](https://github.com/hegemony-sh/hegemony-step-plugins/commit/31c5b51af8ebfa653d0ff49c94d06d5f2ddde1e0))
* **ansible:** refuse role groups that merge with reserved or derived groups ([efa7de8](https://github.com/hegemony-sh/hegemony-step-plugins/commit/efa7de80fafb68864c4d2d06149083e9964909c5))
* **ansible:** run scope leaves out other roles' devices without credentials ([1c4270b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1c4270b96cc36ab5e4f1da3062e24fe6940347c2))
* **ansible:** say how to get the default image when its pull fails ([c1f7a33](https://github.com/hegemony-sh/hegemony-step-plugins/commit/c1f7a335685a379a58c7828b5be2b09054b92792))
* **ansible:** stop overriding the repository's ansible.cfg beyond need ([13ef69b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/13ef69bb36c5761f86e64423c29a3c9d9ba975d1))
* **release:** check sibling pins with extras and any spelling of the name ([deb951b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/deb951bd6757e90ad182ccf94050638e937213a8))
* **release:** require an exact pin on every sibling wheel ([ad9b879](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ad9b8794429ca4a528ef07a1d81052ce3edda87c))
* resolve secret fields as written, mount no step outputs in tool steps ([bd3f35b](https://github.com/hegemony-sh/hegemony-step-plugins/commit/bd3f35bd764c4e2d2ab485959fb2bce3ce36181b))
* **runner:** give the copy-out after a step's deadline 10 seconds, not 30 ([6482392](https://github.com/hegemony-sh/hegemony-step-plugins/commit/64823920e140696094a393537e01e700b514bfa2))
* **runner:** keep flow inputs out of /hegemony/context.json ([1ad5dd9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/1ad5dd96751ea9284f943ce2bf7015a83a69b1a9))
* **runner:** name the cause when a URL-shaped secret resolves to nothing ([7eccde2](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7eccde284ca4abcdf59a91a5aa156199a6f0b36b))
* **runner:** report results that could not be copied out of the container ([a4e6882](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a4e6882736bb6ad549d0ed8a1d70dc55919248d9))
* **runner:** stage job files under a private directory on the worker ([0092511](https://github.com/hegemony-sh/hegemony-step-plugins/commit/00925116ef2d0e7ce62297a3b71290f90a3ef60b))
* spell the tf.plan no-backend message as one string ([012380e](https://github.com/hegemony-sh/hegemony-step-plugins/commit/012380e99d350547af30895878203c7e589ca507))
* **tf,ansible:** stop the tool at the step's deadline inside the container ([5ce4ef6](https://github.com/hegemony-sh/hegemony-step-plugins/commit/5ce4ef6a5bd3b9d8b00ff35a8b98a7fb25cac15b))
* **tf:** check the plan step's output before applying it ([81be378](https://github.com/hegemony-sh/hegemony-step-plugins/commit/81be378ae6389e554905f6966204de66b560b7b4))
* **tf:** collect the JSON plan last so it cannot crowd out the plan text ([d939a12](https://github.com/hegemony-sh/hegemony-step-plugins/commit/d939a125ad7b76d77852b14b8c9caf0f3ec0c39a))
* **tf:** keep a state the tool could not save; name the real cause of a failed apply ([6cce2d9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/6cce2d9afdeefadece4e25aa2c802c008fff954d))
* **tf:** keep managed state access within the platform's 24 hours ([45dca4a](https://github.com/hegemony-sh/hegemony-step-plugins/commit/45dca4afdb91382c1bff258d12f5daa6627468fa))
* **tf:** let Targets and Replace name keyed resource instances ([198b6f0](https://github.com/hegemony-sh/hegemony-step-plugins/commit/198b6f00d268e5fe0f8118f423f8cb35f51f3f14))
* **tf:** list every count tf.plan reports and how variables are typed ([ca3683f](https://github.com/hegemony-sh/hegemony-step-plugins/commit/ca3683fce378cd13b0aee76562662277df329fb6))
* **tf:** name the lock holder when a plan or apply cannot take the lock ([a33e452](https://github.com/hegemony-sh/hegemony-step-plugins/commit/a33e4527751a37614e0c9b250e48dbffbcd5cf20))
* **tf:** pass secret variables to the tool exactly as they resolve ([3cc1dca](https://github.com/hegemony-sh/hegemony-step-plugins/commit/3cc1dca7d84cc9ea9b14a06c1daba9a297953353))
* **tf:** read a blank or padded lock timeout the same way everywhere ([567291c](https://github.com/hegemony-sh/hegemony-step-plugins/commit/567291c94f0e04812de453b9b89bc55ca1170b1e))
* **tf:** return the configuration's outputs when there is nothing to apply ([73043ea](https://github.com/hegemony-sh/hegemony-step-plugins/commit/73043eafd922b9aa8a19b0ecd4577ab37e54373b))
* **tf:** say when a result file could not be copied out of the container ([7ae5ab9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/7ae5ab9219ee3980a05735511cde2699c27aea3c))
* **tf:** state access lasts as long as the container; a plan without its exit code fails ([2f29443](https://github.com/hegemony-sh/hegemony-step-plugins/commit/2f29443e963621f33219cf2c219a617386629eed))

## [0.5.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.4.0...v0.5.0) (2026-09-25)

### ⚠ BREAKING CHANGES

* **sdk:** ContainerRuntime.docker_host is required and must name
the sandbox daemon; container.run refuses "", a bare unix:// and a tcp://
with no host instead of inheriting the worker's environment.


### Bug Fixes

* describe the sandbox daemon, not the host's, in container.run ([1358883](https://github.com/hegemony-sh/hegemony-step-plugins/commit/135888315bac4c173f7622cf8d42fd3b906ae2f1))
* **sdk:** refuse an empty docker_host instead of using the worker's Docker daemon ([db91891](https://github.com/hegemony-sh/hegemony-step-plugins/commit/db9189127bdfd634c673fe31c2d39d205faea68b))

## [0.4.0](https://github.com/hegemony-sh/hegemony-step-plugins/compare/v0.3.1...v0.4.0) (2026-09-23)

### ⚠ BREAKING CHANGES

* **sdk:** HandlerContext.phase and HandlerContext.kind are gone.
A handler that read them reads ctx.tags.get("phase", "") /
ctx.tags.get("kind", "") instead; a host that built the context with
those two keyword arguments passes tags= instead. Positional
construction of HandlerContext shifts by two fields.


### Features

* **sdk:** carry the step's tags on HandlerContext ([f798b68](https://github.com/hegemony-sh/hegemony-step-plugins/commit/f798b6849231d50e8b4db2d959dc14b33c230e19))
* **sdk:** handlers read phase and kind from ctx.tags ([11770e9](https://github.com/hegemony-sh/hegemony-step-plugins/commit/11770e92ae18274615bd3937d030598a1d71aa11))

### Bug Fixes

* **sdk:** declare HandlerContext.tags last so positional callers keep their bindings ([8dd2540](https://github.com/hegemony-sh/hegemony-step-plugins/commit/8dd2540ed46fc3985644b003325b2a5806d65cca))

# Changelog

Generated by semantic-release on every release; do not edit by hand.
