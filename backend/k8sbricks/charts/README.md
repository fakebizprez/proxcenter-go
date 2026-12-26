The charts of the add-ons, unchanged. All are under the Apache License 2.0, and so is what they install.

| File | From | Installs |
| --- | --- | --- |
| `proxmox-csi-plugin-0.5.18.tgz` | `oci://ghcr.io/sergelogvinov/charts/proxmox-csi-plugin` | 0.23.0 |
| `metallb-0.16.2.tgz` | `https://metallb.github.io/metallb` | 0.16.2 |
| `kyverno-3.10.0.tgz` | `https://kyverno.github.io/kyverno` | 1.20.0 |
| `cloudnative-pg-0.30.0.tgz` | `https://cloudnative-pg.github.io/charts` | 1.31.0 |
| `plugin-barman-cloud-0.9.0.tgz` | `https://cloudnative-pg.github.io/charts` | 0.16.0 |

Velero's is in `backend/k8svelero/chart`: `velero-12.2.6.tgz` from `https://vmware-tanzu.github.io/helm-charts`, which installs 1.18.2.

The checksums are in the program. To take a newer chart, replace the file, its checksum and this table, and read what its values changed.
