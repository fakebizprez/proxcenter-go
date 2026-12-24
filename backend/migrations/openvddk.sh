set -eo pipefail
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release 2>/dev/null || true
DEBIAN_MAJOR="$(echo "$VERSION_ID" | cut -d. -f1)"
if [ -n "$DEBIAN_MAJOR" ] && [ "$DEBIAN_MAJOR" -lt 13 ] 2>/dev/null; then
  echo "proxcenter: Warm migration needs Proxmox VE 9: this node runs Debian $DEBIAN_MAJOR (Proxmox VE $((DEBIAN_MAJOR - 4))), and nbdkit-plugin-vddk is only packaged from Debian 13 on." >&2
  exit 1
fi
apt-get update || true
apt-get install -y nbdkit nbd-client
. /etc/os-release
if [ -f /etc/apt/sources.list.d/proxcenter-nonfree.list ]; then chmod 0644 /etc/apt/sources.list.d/proxcenter-nonfree.list; fi
VDDK_CANDIDATE="$(apt-cache policy nbdkit-plugin-vddk 2>/dev/null | sed -n 's/^ *Candidate: //p')" || true
if [ -z "$VDDK_CANDIDATE" ] || [ "$VDDK_CANDIDATE" = "(none)" ]; then
  echo "deb http://deb.debian.org/debian ${VERSION_CODENAME} contrib" > /etc/apt/sources.list.d/proxcenter-contrib.list
  chmod 0644 /etc/apt/sources.list.d/proxcenter-contrib.list
  apt-get update || true
fi
apt-get install -y nbdkit-plugin-vddk
LIB='/usr/lib/openvddk'
KIT_URL='https://github.com/openvddk/openvddk/releases/download/v0.7.5/openvddk-runtime-0.7.5-d7262efa169c.tar.gz'
KIT_SHA=69d835a52dd88ac89e5ab55140476e3f4b6b74292eb7a589cbe3214445aae59e
LIB_SHA=d8256c7a19712a27f53702402250c9c52c97a1231479b0b398f57be3f401443b
if [ -e "$LIB/lib64/libvixDiskLib.so.8" ] && [ "$(sha256sum "$LIB/lib/libvixDiskLib.so.8.0.3" 2>/dev/null | cut -d' ' -f1)" = "$LIB_SHA" ]; then
  echo "OpenVDDK 0.7.5 is already installed in $LIB"
else
  if [ -e "$LIB" ] && [ -n "$(ls -A "$LIB" 2>/dev/null)" ] && ! grep -qs OpenVDDK "$LIB/NOTICE"; then
    echo "proxcenter: $LIB is not empty and does not hold OpenVDDK: refusing to replace it." >&2
    exit 1
  fi
  PARENT="$(dirname "$LIB")"
  mkdir -p "$PARENT"
  STAGE="$(mktemp -d "$PARENT/.proxcenter-openvddk.XXXXXX")"
  trap 'rm -rf "$STAGE"' EXIT
  KIT_SRC="$KIT_URL"
  for f in '/root/openvddk-runtime-0.7.5-d7262efa169c.tar.gz' '/var/tmp/openvddk-runtime-0.7.5-d7262efa169c.tar.gz'; do [ -f "$f" ] && { KIT_SRC="$f"; break; }; done
  if [ "$KIT_SRC" != "$KIT_URL" ]; then
    cp "$KIT_SRC" "$STAGE/kit.tar.gz"
  elif ! curl -fsSL --retry 3 -o "$STAGE/kit.tar.gz" "$KIT_URL"; then
    echo "proxcenter: Could not download OpenVDDK 0.7.5 from $KIT_URL. On a node without direct Internet access, declare its proxy in Datacenter > Options > HTTP proxy, or copy openvddk-runtime-0.7.5-d7262efa169c.tar.gz to /root/ on the node, then prepare it again." >&2
    exit 1
  fi
  if ! echo "$KIT_SHA  $STAGE/kit.tar.gz" | sha256sum -c --quiet - >/dev/null 2>&1; then
    echo "proxcenter: $KIT_SRC does not match the SHA-256 ProxCenter pins for openvddk-runtime-0.7.5-d7262efa169c.tar.gz ($KIT_SHA): nothing was installed." >&2
    exit 1
  fi
  mkdir "$STAGE/kit"
  tar xzf "$STAGE/kit.tar.gz" -C "$STAGE/kit" --strip-components=1 --no-same-owner
  if ! (cd "$STAGE/kit" && sha256sum -c --quiet SHA256SUMS); then
    echo "proxcenter: A file of the OpenVDDK 0.7.5 kit does not match the kit's own SHA256SUMS: nothing was installed." >&2
    exit 1
  fi
  [ -e "$STAGE/kit/lib64" ] || ln -s lib "$STAGE/kit/lib64"
  chmod 755 "$STAGE/kit"
  if [ -e "$LIB" ]; then mv "$LIB" "$STAGE/previous"; fi
  mv "$STAGE/kit" "$LIB"
fi
modprobe nbd max_part=0
echo nbd > /etc/modules-load.d/proxcenter-nbd.conf
printf 'options nbd max_part=0\n' > /etc/modprobe.d/proxcenter-nbd.conf
chmod 0644 /etc/modules-load.d/proxcenter-nbd.conf /etc/modprobe.d/proxcenter-nbd.conf
LVMCONF=/etc/lvm/lvm.conf
if grep -qE '^[[:space:]]*global_filter[[:space:]]*=[[:space:]]*\[' "$LVMCONF" && ! grep -qE '^[[:space:]]*global_filter[[:space:]]*=.*nbd' "$LVMCONF"; then
  cp -a "$LVMCONF" "$LVMCONF.proxcenter-bak"
  sed -i -E 's#^([[:space:]]*global_filter[[:space:]]*=[[:space:]]*\[)#\1 "r|/dev/nbd.*|",#' "$LVMCONF"
  if lvmconfig --validate >/dev/null 2>&1; then
    rm -f "$LVMCONF.proxcenter-bak"
  else
    mv "$LVMCONF.proxcenter-bak" "$LVMCONF"
    echo "WARN: /etc/lvm/lvm.conf left unchanged (global_filter edit failed validation); add r|/dev/nbd.*| to devices/global_filter by hand" >&2
  fi
fi
