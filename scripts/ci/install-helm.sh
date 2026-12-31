#!/bin/sh
set -eu

helm_bin_dir="${1:?Usage: install-helm.sh BIN_DIR}"
helm_version=v4.3.0
helm_sha256=86584a54def73570558f66f5111cc53dfed56689637ae32c1201205d494f54fb

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64|Linux/amd64) ;;
  *) printf '%s\n' 'The CI Helm installer requires Linux amd64.' >&2; exit 1 ;;
esac

helm_download_dir="$(mktemp -d)"
trap 'rm -rf -- "$helm_download_dir"' EXIT HUP INT TERM
helm_archive="$helm_download_dir/helm.tar.gz"
curl --fail --silent --show-error --location --retry 2 \
  --connect-timeout 15 --max-time 120 \
  "https://get.helm.sh/helm-${helm_version}-linux-amd64.tar.gz" \
  --output "$helm_archive"
printf '%s  %s\n' "$helm_sha256" "$helm_archive" | sha256sum --check --status
tar -xzf "$helm_archive" -C "$helm_download_dir" linux-amd64/helm
mkdir -p -- "$helm_bin_dir"
install -m 0755 "$helm_download_dir/linux-amd64/helm" "$helm_bin_dir/helm"
"$helm_bin_dir/helm" version --short
