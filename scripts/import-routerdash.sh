#!/usr/bin/env bash
set -Eeuo pipefail
project_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dashboard_root="${ROUTERDASH_ROOT:-$project_root/../RouterDash}"
cd "$dashboard_root"
npm ci
npm test
cp dist/standalone/index.html "$project_root/files/www/luci-static/resources/ddk/routerdash.html"
sha256sum dist/standalone/index.html "$project_root/files/www/luci-static/resources/ddk/routerdash.html"
