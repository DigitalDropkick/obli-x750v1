#!/usr/bin/env bash
# ship.sh — push and deploy go together, always.
#   RouterDash: build, commit if dirty, push origin main
#   x750v1:     copy the fresh RouterDash build, commit if changed, push obli
#   router:     deploy the exact pushed commit, then verify installed == pushed
# Usage: scripts/ship.sh [commit message]   |   scripts/ship.sh verify
set -Eeuo pipefail

ACER=astro@100.111.222.8
TARGET=root@10.0.0.152
BRANCH=merge-4.2.1
RD=$HOME/projects/RouterDash
X=$HOME/projects/x750v1
FILES="files/usr/libexec/ddk-console files/usr/libexec/ddk-lane files/usr/libexec/ddk-send-fieldstation files/usr/libexec/ddk-handshake-capture files/usr/libexec/ddk-target-capture files/usr/libexec/ddk-cycle-scan files/usr/libexec/ddk-hop-capture files/usr/libexec/ddk-pmkid-capture files/usr/libexec/ddk-continuous-collect files/usr/libexec/ddk-input-sealer files/usr/libexec/ddk-raw-segments files/usr/libexec/ddk-nas-export files/usr/libexec/ddk-wireless-restore files/usr/libexec/ddk-lan-clients files/usr/libexec/ddk-live-reader files/usr/libexec/ddk-ie-parse files/usr/libexec/ddk_wireless.py files/usr/libexec/ddk-v3-worker files/www/luci-static/resources/ddk/routerdash.html"

verify() {
  cd "$X"
  local sha paths rp lh rh fail=0
  sha=$(git rev-parse HEAD)
  paths=""
  for f in $FILES; do paths="$paths /${f#files/}"; done
  ssh "$ACER" "sshpass -f ~/.router-pass ssh -o StrictHostKeyChecking=no $TARGET 'sha256sum $paths'" 2>/dev/null \
    | grep -v WARNING > /tmp/x750v1-remote-sums.txt || true
  for f in $FILES; do
    lh=$(git show "HEAD:$f" | sha256sum | cut -d' ' -f1)
    rp="/${f#files/}"
    rh=$(awk -v p="$rp" '$2==p {print $1}' /tmp/x750v1-remote-sums.txt)
    if [ "$lh" = "$rh" ]; then echo "ok       $rp"; else echo "MISMATCH $rp local=$lh remote=$rh"; fail=1; fi
  done
  [ "$fail" -eq 0 ] || { echo "DEPLOYED != PUSHED ($sha)" >&2; exit 1; }
  echo "VERIFIED: router matches pushed $sha"
}

if [ "${1:-}" = "verify" ]; then verify; exit 0; fi

cd "$RD"
npm run build >/dev/null
if ! git diff --quiet || ! git diff --cached --quiet; then
  git add -A
  git commit -qm "${1:-chore: RouterDash build}"
fi
git push -q origin main
RD_SHA=$(git rev-parse --short HEAD)
cp dist/standalone/index.html "$X/files/www/luci-static/resources/ddk/routerdash.html"

cd "$X"
if ! git diff --quiet -- files/www/luci-static/resources/ddk/routerdash.html; then
  git add files/www/luci-static/resources/ddk/routerdash.html
  git commit -qm "build: RouterDash $RD_SHA"
fi
if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "x750v1 has uncommitted changes outside the RouterDash build; commit them first." >&2
  git status --short >&2
  exit 1
fi
git push -q obli "$BRANCH"
SHA=$(git rev-parse HEAD)
REMOTE=$(git ls-remote obli "refs/heads/$BRANCH" | cut -f1)
[ "$SHA" = "$REMOTE" ] || { echo "push did not land: local $SHA remote $REMOTE" >&2; exit 1; }

tar --exclude=.git --exclude='*/__pycache__' --exclude='*/__pycache__/*' --exclude='*.pyc' -czf /tmp/x750v1-ship.tgz .
scp -q /tmp/x750v1-ship.tgz "$ACER:/tmp/"
ssh "$ACER" "set -e; rm -rf ~/x750v1-deploy-new; mkdir -p ~/x750v1-deploy-new; tar -xzf /tmp/x750v1-ship.tgz -C ~/x750v1-deploy-new; cd ~/x750v1-deploy-new; git init -q; git add -A; git -c user.email=riff@ddk -c user.name=riff commit -qm $SHA; DDK_TARGET=$TARGET sshpass -f ~/.router-pass ./deploy.sh > /tmp/deploy.log 2>&1 || { tail -25 /tmp/deploy.log; exit 1; }; tail -3 /tmp/deploy.log"

verify
echo "SHIPPED $SHA (RouterDash $RD_SHA) — pushed, deployed, verified"
