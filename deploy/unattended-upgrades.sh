#!/usr/bin/env bash
# Turns on unattended security upgrades in every running LXC on the given nodes (re-runnable; run it
# again after adding containers). Containers without apt are skipped. VMs set this up themselves
# (the dockerfile-agent repository's docker-host.sh does it for Docker hosts).
#   NODES="pve1 pve2 ..." deploy/unattended-upgrades.sh        (SSH aliases or addresses for root)
# Env: EXCLUDE ("vmid ..." to leave alone)
set -euo pipefail
: "${NODES:?set NODES='pve1 pve2 ...'}"
HERE=$(cd "$(dirname "$0")" && pwd)
failed=0
for host in $NODES; do
  out=$(ssh "$host" "script=\$(cat)
    for ct in \$(pct list | awk 'NR>1 && \$2==\"running\" {print \$1}'); do
      case ' ${EXCLUDE:-} ' in *\" \$ct \"*) echo \"\$ct excluded\"; continue;; esac
      name=\$(pct config \$ct | sed -n 's/^hostname: //p')
      res=\$(pct exec \$ct -- sh -c \"\$script\" 2>&1 | tail -1)
      echo \"\$ct \$name \$res\"
    done" < "$HERE/lxc/enable-unattended-upgrades.sh")
  while read -r line; do
    [[ -n "$line" ]] || continue
    echo "  $host: ${line/@@/}"
    [[ "$line" == *@@FAIL* ]] && failed=1
  done <<<"$out"
done
exit $failed
