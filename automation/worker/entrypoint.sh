#!/bin/sh
# Runs inside the worker container. Lives in the read-only image, so the agent
# can't change it. Output contract: /out/result.bundle holds BASE_SHA..HEAD,
# or is absent when there are no new commits.
set -u
cd /work || exit 90
case "${BASE_SHA:-}" in
  [0-9a-f]*) ;;
  *) echo "BASE_SHA missing" >&2; exit 91 ;;
esac

[ -e .venv ] || ln -s /opt/venv .venv

claude --dangerously-skip-permissions -p "$(cat /task/prompt.txt)"
status=$?

rm -f /out/result.bundle
if [ "$(git rev-list --count "$BASE_SHA..HEAD" 2>/dev/null || echo 0)" != "0" ]; then
  git -c core.hooksPath=/dev/null bundle create /out/result.bundle "$BASE_SHA..HEAD" >/out/bundle.log 2>&1
fi
exit $status
