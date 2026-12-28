#!/usr/bin/env bash
# Publishes the recording made by CI to the demo-media branch of this repository.
# Run from the checkout, after record.py and render.py have written hullbox-demo.*.
set -euo pipefail
files=(hullbox-demo.mp4 hullbox-demo.gif hullbox-demo.cast hullbox-demo.txt)
stage=$(mktemp -d)
cp "${files[@]}" "$stage/"
printf 'Recorded by CI: https://github.com/%s/actions/runs/%s (commit %s)\n' \
  "$GITHUB_REPOSITORY" "$GITHUB_RUN_ID" "$GITHUB_SHA" > "$stage/RUN.txt"
wt="$stage/wt"
if git fetch --depth=1 origin demo-media; then
  git worktree add --detach "$wt" FETCH_HEAD
else
  git worktree add --detach "$wt"
  git -C "$wt" switch --orphan demo-media
fi
cd "$wt"
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
cp "$stage"/hullbox-demo.* "$stage"/RUN.txt .
git add "${files[@]}" RUN.txt
git commit -m "Terminal demo recorded by CI run $GITHUB_RUN_ID"
git push origin HEAD:demo-media
