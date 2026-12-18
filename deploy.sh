#!/usr/bin/env bash
set -euo pipefail

REPO_NAME="bca-sem1-internal-marks"
LOGIN=$(gh api user --jq '.login')

echo "Authenticated as: $LOGIN"
echo "Force-pushing clean encrypted commit (removing old plaintext commit from remote)..."
git push --force -u origin main

echo "Switching ${LOGIN}/${REPO_NAME} to public for GitHub Pages..."
gh repo edit "${LOGIN}/${REPO_NAME}" --visibility public --accept-visibility-change-consequences

echo "Enabling GitHub Pages on main branch (/)..."
gh api -X POST "repos/${LOGIN}/${REPO_NAME}/pages" \
  -f build_type=legacy \
  -f source[branch]=main \
  -f source[path]=/ || true

echo ""
echo "Done! Repo: https://github.com/${LOGIN}/${REPO_NAME}"
echo "Live URL (live in ~1-2 min): https://${LOGIN}.github.io/${REPO_NAME}/"
