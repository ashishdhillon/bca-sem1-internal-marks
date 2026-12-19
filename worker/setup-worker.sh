#!/bin/bash
set -e
cd "$(dirname "$0")"

if [ ! -f ".dek.secret" ]; then
  echo "Error: worker/.dek.secret not found."
  exit 1
fi

echo "1) Logging into Cloudflare (free account, opens browser if needed)..."
npx -y wrangler whoami >/dev/null 2>&1 || npx -y wrangler login

echo "2) Creating Cloudflare KV namespace (PORTAL_KV)..."
KV_OUT=$(npx -y wrangler kv namespace create PORTAL_KV 2>&1 || true)
KV_ID=$(echo "$KV_OUT" | grep -oE '[0-9a-f]{32}' | head -n 1)
if [ -z "$KV_ID" ]; then
  KV_ID=$(npx -y wrangler kv namespace list | grep -A2 'PORTAL_KV' | grep -oE '[0-9a-f]{32}' | head -n 1)
fi
if [ -z "$KV_ID" ]; then
  echo "Could not auto-detect KV ID. Output was:"
  echo "$KV_OUT"
  exit 1
fi
sed -i '' "s/REPLACE_WITH_KV_ID/$KV_ID/g" wrangler.toml
echo "   KV ID: $KV_ID"

echo "3) Deploying Worker..."
DEPLOY_OUT=$(npx -y wrangler deploy 2>&1)
echo "$DEPLOY_OUT"
WORKER_URL=$(echo "$DEPLOY_OUT" | grep -oE 'https://[a-zA-Z0-9._-]+\.workers\.dev' | head -n 1)

echo "4) Uploading Worker secrets (DATA_KEY_B64, TOKEN_SECRET, ADMIN_PASSWORD)..."
cat .dek.secret | npx -y wrangler secret put DATA_KEY_B64
openssl rand -hex 32 | npx -y wrangler secret put TOKEN_SECRET
read -rsp "Enter Admin password (for username 'admin'): " ADMIN_PW
echo ""
printf "%s" "$ADMIN_PW" | npx -y wrangler secret put ADMIN_PASSWORD

if [ -n "$WORKER_URL" ]; then
  echo "5) Wiring $WORKER_URL into ../index.html..."
  python3 - "$WORKER_URL" << 'PYEOF'
import sys
url = sys.argv[1]
p = '../index.html'
with open(p, 'r', encoding='utf-8') as f:
    s = f.read()
s = s.replace("const API_BASE = '';", f"const API_BASE = '{url}';", 1)
with open(p, 'w', encoding='utf-8') as f:
    f.write(s)
PYEOF
  echo ""
  echo "Done! Worker live at: $WORKER_URL"
  echo "Now run: cd .. && git add index.html && git commit -m 'Connect auth & hop graph Worker' && git push"
fi
