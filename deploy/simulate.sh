#!/usr/bin/env bash
# Deploy examples/secure to a SIMULATED AWS (moto) on your own machine.
# No AWS account, no cost. Proves the "fixed" code is real, working Terraform.
#
#   pip install "moto[server]"   # plus Terraform >= 1.5
#   bash deploy/simulate.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${MOTO_PORT:-5000}"
WORK="$(mktemp -d)"
LOG="$ROOT/deploy/simulate.log"

echo "1/5 Gate check: cloudgate must pass before we deploy"
python3 -m cloudgate "$ROOT/examples/secure"

echo "2/5 Starting simulated AWS on port $PORT"
moto_server -p "$PORT" >"$WORK/moto.log" 2>&1 &
MOTO_PID=$!
trap 'kill $MOTO_PID 2>/dev/null || true; rm -rf "$WORK"' EXIT
for _ in $(seq 1 30); do curl -s "http://localhost:$PORT" >/dev/null && break; sleep 1; done

cp "$ROOT/examples/secure/main.tf" "$WORK/"
cp "$ROOT/deploy/moto_override.tf.txt" "$WORK/moto_override.tf"
sed -i "s/__PORT__/$PORT/g" "$WORK/moto_override.tf"
export AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing AWS_DEFAULT_REGION=us-east-1
export TF_VAR_db_password="simulated-only-$(date +%s)"

cd "$WORK"
echo "3/5 terraform init + apply"
terraform init -input=false -no-color >/dev/null
terraform apply -auto-approve -input=false -no-color | tee "$LOG" | grep -E "Creation complete|Apply complete"

echo "4/5 What now exists in the simulated account"
terraform state list | tee -a "$LOG"

echo "5/5 terraform destroy (clean up)"
terraform destroy -auto-approve -input=false -no-color | grep -E "Destroy complete" | tee -a "$LOG"
