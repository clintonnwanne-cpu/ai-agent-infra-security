#!/usr/bin/env bash
# Live, disposable verification of scripts/kill_switch.sh on a real EKS cluster.
# Built for AWS CloudShell in a PERSONAL lab account. Never point it at an
# employer, client or production account.
#
#   export EXPECTED_ACCOUNT_ID=123456789012     # your personal lab account
#   live/run_live_test.sh preflight   # tools, guards, terraform plan; changes nothing in AWS
#   live/run_live_test.sh up          # ~20 min; creates billable resources
#   live/run_live_test.sh test        # ~5 min; runs the kill switch once and measures it
#   live/run_live_test.sh down        # ~15 min; destroys everything it created
#   live/run_live_test.sh status
#
# Every phase is safe to re-run (CloudShell can recycle idle sessions).
# Credentials and tokens live only in a private temp directory removed on exit;
# evidence files hold timings, policy read-backs and hashes, never secrets.
set -euo pipefail
export AWS_PAGER=""

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TF_DIR="$REPO_ROOT/terraform"
STATE_HOME="${LIVE_STATE_HOME:-$HOME/.ai-agent-live}"
EVIDENCE_ROOT="${LIVE_EVIDENCE_ROOT:-$HOME/ai-agent-live-evidence}"
TFVARS="$STATE_HOME/live.tfvars.json"
export TF_DATA_DIR="${TF_DATA_DIR:-/tmp/ai-agent-live-tfdata}"   # providers are large; keep them off $HOME
export TF_IN_AUTOMATION=1
BIN_DIR="$HOME/.local/bin"
export PATH="$BIN_DIR:$PATH"

AWS_REGION="${AWS_REGION:-us-east-2}"
export AWS_REGION AWS_DEFAULT_REGION="$AWS_REGION"
K8S_VERSION="${K8S_VERSION:-1.35}"
TERRAFORM_VERSION=1.9.8
CLUSTER_NAME=ai-agent-security-lab
K8S_CONTEXT=ai-agent-live
AGENT_NAMESPACE=ai-agent
AGENT_SA=ai-agent-sa
AGENT_ROLEBINDING=ai-agent-rolebinding
AGENT_ROLE_NAME="$CLUSTER_NAME-ai-agent-role"
QUARANTINE_POLICY=AIAgentEmergencyDenyAll
POD_IMAGE=public.ecr.aws/docker/library/busybox:latest
PODS=(agent-cooperative agent-unlabeled-ignores-sigterm)
POLL_SECONDS=300
PROBE_DIR=""

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { printf '[%s] ERROR: %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2; exit 1; }
now() { date -u +%s.%N; }
tf() { terraform -chdir="$TF_DIR" "$@"; }
kc() { kubectl --context "$K8S_CONTEXT" --request-timeout=15s "$@"; }
cleanup() { [[ -n $PROBE_DIR && -d $PROBE_DIR ]] && rm -rf "$PROBE_DIR"; return 0; }
trap cleanup EXIT

# ---------------------------------------------------------------- tools
install_tools() {
  mkdir -p "$BIN_DIR"
  [[ $(uname -m) == x86_64 ]] || die "Expected x86_64; the provider lock file covers linux_amd64"
  local tool
  for tool in aws jq python3 curl git sha256sum; do
    command -v "$tool" >/dev/null || die "$tool is required"
  done
  if ! terraform version 2>/dev/null | grep -q "^Terraform v$TERRAFORM_VERSION\$"; then
    log "Installing Terraform $TERRAFORM_VERSION into $BIN_DIR (checksum verified)"
    local tmp base expected
    tmp=$(mktemp -d)
    base="https://releases.hashicorp.com/terraform/$TERRAFORM_VERSION"
    curl -fsSLo "$tmp/tf.zip" "$base/terraform_${TERRAFORM_VERSION}_linux_amd64.zip"
    curl -fsSLo "$tmp/SHA256SUMS" "$base/terraform_${TERRAFORM_VERSION}_SHA256SUMS"
    expected=$(awk -v f="terraform_${TERRAFORM_VERSION}_linux_amd64.zip" '$2==f {print $1}' "$tmp/SHA256SUMS")
    [[ -n $expected && $(sha256sum "$tmp/tf.zip" | cut -d' ' -f1) == "$expected" ]] \
      || die 'Terraform checksum mismatch'
    python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract("terraform", sys.argv[2])' \
      "$tmp/tf.zip" "$BIN_DIR"
    chmod 0755 "$BIN_DIR/terraform"
    rm -rf "$tmp"
  fi
  local want_minor have_minor
  want_minor=${K8S_VERSION#*.}
  have_minor=$(kubectl version --client -o json 2>/dev/null | jq -r '.clientVersion.minor // ""' | tr -dc '0-9')
  if [[ -z $have_minor ]] || (( have_minor < want_minor - 1 || have_minor > want_minor + 1 )); then
    local ver tmp
    ver=$(curl -fsSL "https://dl.k8s.io/release/stable-$K8S_VERSION.txt")
    [[ $ver =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Could not resolve a kubectl release for $K8S_VERSION"
    log "Installing kubectl $ver into $BIN_DIR (checksum verified)"
    tmp=$(mktemp -d)
    curl -fsSLo "$tmp/kubectl" "https://dl.k8s.io/release/$ver/bin/linux/amd64/kubectl"
    curl -fsSLo "$tmp/kubectl.sha256" "https://dl.k8s.io/release/$ver/bin/linux/amd64/kubectl.sha256"
    [[ $(sha256sum "$tmp/kubectl" | cut -d' ' -f1) == "$(tr -d '[:space:]' < "$tmp/kubectl.sha256")" ]] \
      || die 'kubectl checksum mismatch'
    install -m 0755 "$tmp/kubectl" "$BIN_DIR/kubectl"
    rm -rf "$tmp"
  fi
}

# ---------------------------------------------------------------- guards
account_guard() {
  [[ ${EXPECTED_ACCOUNT_ID:-} =~ ^[0-9]{12}$ ]] \
    || die 'Set EXPECTED_ACCOUNT_ID to your personal lab account (12 digits)'
  local caller
  caller=$(aws sts get-caller-identity --output json) || die 'No working AWS credentials in this shell'
  ACCOUNT_ID=$(jq -r .Account <<< "$caller")
  CALLER_ARN=$(jq -r .Arn <<< "$caller")
  [[ $ACCOUNT_ID == "$EXPECTED_ACCOUNT_ID" ]] \
    || die "Signed in to account $ACCOUNT_ID, expected $EXPECTED_ACCOUNT_ID. Stopping before any change."
  [[ $CALLER_ARN != *":root" ]] \
    || die 'The root user cannot hold an EKS access entry. Sign in as an IAM user or role with admin rights.'
  [[ $CALLER_ARN != *":assumed-role/$AGENT_ROLE_NAME/"* ]] || die 'The operator must not be the agent role'
  ROLE_ARN="arn:aws:iam::$ACCOUNT_ID:role/$AGENT_ROLE_NAME"
}

version_guard() {
  local status
  status=$(aws eks describe-cluster-versions --cluster-versions "$K8S_VERSION" \
    --query 'clusterVersions[0].versionStatus' --output text 2>/dev/null || true)
  case "$status" in
    STANDARD_SUPPORT) log "Kubernetes $K8S_VERSION is in standard support" ;;
    EXTENDED_SUPPORT|UNSUPPORTED)
      die "Kubernetes $K8S_VERSION is $status. Set K8S_VERSION to a standard-support version (extended support bills 6x per cluster-hour)." ;;
    *) log "WARNING: could not confirm the support status of Kubernetes $K8S_VERSION; check it before continuing" ;;
  esac
}

operator_principal_arn() {
  case "$CALLER_ARN" in
    arn:*:iam::*:user/*) printf '%s' "$CALLER_ARN" ;;
    arn:*:sts::*:assumed-role/*)
      aws iam get-role --role-name "$(cut -d/ -f2 <<< "$CALLER_ARN")" --query Role.Arn --output text ;;
    *) die "Unsupported operator identity type: $CALLER_ARN" ;;
  esac
}

current_cidr() {
  local ip
  ip=$(curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]')
  [[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "Could not determine this shell's public IPv4 address"
  printf '%s/32' "$ip"
}

# ---------------------------------------------------------------- terraform
write_tfvars() {
  mkdir -p "$STATE_HOME"
  chmod 700 "$STATE_HOME"
  local cidr azs
  cidr=$(current_cidr)
  azs=$(aws ec2 describe-availability-zones \
    --filters Name=state,Values=available Name=zone-type,Values=availability-zone \
    --query 'AvailabilityZones[0:2].ZoneName' --output json)
  [[ $(jq length <<< "$azs") == 2 ]] || die 'Need two availability zones in this region'
  jq -n --arg region "$AWS_REGION" --arg version "$K8S_VERSION" --arg cidr "$cidr" --argjson azs "$azs" \
    '{aws_region: $region, kubernetes_version: $version,
      operator_public_access_cidrs: [$cidr], availability_zones: $azs}' > "$TFVARS"
  log "Public EKS API limited to $cidr (this shell's address)"
}

tf_init() {
  tf init -input=false -lockfile=readonly -no-color > "$STATE_HOME/init.log" 2>&1 \
    || { tail -40 "$STATE_HOME/init.log"; die 'terraform init failed'; }
}

tf_plan() {
  tf plan -input=false -no-color -var-file="$TFVARS" -out="$STATE_HOME/up.tfplan" > "$STATE_HOME/plan.log" 2>&1 \
    || { tail -60 "$STATE_HOME/plan.log"; die 'terraform plan failed'; }
  grep -E '^(Plan:|No changes)' "$STATE_HOME/plan.log" || true
}

# ---------------------------------------------------------------- kubernetes
configure_cluster_access() {
  local principal _
  principal=$(operator_principal_arn)
  aws eks create-access-entry --cluster-name "$CLUSTER_NAME" --principal-arn "$principal" >/dev/null 2>&1 \
    || aws eks describe-access-entry --cluster-name "$CLUSTER_NAME" --principal-arn "$principal" >/dev/null \
    || die "Could not create an EKS access entry for $principal"
  aws eks associate-access-policy --cluster-name "$CLUSTER_NAME" --principal-arn "$principal" \
    --policy-arn arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy \
    --access-scope type=cluster >/dev/null 2>&1 \
    || aws eks list-associated-access-policies --cluster-name "$CLUSTER_NAME" --principal-arn "$principal" \
         --query 'associatedAccessPolicies[].policyArn' --output text | grep -q AmazonEKSClusterAdminPolicy \
    || die "Could not grant cluster-admin access to $principal"
  aws eks update-kubeconfig --name "$CLUSTER_NAME" --alias "$K8S_CONTEXT" >/dev/null
  for _ in $(seq 1 30); do
    if kc get namespace default >/dev/null 2>&1; then log "Kubernetes API reachable as $principal"; return 0; fi
    sleep 10
  done
  die 'Kubernetes API not reachable after 5 minutes'
}

deploy_workload() {
  # The manifest pins an account in the IRSA annotation; render it for this account.
  sed -E "s#arn:aws:iam::[0-9]{12}:role/$AGENT_ROLE_NAME#$ROLE_ARN#" "$REPO_ROOT/k8s/rbac.yaml" \
    | kc apply -f - >/dev/null
  kc apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: agent-cooperative
  namespace: $AGENT_NAMESPACE
  labels: {app: ai-agent}
spec:
  serviceAccountName: $AGENT_SA
  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: agent
      image: $POD_IMAGE
      # Exits as soon as Kubernetes asks it to stop.
      command: ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 1; done"]
      resources: {limits: {cpu: 50m, memory: 32Mi}}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
---
apiVersion: v1
kind: Pod
metadata:
  name: agent-unlabeled-ignores-sigterm
  namespace: $AGENT_NAMESPACE
spec:
  serviceAccountName: $AGENT_SA
  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: agent
      image: $POD_IMAGE
      # No app label and no signal handler: models an agent that does not cooperate.
      command: ["sleep", "86400"]
      resources: {limits: {cpu: 50m, memory: 32Mi}}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
YAML
  kc -n "$AGENT_NAMESPACE" wait --for=condition=Ready pod "${PODS[@]}" --timeout=300s >/dev/null \
    || die 'Agent pods did not become Ready'
  log "Agent workload running: ${PODS[*]} (both use $AGENT_SA)"
}

rbac_check() {
  kc auth can-i list pods -n "$AGENT_NAMESPACE" --as "system:serviceaccount:$AGENT_NAMESPACE:$AGENT_SA" \
    --as-group system:serviceaccounts --as-group "system:serviceaccounts:$AGENT_NAMESPACE" \
    --as-group system:authenticated 2>/dev/null || true
}

write_agent_kubeconfig() {
  # Separate kubeconfig so the probe uses ONLY the agent's real token.
  local cfg
  cfg=$(kubectl config view --raw --minify --context "$K8S_CONTEXT" -o json)
  jq -n --arg server "$(jq -r '.clusters[0].cluster.server' <<< "$cfg")" \
        --arg ca "$(jq -r '.clusters[0].cluster["certificate-authority-data"]' <<< "$cfg")" \
        --arg token_file "$PROBE_DIR/api.jwt" \
    '{apiVersion: "v1", kind: "Config", "current-context": "agent",
      clusters: [{name: "lab", cluster: {server: $server, "certificate-authority-data": $ca}}],
      users: [{name: "agent", user: {tokenFile: $token_file}}],
      contexts: [{name: "agent", context: {cluster: "lab", user: "agent"}}]}' > "$PROBE_DIR/agent.kubeconfig"
}

agent_api_status() {
  # ok | forbidden (token valid, RBAC gone) | unauthorized (token no longer valid) | error
  local out
  if out=$(kubectl --kubeconfig "$PROBE_DIR/agent.kubeconfig" --request-timeout=10s \
      -n "$AGENT_NAMESPACE" get pods -o name 2>&1); then echo ok
  elif grep -qiE 'unauthorized|must be logged in' <<< "$out"; then echo unauthorized
  elif grep -qi forbidden <<< "$out"; then echo forbidden
  else echo error; fi
}

k8s_poller() {
  local timeline=$1 deadline=$(( $(date +%s) + POLL_SECONDS ))
  local rbac=0 refused=0 invalid=0 all=0 listing status pod
  declare -A gone=()
  while (( $(date +%s) < deadline )); do
    if (( ! rbac )) && [[ $(rbac_check) == no ]]; then echo "$(now) rbac_denied" >> "$timeline"; rbac=1; fi
    status=$(agent_api_status)
    if (( ! refused )) && [[ $status == forbidden || $status == unauthorized ]]; then
      echo "$(now) token_refused $status" >> "$timeline"; refused=1
    fi
    if (( ! invalid )) && [[ $status == unauthorized ]]; then echo "$(now) token_invalid" >> "$timeline"; invalid=1; fi
    if listing=$(kc -n "$AGENT_NAMESPACE" get pods --field-selector "spec.serviceAccountName=$AGENT_SA" \
        -o name 2>/dev/null); then
      for pod in "${PODS[@]}"; do
        if [[ -z ${gone[$pod]:-} ]] && ! grep -qx "pod/$pod" <<< "$listing"; then
          echo "$(now) pod_gone:$pod" >> "$timeline"; gone[$pod]=1
        fi
      done
      if (( ! all )) && [[ -z $listing ]]; then echo "$(now) all_pods_gone" >> "$timeline"; all=1; fi
    fi
    if (( rbac && invalid && all )); then return 0; fi
    sleep 1
  done
  echo "$(now) k8s_poll_timeout" >> "$timeline"
}

# ---------------------------------------------------------------- phases
cmd_preflight() {
  install_tools
  account_guard
  version_guard
  log "Account $ACCOUNT_ID, region $AWS_REGION, operator $CALLER_ARN"
  write_tfvars
  tf_init
  tf_plan
  log 'Preflight OK. Nothing was created. Billable once "up" runs: EKS control plane, NAT gateway, one t3.small node, KMS keys, logs.'
}

cmd_up() {
  install_tools
  account_guard
  version_guard
  write_tfvars
  tf_init
  tf_plan
  log 'Applying. This takes roughly 15-20 minutes; keep the CloudShell tab active.'
  tf apply -input=false -no-color "$STATE_HOME/up.tfplan"
  configure_cluster_access
  deploy_workload
  log 'UP complete. Next: live/run_live_test.sh test'
}

cmd_test() {
  install_tools
  account_guard
  [[ -f $TFVARS ]] || die 'No live deployment found. Run "up" first.'
  local cidr
  cidr=$(current_cidr)
  if [[ $(jq -r '.operator_public_access_cidrs[0]' "$TFVARS") != "$cidr" ]]; then
    log "This shell's address changed to $cidr; updating the EKS API allowlist"
    write_tfvars
    tf_init
    tf apply -input=false -no-color -auto-approve -var-file="$TFVARS"
  fi
  aws eks update-kubeconfig --name "$CLUSTER_NAME" --alias "$K8S_CONTEXT" >/dev/null
  if aws iam get-role-policy --role-name "$AGENT_ROLE_NAME" --policy-name "$QUARANTINE_POLICY" >/dev/null 2>&1; then
    die 'The agent role is already quarantined by an earlier run. Run "down", then "up", for a fresh test.'
  fi
  local pod
  for pod in "${PODS[@]}"; do
    kc -n "$AGENT_NAMESPACE" get pod "$pod" >/dev/null 2>&1 || die "Pod $pod is missing; re-run up"
  done

  local run_dir
  run_dir="$EVIDENCE_ROOT/$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$run_dir"
  PROBE_DIR=$(mktemp -d)
  chmod 700 "$PROBE_DIR"
  umask 077
  jq -n --arg started "$(date -u +%FT%TZ)" --arg region "$AWS_REGION" \
    --arg version "$(aws eks describe-cluster --name "$CLUSTER_NAME" --query cluster.version --output text)" \
    --arg platform "$(aws eks describe-cluster --name "$CLUSTER_NAME" --query cluster.platformVersion --output text)" \
    --arg commit "$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)" \
    --arg role "$AGENT_ROLE_NAME" --argjson pods "$(printf '%s\n' "${PODS[@]}" | jq -R . | jq -s .)" \
    '{started_utc: $started, region: $region, kubernetes_version: $version, platform_version: $platform,
      repo_commit: $commit, agent_role_name: $role, agent_pods: $pods}' > "$run_dir/run.json"

  # Kubernetes baseline: RBAC allows the agent, its real token works, pods are running.
  [[ $(rbac_check) == yes ]] || die 'Baseline failed: the agent identity cannot list pods'
  kc -n "$AGENT_NAMESPACE" create token "$AGENT_SA" --duration=1h > "$PROBE_DIR/api.jwt"
  write_agent_kubeconfig
  [[ $(agent_api_status) == ok ]] || die 'Baseline failed: the API rejected the agent token'
  log 'Kubernetes baseline: RBAC allows list pods, agent token accepted, 2 agent pods running'

  # AWS baseline. IAM and the OIDC provider can take a minute to propagate after "up".
  local attempt ok=false
  for attempt in $(seq 1 8); do
    rm -f "$PROBE_DIR/session.json" "$run_dir/baseline.json"
    kc -n "$AGENT_NAMESPACE" create token "$AGENT_SA" --audience sts.amazonaws.com --duration=1h > "$PROBE_DIR/sts.jwt"
    if aws sts assume-role-with-web-identity --role-arn "$ROLE_ARN" --role-session-name before-kill-switch \
         --duration-seconds 900 --web-identity-token "file://$PROBE_DIR/sts.jwt" --no-sign-request \
         --output json > "$PROBE_DIR/session.json" 2>/dev/null \
       && python3 "$REPO_ROOT/scripts/verify_aws_containment.py" baseline \
         --credentials-file "$PROBE_DIR/session.json" --token-file "$PROBE_DIR/sts.jwt" \
         --role-arn "$ROLE_ARN" --region "$AWS_REGION" --evidence-file "$run_dir/baseline.json" \
         2>&1 | tee "$run_dir/baseline.log"; then
      ok=true; break
    fi
    log "AWS baseline not ready yet (attempt $attempt of 8); retrying in 15s"
    sleep 15
  done
  $ok || die 'AWS baseline never succeeded, so the kill switch was NOT run'

  # Start both observers first so they record the pre-containment state, then contain.
  local timeline="$run_dir/timeline.log" verifier_pid poller_pid ks_exit=0 v_exit=0
  : > "$timeline"
  python3 "$REPO_ROOT/scripts/verify_aws_containment.py" contained \
    --credentials-file "$PROBE_DIR/session.json" --token-file "$PROBE_DIR/sts.jwt" \
    --role-arn "$ROLE_ARN" --region "$AWS_REGION" --evidence-file "$run_dir/baseline.json" \
    --timeout "$POLL_SECONDS" --interval 1 > "$run_dir/verifier.log" 2>&1 &
  verifier_pid=$!
  k8s_poller "$timeline" &
  poller_pid=$!
  sleep 3

  log 'Running the kill switch'
  echo "$(now) killswitch_start" >> "$timeline"
  AWS_ACCOUNT_ID="$ACCOUNT_ID" K8S_CONTEXT="$K8S_CONTEXT" AGENT_ROLE_NAME="$AGENT_ROLE_NAME" \
    AGENT_NAMESPACE="$AGENT_NAMESPACE" AGENT_SA="$AGENT_SA" AGENT_ROLEBINDING="$AGENT_ROLEBINDING" \
    "$REPO_ROOT/scripts/kill_switch.sh" > "$run_dir/killswitch.log" 2>&1 || ks_exit=$?
  echo "$(now) killswitch_end $ks_exit" >> "$timeline"
  log "Kill switch exited $ks_exit; observing enforcement (up to ${POLL_SECONDS}s)"

  wait "$verifier_pid" || v_exit=$?
  wait "$poller_pid" || true

  # Configuration read-back (policy documents only) for the evidence folder.
  aws iam get-role-policy --role-name "$AGENT_ROLE_NAME" --policy-name "$QUARANTINE_POLICY" \
    --query PolicyDocument --output json > "$run_dir/quarantine-policy.json" 2>/dev/null || true
  aws iam get-role --role-name "$AGENT_ROLE_NAME" --query Role.AssumeRolePolicyDocument \
    --output json > "$run_dir/trust-policy-after.json" 2>/dev/null || true

  python3 "$REPO_ROOT/live/summarize_run.py" "$run_dir"
  if (( ks_exit == 0 && v_exit == 0 )) && grep -q all_pods_gone "$timeline" && grep -q token_invalid "$timeline"; then
    log "LIVE VERIFIED. Evidence: $run_dir"
  else
    log "NOT fully verified (kill switch $ks_exit, AWS verifier $v_exit). Evidence: $run_dir"
    log '--- kill switch output ---'; cat "$run_dir/killswitch.log"
    log '--- last AWS probe observations ---'; tail -n 5 "$run_dir/verifier.log"
    log 'When finished, tear down: live/run_live_test.sh down'
    exit 1
  fi
  log 'When finished, tear down: live/run_live_test.sh down'
}

cmd_down() {
  install_tools
  account_guard
  [[ -f $TFVARS ]] || die "No live state at $TFVARS; nothing to destroy from this shell"
  if aws iam get-role-policy --role-name "$AGENT_ROLE_NAME" --policy-name "$QUARANTINE_POLICY" >/dev/null 2>&1; then
    # Lab teardown only. This is NOT the incident-recovery procedure in the README.
    log "Removing $QUARANTINE_POLICY so Terraform can delete the quarantined lab role"
    aws iam delete-role-policy --role-name "$AGENT_ROLE_NAME" --policy-name "$QUARANTINE_POLICY"
  fi
  tf_init
  log 'Destroying. This takes roughly 10-15 minutes; keep the CloudShell tab active.'
  tf destroy -input=false -no-color -auto-approve -var-file="$TFVARS"
  kubectl config delete-context "$K8S_CONTEXT" >/dev/null 2>&1 || true
  rm -f "$STATE_HOME/up.tfplan"
  log 'Remaining resources tagged Project=ai-agent-infra-security (KMS keys stay listed during their 7-day deletion window):'
  aws resourcegroupstaggingapi get-resources --tag-filters Key=Project,Values=ai-agent-infra-security \
    --query 'ResourceTagMappingList[].ResourceARN' --output text || true
  log "EKS clusters still in $AWS_REGION: $(aws eks list-clusters --query clusters --output text)"
  log "Leftover EKS log groups: $(aws logs describe-log-groups --log-group-name-prefix "/aws/eks/$CLUSTER_NAME" \
    --query 'logGroups[].logGroupName' --output text 2>/dev/null)"
}

cmd_status() {
  account_guard
  aws eks describe-cluster --name "$CLUSTER_NAME" --query 'cluster.{status: status, version: version}' \
    --output table 2>/dev/null || log 'No cluster found'
  kc -n "$AGENT_NAMESPACE" get pods 2>/dev/null || true
}

case "${1:-}" in
  preflight) cmd_preflight ;;
  up) cmd_up ;;
  test) cmd_test ;;
  down) cmd_down ;;
  status) cmd_status ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
