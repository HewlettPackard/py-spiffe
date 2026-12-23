#!/usr/bin/env bash

SCRIPT_DIR=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )

# Constants
# CONTRIBUTING.md names the folder this version unpacks into.
spire_version="1.16.0"
spire_folder="spire-${spire_version}"
spire_server_log_file="/tmp/spire-server/server.log"
spire_agent_log_file="/tmp/spire-agent/agent.log"
# Join-token alias used as the parent of workload entries, not the attested agent ID.
agent_id="spiffe://example.org/myagent"

platform="$(uname -sm)"
if [ "${platform}" != "Linux x86_64" ]; then
  echo "run-spire.sh supports only Linux x86_64, not ${platform}. Nothing was changed." >&2
  exit 1
fi

if [ "${1:-}" != "--yes" ]; then
  cat >&2 <<EOF
run-spire.sh is written for CI. Nothing was changed. On this machine, it would:
- download SPIRE and unpack it into ${PWD}/${spire_folder}
- write to /tmp/spire-server and /tmp/spire-agent
- start a SPIRE server and agent, register test workloads and leave both running
To accept this, run it again with --yes.
EOF
  exit 1
fi

# Helper function to wait for a service to be available
function wait_for_service() {
  local command="$1"
  local description="$2"
  local log_file="$3"

  for i in {1..10}; do
    if ${command} >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done

  [ -n "${log_file}" ] && cat ${log_file} >&2
  echo "${description} failed to start" >&2
  exit 1
}

# Main script starts here
set -euf -o pipefail

# Install and run a SPIRE server
curl -s -N -L https://github.com/spiffe/spire/releases/download/v${spire_version}/spire-${spire_version}-linux-amd64-musl.tar.gz | tar xz
pushd "${spire_folder}"
mkdir -p /tmp/spire-server
bin/spire-server run -config conf/server/server.conf > "${spire_server_log_file}" 2>&1 &
wait_for_service "bin/spire-server healthcheck" "SPIRE Server" "${spire_server_log_file}"

cp "${SCRIPT_DIR}/agent.conf" "conf/agent/agent.conf"

# Run the SPIRE agent with the joint token
bin/spire-server token generate -spiffeID ${agent_id} > token
cut -d ' ' -f 2 token > token_stripped
mkdir -p /tmp/spire-agent
bin/spire-agent run -config conf/agent/agent.conf -joinToken "$(< token_stripped)" > "${spire_agent_log_file}" 2>&1 &
wait_for_service "bin/spire-agent healthcheck" "SPIRE Agent" "${spire_agent_log_file}"

# Register workloads
for service_hint in "myservice:internal" "myservice2:external"; do
  service="${service_hint%%:*}"
  hint="${service_hint#*:}"
  echo "Creating entry for '${service}' with hint '${hint}'"
  bin/spire-server entry create -parentID ${agent_id} -spiffeID spiffe://example.org/${service} -selector unix:uid:$(id -u) -x509SVIDTTL 5 -hint "${hint}"
done

uid=$(id -u)
# The UID in the test has to match this, so take the current UID and add 1
uid_plus_one=$((uid + 1))
echo "Creating entry for 'different-service'"
bin/spire-server entry create -parentID ${agent_id} -spiffeID spiffe://example.org/different-process -selector unix:uid:${uid_plus_one}
sleep 10  # Derived from the default Agent sync interval

popd
