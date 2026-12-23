#!/usr/bin/env bash

# Start a SPIRE Server and Agent and run the integration tests.
# Only works on Linux, on x86_64 or arm64, and only with --yes as the first argument.
# Any further arguments go to Gradle.

set -euf -o pipefail

export SPIFFE_ENDPOINT_SOCKET="unix:/tmp/spire-agent/public/api.sock"

# CONTRIBUTING.md names the folder this version unpacks into.
spire_version="1.16.0"
spire_folder="spire-${spire_version}"

platform="$(uname -sm)"
case "${platform}" in
  "Linux x86_64" | "Linux amd64") spire_arch="amd64" ;;
  "Linux aarch64" | "Linux arm64") spire_arch="arm64" ;;
  *)
    echo "integration-tests.sh supports only Linux on x86_64 or arm64, not ${platform}. Nothing was changed." >&2
    exit 1
    ;;
esac

if [ "${1:-}" != "--yes" ]; then
  cat >&2 <<EOF
integration-tests.sh is written for CI. Nothing was changed. On this machine, it would:
- download SPIRE and unpack it into ${PWD}/${spire_folder}
- run a SPIRE server and agent, with their sockets and logs in /tmp/spire-server and /tmp/spire-agent
- when it ends, even after a failure, kill every spire-server and spire-agent process with SIGKILL,
  not only its own, and delete the API sockets in those two folders and the ${spire_folder} folder
To accept this, run it again with --yes.
EOF
  exit 1
fi
shift

spire_server_log_file="/tmp/spire-server/server.log"
spire_agent_log_file="/tmp/spire-agent/agent.log"

function cleanup() {
  killall -9 spire-agent || true
  killall -9 spire-server || true
  rm -f /tmp/spire-server/private/api.sock
  rm -f /tmp/spire-agent/public/api.sock
  rm -rf ${spire_folder}
}

# Runs on every exit from here on, so the checks above must stay before it.
trap cleanup EXIT

# Install and run a SPIRE server
curl -s -N -L https://github.com/spiffe/spire/releases/download/v${spire_version}/spire-${spire_version}-linux-${spire_arch}-musl.tar.gz | tar xz
pushd "${spire_folder}"
mkdir -p /tmp/spire-server
bin/spire-server run -config conf/server/server.conf > "${spire_server_log_file}" 2>&1 &

spire_server_started=0
for i in {1..10}
do
    if bin/spire-server healthcheck  >/dev/null 2>&1; then
        spire_server_started=1
        break
    fi
    sleep 1
done

if [ ${spire_server_started} -ne 1 ]; then
    cat ${spire_server_log_file} >&2
    echo 'SPIRE Server failed to start' >&2
    exit 1
fi

# Generate token and run Spire Agent
agent_id="spiffe://example.org/myagent"
bin/spire-server token generate -spiffeID ${agent_id} > token
cut -d ' ' -f 2 token > token_stripped
mkdir -p /tmp/spire-agent
bin/spire-agent run -config conf/agent/agent.conf -joinToken "$(< token_stripped)" > "${spire_agent_log_file}" 2>&1 &

spire_agent_started=0
for i in {1..10}
do
    if bin/spire-agent healthcheck  >/dev/null 2>&1; then
        spire_agent_started=1
        break
    fi
    sleep 1
done

if [ ${spire_agent_started} -ne 1 ]; then
    cat ${spire_agent_log_file} >&2
    echo 'SPIRE Agent failed to start' >&2
    exit 1
fi

# Register the workload through UID with the SPIFFE ID "spiffe://example.org/myservice".
# A short X.509-SVID TTL lets the provider tests observe SVID rotation.
bin/spire-server entry create -parentID ${agent_id} -spiffeID spiffe://example.org/myservice -selector unix:uid:$(id -u) \
  -x509SVIDTTL 60
sleep 10  # this value is derived from the default Agent sync interval
popd

# Run only the integration tests (java-spiffe-core and java-spiffe-provider). Without --rerun, Gradle skips
# them when no code changed, because it can't see that SPIRE is new.
./gradlew integrationTest --rerun "$@"
