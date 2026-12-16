#!/usr/bin/env bash
# Declarative topic setup. Idempotent (--if-not-exists). Partition key per topic is documented
# in docs/kafka-topics.md. Every main topic has a .dlq twin so failed events are never dropped.
set -euo pipefail
B="${BOOTSTRAP:-localhost:9092}"
K=/opt/kafka/bin/kafka-topics.sh

# name:partitions:retention_ms
TOPICS=(
  "raw.security.events:6:604800000"         # 7d - replay window for re-normalization
  "normalized.security.events:6:604800000"
  "network.telemetry:6:259200000"           # 3d - highest volume
  "authentication.events:3:604800000"
  "suspicious.activities:3:1209600000"      # 14d
  "threat.alerts:3:2592000000"              # 30d
  "incident.events:1:2592000000"            # 1 partition: strict ordering of incident lifecycle
)

for t in "${TOPICS[@]}"; do
  IFS=: read -r name parts ret <<<"$t"
  $K --bootstrap-server "$B" --create --if-not-exists --topic "$name" \
     --partitions "$parts" --replication-factor 1 --config retention.ms="$ret" --config min.insync.replicas=1
  $K --bootstrap-server "$B" --create --if-not-exists --topic "$name.dlq" \
     --partitions 1 --replication-factor 1 --config retention.ms=2592000000
done
echo "Topics:"; $K --bootstrap-server "$B" --list
