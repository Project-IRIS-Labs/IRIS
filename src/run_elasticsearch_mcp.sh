#!/usr/bin/env bash
set -euo pipefail

: "${IRIS_ES_URL:=http://127.0.0.1:9200}"
: "${IRIS_ES_API_KEY_FILE:=./private/mcp_api_key}"
: "${ELASTICSEARCH_MCP_BIN:=elasticsearch-mcp}"

if [[ ! -r "$IRIS_ES_API_KEY_FILE" ]]; then
  echo "Elasticsearch API key file is not readable: $IRIS_ES_API_KEY_FILE" >&2
  exit 1
fi

export ES_URL="$IRIS_ES_URL"
export ES_API_KEY="$(<"$IRIS_ES_API_KEY_FILE")"
exec "$ELASTICSEARCH_MCP_BIN" stdio

