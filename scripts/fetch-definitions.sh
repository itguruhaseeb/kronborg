#!/usr/bin/env bash
# Downloads the published API definitions used in docs/benchmarks.md into a directory.
set -euo pipefail
dir=${1:?usage: fetch-definitions.sh <directory>}
mkdir -p "$dir"
raw=https://raw.githubusercontent.com
get() { curl -fsSL --retry 3 -o "$dir/$1" "$raw/$2"; }
get github.json github/rest-api-description/main/descriptions/api.github.com/api.github.com.json &
get stripe.json stripe/openapi/master/openapi/spec3.json &
get kubernetes.json kubernetes/kubernetes/master/api/openapi-spec/swagger.json &
get petstore.yaml swagger-api/swagger-petstore/master/src/main/resources/openapi.yaml &
get digitalocean.yaml APIs-guru/openapi-directory/main/APIs/digitalocean.com/2.0/openapi.yaml &
get slack.yaml APIs-guru/openapi-directory/main/APIs/slack.com/1.7.0/openapi.yaml &
wait
if command -v sha256sum >/dev/null; then sha256sum "$dir"/*; else shasum -a 256 "$dir"/*; fi
