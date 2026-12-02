#!/bin/sh
set -eu
exec /run/gt-python-runtime/bin/python3 /run/gt-cli-tools/codex_app_server_client.py "$@"
