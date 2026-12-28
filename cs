#!/bin/sh
host=dotnet
if ! command -v dotnet >/dev/null 2>&1; then
    host="${DOTNET_ROOT:-$HOME/.dotnet}/dotnet"
fi
exec "$host" "$(dirname "$0")/src/Incursa.OpenAI.CodexSecurity.Cli/bin/Release/net10.0/codex-security.dll" "$@"
