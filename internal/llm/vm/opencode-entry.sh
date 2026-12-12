#!/usr/bin/env bash
# Writes opencode's config for the local model, then runs opencode with the
# arguments given. LLM_URL is an OpenAI-compatible base; LLM_MODEL a model
# it serves.
set -euo pipefail
: "${LLM_URL:?}" "${LLM_MODEL:?}"
mkdir -p ~/.config/opencode
cat > ~/.config/opencode/opencode.json <<JSON
{
  "\$schema": "https://opencode.ai/config.json",
  "provider": {
    "local": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "local model on the VM",
      "options": { "baseURL": "$LLM_URL" },
      "models": { "$LLM_MODEL": { "name": "$LLM_MODEL" } }
    }
  },
  "model": "local/$LLM_MODEL",
  "small_model": "local/$LLM_MODEL",
  "autoupdate": false,
  "share": "disabled"
}
JSON
exec opencode "$@"
