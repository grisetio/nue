#!/usr/bin/env bash

nue_apply_screen() {
  local key='' scope='' screen=''
  case ${NUE_AGENT:-} in
    '') return 0 ;;
    claude) key=${CLAUDE_CODE_SESSION_ID:-} ;;
    codex) key=${CODEX_THREAD_ID:-} ;;
  esac
  scope=$NUE_AGENT:$key
  if [[ ${NUE_SCREEN_SCOPE:-} == "$scope" ]]; then
    return 0
  fi
  export NUE_SCREEN_SCOPE=$scope
  case ${DISPLAY:-} in
    :99 | :99.0 | :10[1-9] | :10[1-9].0 | :1[1-3][0-9] | :1[1-3][0-9].0 | :140 | :140.0) unset DISPLAY ;;
  esac
  if [[ -z $key || $key == *[!A-Za-z0-9-]* || ! -r /tmp/nue-spaces/by-key/$key ]]; then
    return 0
  fi
  if read -r screen <"/tmp/nue-spaces/by-key/$key"; then
    export DISPLAY=$screen
  fi
  return 0
}

if [[ ${BASH_SOURCE[0]} != "$0" ]]; then
  nue_apply_screen
  unset -f nue_apply_screen
elif [[ -n ${CLAUDE_ENV_FILE:-} ]]; then
  printf 'export NUE_AGENT=claude\n. %q\n' "${BASH_SOURCE[0]}" >>"$CLAUDE_ENV_FILE"
fi
