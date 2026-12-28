#!/usr/bin/env bash

nix() {
  command nix "$@" || {
    echo "exit 1"
    return 1
  }
}
