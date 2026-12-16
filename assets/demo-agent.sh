#!/bin/sh
# Drives assets/demo-agent.gif. The commands are real; only the prompt and
# pauses are staged for the recording.
set -u

binary=${DEP_VET_BIN:-target/debug/dep-vet}
if [ ! -x "$binary" ]; then
  printf 'missing or non-executable dep-vet binary: %s\n' "$binary" >&2
  exit 1
fi
# Invoke the build under its public name so the recorded command matches what
# actually ran. A bare name is assumed to be on PATH already.
case "$binary" in
  */*)
    PATH="$(CDPATH= cd -- "$(dirname -- "$binary")" && pwd):$PATH"
    export PATH
    ;;
esac
prompt='\033[1;32m$\033[0m '

printf "${prompt}dep-vet guard --check -- npm i crossenv\n"
sleep 0.8
dep-vet guard --check -- npm i crossenv
status=$?
sleep 1.8

printf "\n${prompt}dep-vet npm express@5.3.0\n"
sleep 0.8
dep-vet npm express@5.3.0
sleep 2.5

# Keep the blocked exit visible in the recording without failing the recorder.
printf "\n[exit %s from the guarded install]\n" "$status"
sleep 2
