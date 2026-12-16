#!/bin/sh
# Drives assets/demo-agent.gif. The commands are real; only the prompt and
# pauses are staged for the recording.
set -u

binary=${DEP_VET_BIN:-target/debug/dep-vet}
prompt='\033[1;32m$\033[0m '

printf "${prompt}dep-vet guard --check -- npm i crossenv\n"
sleep 0.8
"$binary" guard --check -- npm i crossenv
status=$?
sleep 1.8

printf "\n${prompt}dep-vet npm express@5.3.0\n"
sleep 0.8
"$binary" npm express@5.3.0
sleep 2.5

# Keep the blocked exit visible in the recording without failing the recorder.
printf "\n[exit %s from the guarded install]\n" "$status"
sleep 2
