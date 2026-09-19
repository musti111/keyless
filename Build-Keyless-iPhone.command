#!/bin/bash
cd -- "$(dirname -- "$0")" || exit 1
node mobile/scripts/build-iphone.cjs
printf '\nPress Return to close…'
read -r
