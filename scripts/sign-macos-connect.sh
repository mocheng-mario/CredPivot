#!/bin/sh
# Xcode invokes this after copying Resources, before sealing the outer App.
set -eu
resources="${TARGET_BUILD_DIR:?}/${UNLOCALIZED_RESOURCES_FOLDER_PATH:?}"
identity="${EXPANDED_CODE_SIGN_IDENTITY:-}"
if [ "${CODE_SIGNING_ALLOWED:-YES}" = "NO" ] || [ -z "$identity" ] || [ "$identity" = "-" ]; then
  printf '%s\n' 'warning: CredPivot browser/Git IPC requires the App and helpers to share a signing certificate; automatic SSH additionally requires an Apple signing identity. Unsigned/ad-hoc builds cannot enable these integrations.' >&2
  exit 0
fi
for component in connect native-host git-ssh; do
  helper="$resources/credpivot-$component"
  /usr/bin/codesign --force --sign "$identity" --identifier "com.credpivot.$component" --options runtime --timestamp=none "$helper"
  /usr/bin/codesign --verify --strict "$helper"
done
