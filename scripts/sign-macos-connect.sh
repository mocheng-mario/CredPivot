#!/bin/sh
# Xcode invokes this after copying Resources, before sealing the outer App.
set -eu
helper="${TARGET_BUILD_DIR:?}/${UNLOCALIZED_RESOURCES_FOLDER_PATH:?}/credpivot-connect"
identity="${EXPANDED_CODE_SIGN_IDENTITY:-}"
if [ "${CODE_SIGNING_ALLOWED:-YES}" = "NO" ] || [ -z "$identity" ] || [ "$identity" = "-" ]; then
  printf '%s\n' 'warning: CredPivot automatic SSH requires an Apple signing identity shared by the App and connect helper; unsigned/ad-hoc builds keep this feature disabled.' >&2
  exit 0
fi
/usr/bin/codesign --force --sign "$identity" --identifier com.credpivot.connect --options runtime --timestamp=none "$helper"
/usr/bin/codesign --verify --strict "$helper"
