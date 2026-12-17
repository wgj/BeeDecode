#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
swift test
if [[ -x .venv/bin/python ]]; then
  .venv/bin/python -m unittest discover -s Tools -p 'test_*.py' -v
else
  echo "Skipping Python tests; create .venv and install Tools/requirements.txt to include them."
fi
(
  cd App
  xcodegen generate
  xcodebuild \
    -project BeeDecode.xcodeproj \
    -scheme BeeDecode \
    -configuration Debug \
    -destination 'generic/platform=iOS' \
    -derivedDataPath Build/Verification \
    CODE_SIGNING_ALLOWED=NO \
    COMPILER_INDEX_STORE_ENABLE=NO \
    build
)
