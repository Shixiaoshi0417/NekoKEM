#!/usr/bin/env bash
# Picks the newest installed Xcode whose iOS SDK is 27.1 or newer and prints
# its Developer directory. Apps built with an older SDK are drawn in a
# phone-sized box on the iPhone Duo's open display; the iOS 27.1 SDK lets them
# fill both displays and resize when the phone opens or closes.
#   select-xcode.sh   (in CI: echo "DEVELOPER_DIR=$(bash ios/scripts/select-xcode.sh)" >> "$GITHUB_ENV")
set -Eeuo pipefail

readonly wanted=27.1
best='' best_version=''
for app in /Applications/Xcode*.app; do
    [[ -d $app/Contents/Developer ]] || continue
    # Release builds first: a release candidate or beta is used only when nothing else has the SDK.
    sdk=$(DEVELOPER_DIR="$app/Contents/Developer" xcrun --sdk iphoneos --show-sdk-version 2>/dev/null) || continue
    [[ $sdk =~ ^[0-9]+(\.[0-9]+)*$ ]] || continue
    rank=1
    [[ $app =~ [Bb]eta|Release_Candidate|_RC ]] && rank=0
    key="$rank.$sdk"
    if python3 -c 'import sys
def v(s): return tuple(int(x) for x in s.split("."))
rank, sdk = sys.argv[1].split(".", 1)
best = sys.argv[2]
ok = v(sdk) >= v(sys.argv[3])
better = not best or (int(rank), v(sdk)) > (int(best.split(".", 1)[0]), v(best.split(".", 1)[1]))
sys.exit(0 if ok and better else 1)' "$key" "$best_version" "$wanted"; then
        best="$app/Contents/Developer" best_version=$key
    fi
done
if [[ -z $best ]]; then
    printf 'No Xcode with the iOS %s SDK or newer in /Applications\n' "$wanted" >&2
    exit 1
fi
printf 'Xcode: %s (iOS SDK %s)\n' "$best" "${best_version#*.}" >&2
printf '%s\n' "$best"
