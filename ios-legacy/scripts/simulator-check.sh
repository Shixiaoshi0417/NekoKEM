#!/usr/bin/env bash
# Runs the simulator build of the legacy NekoKEM.app (ios/scripts/build-ipa.sh
# <dir> simulator legacy): the bridge self-test, a normal start that reads the
# settings, and one screenshot of every page in light and dark appearance, on
# a 4.7-inch iPhone like the iPhone 6, 7 and 8 that iOS 12 runs on, with the
# oldest iOS the runner has. No simulator for iOS 12 runs on current Xcode, so
# the app itself is checked for iOS 12.2 by build-ipa.sh.
#   simulator-check.sh <NekoKEM.app for the simulator> <screenshot directory>
set -Eeuo pipefail

if [[ $# != 2 || ! -d $1 ]]; then
    printf 'Usage: %s <NekoKEM.app> <screenshot directory>\n' "$0" >&2
    exit 2
fi
app=$1
mkdir -p "$2"
screens=$(cd "$2" && pwd -P)
readonly bundle=com.shixiaoshi0417.nekokem.ios
readonly pages=(files-empty files recipients password files-busy files-done files-decrypted keys keys-generate keys-change-password fingerprint contacts contact-add contact-detail settings)

# A 4.7-inch iPhone SE where a runtime still has one (created if needed),
# else the smallest iPhone, on the oldest iOS the runner has.
device=$(xcrun simctl list -j | python3 -c '
import json, re, sys
data = json.load(sys.stdin)
def version(runtime):
    found = re.search(r"(\d+)[.-](\d+)", runtime.get("version", runtime.get("identifier", "")))
    return (int(found.group(1)), int(found.group(2))) if found else (99, 0)
runtimes = sorted((r for r in data["runtimes"] if r.get("isAvailable") and r.get("platform", "iOS") == "iOS"), key=version)
for wanted in ("iPhone SE (3rd generation)", "iPhone SE (2nd generation)", "iPhone 8"):
    for runtime in runtimes:
        for d in data["devices"].get(runtime["identifier"], []):
            if d["name"] == wanted and d.get("isAvailable"):
                print("device", d["udid"], wanted, runtime["name"], sep="\t"); sys.exit()
        for kind in runtime.get("supportedDeviceTypes", []):
            if kind["name"] == wanted:
                print("create", kind["identifier"], wanted, runtime["identifier"], sep="\t"); sys.exit()
runtime = runtimes[0]
phones = [d for d in data["devices"].get(runtime["identifier"], []) if d["name"].startswith("iPhone") and d.get("isAvailable")]
d = phones[0]
print("device", d["udid"], d["name"], runtime["name"], sep="\t")')
if [[ $device == create$'\t'* ]]; then
    IFS=$'\t' read -r _ kind name runtime <<< "$device"
    device="device"$'\t'$(xcrun simctl create "NekoKEM $name" "$kind" "$runtime")$'\t'"$name"$'\t'"$runtime"
fi
device=${device#device$'\t'}
udid=${device%%$'\t'*}
printf 'Simulator: %s\n' "${device#*$'\t'}"
xcrun simctl boot "$udid" 2>/dev/null || true
xcrun simctl bootstatus "$udid" -b
xcrun simctl status_bar "$udid" override --time 9:41 --dataNetwork wifi --wifiBars 3 \
    --cellularMode active --cellularBars 4 --batteryState charged --batteryLevel 100 || true
xcrun simctl install "$udid" "$app"
# On a failure, what the system logged about the app.
trap 'xcrun simctl spawn "$udid" log show --last 3m --style compact --predicate "process == \"NekoKEM\" OR eventMessage CONTAINS \"NekoKEM\"" 2>/dev/null | tail -n 80 || true' ERR

wait_for() {
    local log=$1 line=$2
    for _ in $(seq 1 120); do
        grep -Fq "$line" "$log" 2>/dev/null && return 0
        sleep 0.5
    done
    cat "$log" 2>/dev/null || true
    return 1
}

log="$screens/self-test.log"
xcrun simctl launch --terminate-running-process --stdout="$log" --stderr="$log" "$udid" "$bundle" --self-test
wait_for "$log" 'NekoKEM iOS self-test:'
cat "$log"
grep -Fq 'NekoKEM iOS self-test: ok' "$log"

log="$screens/startup.log"
SIMCTL_CHILD_NEKOKEM_NATIVE_STARTUP_EVIDENCE=1 \
    xcrun simctl launch --terminate-running-process --stdout="$log" --stderr="$log" "$udid" "$bundle"
wait_for "$log" 'NekoKEM native startup: settings-ready'
cat "$log"

for appearance in light dark; do
    xcrun simctl ui "$udid" appearance "$appearance"
    for page in "${pages[@]}"; do
        xcrun simctl launch --terminate-running-process "$udid" "$bundle" --demo "$page" >/dev/null
        # Let the page and anything presented over it finish drawing.
        sleep 4
        xcrun simctl io "$udid" screenshot --type=png "$screens/legacy-$appearance-$page.png" >/dev/null
        test -s "$screens/legacy-$appearance-$page.png"
    done
done
xcrun simctl terminate "$udid" "$bundle" || true
xcrun simctl shutdown "$udid" || true
printf 'Screenshots in %s\n' "$screens"
