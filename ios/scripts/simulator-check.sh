#!/usr/bin/env bash
# Runs the simulator build of NekoKEM.app on an iPhone simulator: the bridge
# self-test, a normal start that reads the settings, and one screenshot of
# every page in light and dark appearance; then the main pages on an iPhone
# Duo (its open display) and on an iPad, upright in light appearance and
# turned in dark. NEKOKEM_REQUIRE_DUO=1 fails instead of skipping the iPhone
# Duo when no simulator runtime has it, after trying to download one.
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
readonly pages=(files-empty files encrypt-recipients encrypt-warning files-password files-done keys keys-generate keys-export-private fingerprint contacts contacts-selected contact-detail contact-verify settings)

# A 6.7-inch iPhone where the runner has one, as the Android screenshots use.
device=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
devices = [d for runtime, items in json.load(sys.stdin)["devices"].items()
           if "iOS" in runtime for d in items
           if d["name"].startswith("iPhone") and "Duo" not in d["name"]]
for wanted in ("iPhone 16 Plus", "iPhone 17 Pro Max", "iPhone 16 Pro Max", "iPhone 15 Plus"):
    for d in devices:
        if d["name"] == wanted:
            print(d["udid"], d["name"], sep="\t"); sys.exit()
d = devices[-1]
print(d["udid"], d["name"], sep="\t")')
udid=${device%%$'\t'*}
printf 'Simulator: %s\n' "${device#*$'\t'}"
xcrun simctl boot "$udid" 2>/dev/null || true
xcrun simctl bootstatus "$udid" -b
xcrun simctl status_bar "$udid" override --time 9:41 --dataNetwork wifi --wifiBars 3 \
    --cellularMode active --cellularBars 4 --batteryState charged --batteryLevel 100 || true
xcrun simctl install "$udid" "$app"

# Waits until [log] has [line], or the time is up.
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
        # Let the page and any sheet finish drawing.
        sleep 4
        xcrun simctl io "$udid" screenshot --type=png "$screens/$appearance-$page.png" >/dev/null
        test -s "$screens/$appearance-$page.png"
    done
done
xcrun simctl terminate "$udid" "$bundle" || true
# One simulator at a time: the iPhone Duo with two displays needs the memory.
xcrun simctl shutdown "$udid" || true

# The iPhone Duo: open, both size classes are regular, so contacts sit in two
# columns as on an iPad. Each page is captured on both of its displays.
readonly duo_pages=(files keys contacts contact-detail contact-verify settings)
find_duo() {
    xcrun simctl list -j | python3 -c '
import json, sys
data = json.load(sys.stdin)
types = [t for t in data["devicetypes"] if t["name"] == "iPhone Duo"]
if not types:
    sys.exit()
kind = types[0]["identifier"]
for items in data["devices"].values():
    for d in items:
        if d.get("deviceTypeIdentifier") == kind and d.get("isAvailable"):
            print("device", d["udid"], sep="\t"); sys.exit()
for runtime in data["runtimes"]:
    supported = [t["identifier"] for t in runtime.get("supportedDeviceTypes", [])]
    if runtime.get("isAvailable") and runtime.get("platform", "iOS") == "iOS" and kind in supported:
        print("runtime", kind, runtime["identifier"], sep="\t"); sys.exit()'
}
duo=$(find_duo)
if [[ -z $duo && ${NEKOKEM_REQUIRE_DUO:-} == 1 ]]; then
    printf 'No simulator runtime has the iPhone Duo; downloading the iOS platform\n'
    xcodebuild -downloadPlatform iOS
    duo=$(find_duo)
fi
if [[ $duo == runtime$'\t'* ]]; then
    IFS=$'\t' read -r _ kind runtime <<< "$duo"
    duo="device"$'\t'$(xcrun simctl create 'NekoKEM iPhone Duo' "$kind" "$runtime")
fi
if [[ $duo == device$'\t'* ]]; then
    duo_udid=${duo#*$'\t'}
    printf 'iPhone Duo simulator: %s\n' "$duo_udid"
    xcrun simctl boot "$duo_udid" 2>/dev/null || true
    xcrun simctl bootstatus "$duo_udid" -b
    xcrun simctl status_bar "$duo_udid" override --time 9:41 --dataNetwork wifi --wifiBars 3 \
        --cellularMode active --cellularBars 4 --batteryState charged --batteryLevel 100 || true
    xcrun simctl install "$duo_udid" "$app"
    # The simulator has both displays and asks which one to capture: the
    # inner (open) one is the wider. "--display=3  LCD-1 (primary-1) 2007x2853"
    displays=$(xcrun simctl io "$duo_udid" screenshot --type=png "$screens/duo-probe.png" 2>&1 >/dev/null || true)
    rm -f "$screens/duo-probe.png"
    duo_displays=$(python3 -c '
import re, sys
found = re.findall(r"--display=(\S+)\s.*?(\d+)x(\d+)", sys.argv[1])
for display, width, height in found:
    print(display, "inner" if int(width) > 1500 else "outer", sep=":")' "$displays")
    [[ -n $duo_displays ]] || duo_displays=':inner'
    printf 'iPhone Duo displays: %s\n' "$(tr '\n' ' ' <<< "$duo_displays")"
    for appearance in light dark; do
        xcrun simctl ui "$duo_udid" appearance "$appearance"
        for page in "${duo_pages[@]}"; do
            xcrun simctl launch --terminate-running-process "$duo_udid" "$bundle" --demo "$page" >/dev/null
            sleep 5
            for entry in $duo_displays; do
                display=${entry%%:*} side=${entry#*:}
                shot="$screens/duo-$side-$appearance-$page.png"
                xcrun simctl io "$duo_udid" screenshot --type=png ${display:+"--display=$display"} "$shot" >/dev/null
                test -s "$shot"
            done
        done
    done
    xcrun simctl terminate "$duo_udid" "$bundle" || true
    xcrun simctl shutdown "$duo_udid" || true
elif [[ ${NEKOKEM_REQUIRE_DUO:-} == 1 ]]; then
    printf 'No iPhone Duo simulator on this runner\n' >&2
    exit 1
else
    printf 'No iPhone Duo simulator on this runner; iPhone Duo screenshots skipped\n'
fi

# An iPad: the tabs as a sidebar, pages in a centered column, contacts in two columns.
readonly ipad_pages=(files keys contacts contact-verify settings)
ipad=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
devices = [d for runtime, items in json.load(sys.stdin)["devices"].items()
           if "iOS" in runtime for d in items if d["name"].startswith("iPad")]
for wanted in ("iPad Pro 13-inch (M4)", "iPad Pro 13-inch (M5)", "iPad Air 13-inch (M3)", "iPad Air 13-inch (M2)"):
    for d in devices:
        if d["name"] == wanted:
            print(d["udid"], d["name"], sep="\t"); sys.exit()
if devices:
    print(devices[-1]["udid"], devices[-1]["name"], sep="\t")')
if [[ -n $ipad ]]; then
    ipad_udid=${ipad%%$'\t'*}
    printf 'iPad simulator: %s\n' "${ipad#*$'\t'}"
    xcrun simctl boot "$ipad_udid" 2>/dev/null || true
    xcrun simctl bootstatus "$ipad_udid" -b
    xcrun simctl status_bar "$ipad_udid" override --time 9:41 --dataNetwork wifi --wifiBars 3 \
        --batteryState charged --batteryLevel 100 || true
    xcrun simctl install "$ipad_udid" "$app"
    for turn in portrait landscape; do
        if [[ $turn == portrait ]]; then appearance=light extra=(); else appearance=dark extra=(--landscape); fi
        xcrun simctl ui "$ipad_udid" appearance "$appearance"
        for page in "${ipad_pages[@]}"; do
            xcrun simctl launch --terminate-running-process "$ipad_udid" "$bundle" --demo "$page" ${extra[@]+"${extra[@]}"} >/dev/null
            sleep 5
            xcrun simctl io "$ipad_udid" screenshot --type=png "$screens/ipad-$turn-$appearance-$page.png" >/dev/null
            test -s "$screens/ipad-$turn-$appearance-$page.png"
        done
    done
    xcrun simctl terminate "$ipad_udid" "$bundle" || true
else
    printf 'No iPad simulator on this runner; iPad screenshots skipped\n'
fi
printf 'Screenshots in %s\n' "$screens"
