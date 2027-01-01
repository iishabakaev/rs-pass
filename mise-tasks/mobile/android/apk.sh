#!/usr/bin/env bash

source "$MISE_PROJECT_ROOT/mise-tasks/mobile/archives.sh"
source "$MISE_PROJECT_ROOT/mise-tasks/mobile/android/release.sh"
tools="${ANDROID_HOME:?}/build-tools/36.1.0"

# Inspect the compiled manifest, independently of Gradle's output metadata.
check_manifest() {
  local apk=$1 package=$2 min=$3 platform valid
  if [[ $package == dev.rs_pass.watch ]]; then
    platform="uses-feature[@*[name()='android:name']='android.hardware.type.watch'
                            and not(@*[name()='android:required']='false')]
      and application/meta-data[@*[name()='android:name']='com.google.android.wearable.standalone'
                                and @*[name()='android:value']='true']"
  else
    platform="not(uses-feature[@*[name()='android:name']='android.hardware.type.watch'])"
  fi
  valid=$(apkanalyzer manifest print "$apk" | xmllint --nonet --xpath "boolean(/manifest[
    @package='$package' and not(@split) and count(application)=1 and not(instrumentation)
    and @*[name()='android:versionName']='$version_name'
    and @*[name()='android:versionCode']='$version_code'
    and not(@*[local-name()='versionCodeMajor' or local-name()='isSplitRequired'])
    and uses-sdk[@*[name()='android:minSdkVersion']='$min' and @*[name()='android:targetSdkVersion']='36']
    and application[@*[name()='android:allowBackup']='false'
      and @*[name()='android:usesCleartextTraffic']='false'
      and not(@*[(local-name()='debuggable' or local-name()='testOnly') and .!='false'])]
    and not(.//@*[contains(.,'PasskeyEventsService') or contains(.,'ExchangeSettingsActivity')
      or contains(.,'ExchangeExportActivity') or contains(.,'providerevents')
      or contains(.,'com.google.android.gms')])
    and $platform
  ])" -) || fail_release "Cannot read $package manifest"
  [[ $valid == true ]] || fail_release "Unexpected $package release manifest"
}

check_apk_contents() {
  local apk=$1 package=$2 entries abis abi
  entries=$(unzip -Z1 "$apk") || fail_release "Invalid $package APK"
  [[ -z $(LC_ALL=C sort <<< "$entries" | uniq -d) ]] || fail_release 'Duplicate APK entries'
  if grep -Eiq 'providerevents|^META-INF/.*play-services-' <<< "$entries"; then
    fail_release 'Development-only Provider Events dependency'
  fi
  # A bundled library can contribute bytecode without a service declaration or Maven metadata.
  if unzip -p "$apk" 'classes*.dex' | LC_ALL=C grep -aE 'Landroidx/credentials/providerevents/' >/dev/null; then
    fail_release 'Development-only Provider Events bytecode'
  else
    [[ ${PIPESTATUS[*]} == '0 1' ]] || fail_release "Cannot inspect $package bytecode"
  fi
  abis=$(awk -F/ '/^lib\// {print $2}' <<< "$entries" | LC_ALL=C sort -u)
  if [[ $package == dev.rs_pass.watch ]]; then
    [[ -z $abis ]] || fail_release 'Unexpected native Wear OS library'
    check_archive "$apk" classes.dex assets/eff_large_wordlist.txt || return 1
    check_manifest "$apk" "$package" 30
  else
    [[ $abis == $'arm64-v8a\narmeabi-v7a\nx86\nx86_64' ]] || fail_release 'Expected exactly four Android ABIs'
    local -a required=(classes.dex)
    for abi in arm64-v8a armeabi-v7a x86 x86_64; do
      required+=("lib/$abi/librs_pass_desktop.so" "lib/$abi/libjnidispatch.so")
    done
    check_archive "$apk" "${required[@]}" || return 1
    check_manifest "$apk" "$package" 26
  fi
}

check_unsigned() {
  local apk=$1 report
  if report=$("$tools/apksigner" verify "$apk" 2>&1); then
    fail_release 'Input APK is already signed'
  fi
  # Only accept a known missing signature. Errors reading the APK or invoking the tool are fatal.
  grep -Eq '^ERROR: (Missing META-INF/MANIFEST.MF|No JAR signatures)' <<< "$report" ||
    fail_release 'Cannot establish that input APK is unsigned'
}

check_signature() {
  local apk=$1 pin=$2 report digest
  "$tools/zipalign" -c -P 16 4 "$apk" || fail_release 'Invalid APK alignment'
  # Check v2 even for Wear, where apksigner would otherwise start at API 30.
  report=$("$tools/apksigner" verify -Werr --min-sdk-version 26 --verbose --print-certs "$apk") ||
    fail_release 'APK signature verification failed'
  digest=$(awk '/^Signer #[0-9]+ certificate SHA-256 digest:/ { print $NF }' <<< "$report")
  if [[ $digest != "$pin" ]] || ! grep -Fxq 'Number of signers: 1' <<< "$report" ||
    ! grep -Fxq 'Verified using v2 scheme (APK Signature Scheme v2): true' <<< "$report" ||
    ! grep -Fxq 'Verified using v3 scheme (APK Signature Scheme v3): true' <<< "$report"; then
    fail_release 'Unexpected APK signer or signature schemes'
  fi
}
