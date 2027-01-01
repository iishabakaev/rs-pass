import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import time


APP_ID = "dev.rs-pass.desktop"
RUNNER_ID = "dev.rs-pass.e2e.xctrunner"
PASSWORD = "correct horse battery widget test"
URL = "rs-pass://generator"


def simctl(*args, **kwargs):
    return subprocess.run(["xcrun", "simctl", *args], text=True, check=True, **kwargs)


def runtime():
    selected = os.environ.get("IOS_WIDGET_RUNTIME")
    if selected:
        return selected
    available = json.loads(simctl("list", "runtimes", "--json", capture_output=True).stdout)
    candidates = [
        entry for entry in available["runtimes"]
        if entry["isAvailable"] and entry["name"].startswith("iOS ")
    ]
    if not candidates:
        raise SystemExit("Install an iOS Simulator runtime in Xcode.")
    return max(candidates, key=lambda entry: tuple(map(int, entry["version"].split("."))))["identifier"]


def container(device, bundle, kind):
    try:
        return Path(simctl("get_app_container", device, bundle, kind, capture_output=True).stdout.strip())
    except subprocess.CalledProcessError:
        return None


def vault_directory(device):
    group = container(device, APP_ID, "group.dev.rs-pass")
    data = container(device, APP_ID, "data")
    profiles = [group / "rs-pass"] if group else []
    fallback = data / "Library/Application Support" / APP_ID if data else None
    if fallback:
        profiles.append(fallback)
    simctl("launch", device, APP_ID, stdout=subprocess.DEVNULL)
    try:
        for _ in range(60):
            for profile in profiles:
                if any((profile / "logs").glob("rs-pass-app*.log*")):
                    return profile, fallback
            time.sleep(0.25)
        raise SystemExit("The simulator app did not create its vault directory.")
    finally:
        simctl("terminate", device, APP_ID)


def seed_vault(profile):
    with TemporaryDirectory(prefix="rs-pass-widget-") as temporary:
        fixture = Path(temporary)
        kit = fixture / "kit"
        subprocess.run(
            [
                "cargo", "run", "--quiet", "--locked", "-p", "rs-pass-cli", "--",
                "--password-stdin", "--no-keystore", "--vault", str(profile / "vault.rspass"),
                "init", "--kit", str(kit),
            ],
            input=PASSWORD + "\n", text=True, check=True, stdout=subprocess.DEVNULL,
            env={**os.environ, "RS_PASS_DATA_DIR": str(fixture)},
        )
        for line in kit.read_text().splitlines():
            if line.startswith("Secret Key:"):
                return line.removeprefix("Secret Key:").strip()
        raise SystemExit("The synthetic Emergency Kit did not contain a Secret Key.")


def drive_urls(device, test):
    runner = None
    for phase in ("cold", "warm", "locked"):
        deadline = time.monotonic() + 90
        while test.poll() is None:
            if runner is None:
                runner = container(device, RUNNER_ID, "data")
            if runner and (runner / "tmp" / f"widget-open-{phase}").is_file():
                simctl("openurl", device, URL)
                print(f"Dispatched the {phase} widget URL through CoreSimulator.", flush=True)
                break
            if time.monotonic() > deadline:
                raise SystemExit(f"XCTest did not request the {phase} widget URL.")
            time.sleep(0.25)
        else:
            return


def run_test(device, project, secret_key):
    output = Path("target/e2e-ios")
    output.mkdir(parents=True, exist_ok=True)
    test = subprocess.Popen(
        [
            "xcodebuild", "test", "-project", str(project), "-scheme", "rs-pass-e2e",
            "-destination", f"id={device}", "-derivedDataPath", str(output / "widget-derived"),
            "-parallel-testing-enabled", "NO", "-only-testing:rs-pass-e2e/WidgetShortcutTests",
            "-resultBundlePath", str(output / f"result-widget-{device}.xcresult"),
        ],
        env={
            **os.environ, "TEST_RUNNER_RS_PASS_E2E_WIDGET": "1",
            "TEST_RUNNER_RS_PASS_E2E_WIDGET_SECRET_KEY": secret_key,
        },
    )
    try:
        drive_urls(device, test)
        return test.wait(timeout=90)
    finally:
        if test.poll() is None:
            test.terminate()
            test.wait(timeout=15)


def main():
    apple = Path("apps/desktop/src-tauri/gen/apple")
    app = apple / "build/arm64-sim/rs-pass.app"
    if not (app / "PlugIns/rs-pass-widget.appex").is_dir():
        raise SystemExit("Build the iOS Simulator app with mise run mobile:ios:build.")
    selected_runtime = runtime()
    print(f"iOS Simulator runtime: {selected_runtime}", flush=True)
    device = simctl(
        "create", "rs-pass Widget E2E", "com.apple.CoreSimulator.SimDeviceType.iPhone-17",
        selected_runtime, capture_output=True,
    ).stdout.strip()
    try:
        simctl("boot", device)
        simctl("bootstatus", device, "-b")
        simctl("spawn", device, "launchctl", "setenv", "OS_ACTIVITY_MODE", "disable")
        simctl("install", device, str(app))
        profile, fallback = vault_directory(device)
        secret_key = seed_vault(profile)
        if fallback and fallback != profile:
            # The unsigned app can fall back to its sandbox when the group is unavailable.
            fallback.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(profile / "vault.rspass", fallback / "vault.rspass")
        return run_test(device, apple / "rs-pass-desktop.xcodeproj", secret_key)
    finally:
        for action in ("shutdown", "delete"):
            subprocess.run(["xcrun", "simctl", action, device], check=False)


if __name__ == "__main__":
    raise SystemExit(main())
