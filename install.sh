#!/bin/bash

# Color definitions for terminal output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
NC='\033[0m' # No Color

# Logging functions
log_info() {
    echo -e "${NC} $1"
}

log_success() {
    echo -e "${GREEN}${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

log_step() {
    echo -e "${NC} $1"
}

log_config() {
    echo -e "${CYAN}[CONFIG]${NC} $1"
}

# Verify before making an artifact executable. The publisher key is pinned
# in the installer independently of the downloaded binary and manifest.
official_pq_publisher='{"algorithm":"ML-DSA-65","key_id":"komari-release-pq-c6fd79e85473999a","public_key":"X9CYdsfwIaukm0flYWPXGLYbMN7mCFVAOXpLmQNLgSG6FPrqo1KL4abhljfr06rdpqYwc57/zbFubdFUV3YVUfXpFmdL3u0w41UDFmq4IbNG6jVLeyICv8iUfmSabZWYonWRwlRKepZzZ+PTICye0D1KdiZkA/Yh8PC8EdG7FighWsTuECyejsw0hvE24ohuir+TyYZlEdf0nG3lRgOgMJ0QsGaypLl7tIib7BAY5Uz2Kx2R2rgg1FTpQJIxfBFbtuwWS8Y49EiO/GgihuIFWt7pYjpGD0th9IoqHzuTnQIhzepayJo/FGX5qv0ycODFU9xwYCfuBvrFFgnWjobCXYQwR5nLUAJW4/p/9U26N77zh/EJXd52TkwrenxF5K6Aec+uyxDHI2pWXZhrM4sx2iWYhCxix+2mII7tiBj9PQhlEMAwGXiwZdjKvmffNXoZkpBQWuOQagEwb/t4GLc+8tTVwGb6azMjNBpwHzcZl3hqWOMbW1BAYarO8kcKjuUYUfoyivvYizwIt9z45gH0DyXJARTmjpLF6PO7sw9Z+Ng7LjnCNlGQaQ82IynoTGUgSkAiN7vlNkLX1UVvc25WpaKpGiyENbv5jFWkeXNTLecsBPLsLCwvivdp0yiMJUFRB1etF4zHL0g4rFlUFHdPcmCMvBZlzZBwZsq0yE3iIXmGtRNnrrEmik4YrqmVJtXnd2NHDcoiRHoQugkMngod+gYB0G7vcRCGAVdwuXSGLgrx5zD3bJDU8pRXeQRw2EzWsiRnPMPTEUlU9gYvdE9PAO2Ks0vw8U/BP+KgSMM2x4KxCiLxa3XEfAA+elB0bTLhAJ7mQWu+93Sl7jY+INCfzQCp/fMA+OrgldWva1ToESTrfHCAPbdRBTF2A1p3KFnbHBPemNYeSjsCEQ/ObUxv8U6MIRrUQnfblSRVBiuCTVztqqeXB8OAG3M6ccBabe0ynQTxuUwVY4MEmiDieBzzEGMzHcatDwn2aFsGDss2UKEL2WjSKrW75KBTq30xxpcsaX+spvRdf6Usce7KPgifTiYMuateQs51Vq5a5RzpiKMcY+1xtLBLXtkO5fUBEBVrgUPwwKkC1s1UqjaGpF6T/l0LWFk3HGC2CSpXSvGuvLuTOPN9DciiTRMXKLwVBd2GpqFhRrK1zPyQvEVdTTqN0O2MKXl773dg0CJnVv61VTqzqRtAJY6eHaH3WauiYIr2M/KWq8oJGxz2L1VjyU3kGvtO2Brlfg+F5IR2r/rL7wj8btz1uMV3BSwuqGRC3FVNaOUZyWkiYamHQWwvD3P4kFGsqkb4oTn9STQPjDgqDW/M99n5essiq9eZCQxSnllI9ofb+uZ/GKPXAoMgpMF4rKDUUTQfwYNOQuIVWLpDeY9ooDxzAS0hu+4xG2/2Bp1FlMkBE1VDhZZEDWwfsi9UmhzZkja2bKZmpLyxhHgy3hsphfsPeBIPZ29sNoufXuIAqkAS5pPkgZ/8n6jZiVqzaqk5CthJq1vRgcpRvXUFki8SopWyxyVdtXK/M+7X714wGDyneU3SF+/JqsklvArA4Fmy3G8FG1HbkH8leyBIEJWXtYGQr9ro6Z0z5C2TRY6kaaKCxkdeINVOLCy4DhZzFb3qgV4OxG+hS6LSWpFHxpS9YN8lV/MOf6XTFFvgBppybHLNbfjFA5y89oG2TxWjiXFF1fGygENvzVvJfJhwYP7+bGhMUHblnJ9xOqs7HR1B5mX8vYwl7ChOYcTB34ft9ksrKNa4tIsmnbpQmuPOoMCyOKHQCs8o0K5jewP99tZ05n3EIZUExiSZfC/V7Qt295QsJGTQ5eWpITui1SNSHKZHoSYNWNW614jY+SFwaUhOFY5ye9JHFuQCx1RNTiuCieUNX13d+ToLZG34uO56NEXcHZM1pG3AVDOPNuZiyUDMJ7Po3sZTfd+CJ8xB247zXAV6V9SAz3m55WkRea6Xz7KMT6jC4rPQAKNI1JbgCu3hwx9ykUbE25KqOSe3axUIad5LzLIMQjw2UTgw6HdumcQQbQ/H6HgVYf0uG6eg4QL0g57sA0q4Js8neJDfNv7ywRv2/kA8JdF+wlP0MagipYESjJYh59OixGzESMYgBBEGiotgZKp4MKWVfBqGr5YaoZy+2VIU7ivSzWagHOIjTcMs1EvKlDLqz1vnzdk7vLhETShi73PRX873+K379iohqitbi9DEUiyJVmNzF9Ps/6jdRMzl2acq3ATHFpA+gmTXi/ZUxAsz5lO7vb0JXlXkQKl8j5iWrfjXamoU/EA7CUxM30MVLihr0qWFgHsN4cPXXPUtfQ6Z1s9Bkqm+YR/ARwjJTYUL4KRvfkEA0k4fMUUzsDU2X2sHz6MF3Qe7B6sBmEInAIOjD+L6fpkzTDr77+4uV/zZkVF8YkZpYNDs6q1uQbtPOPZtTjRIXBOV8/O4EHDYtUQ0KvR4qKtoJ6Iw+x/MUvxbe2OE88gsJDE5HCcUL8jnFi9S+nlnVAg+y2S3dh7ImHpEFkPaXI4hq9dH5VJsI7mHaR7oSSDZeqCoyZhaeQvEy2/bjKHpTWW0yYJGRa0z/s1qQSM8/rt5kDi6mYbW3jHiYDToz6UavOJIGng="}'

verify_release_asset() {
    python3 - "${release_manifest_suffix:-.release.json}" "$official_pq_publisher" "$@" <<'PY'
import base64
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

profile, official_publisher, binary, manifest, component, version, platform, arch = sys.argv[1:]
try:
    with open(manifest, "rb") as source:
        encoded = source.read(16385)
    if len(encoded) > 16384:
        raise ValueError("manifest exceeds 16 KiB")
    signed = json.loads(encoded)
    publisher_file = os.environ.get("KOMARI_RELEASE_PQ_PUBLIC_FILE")
    if profile == ".release.pq.json":
        publisher = json.loads(official_publisher)
        if publisher_file:
            with open(publisher_file, "rb") as source:
                encoded = source.read(8193)
            if len(encoded) > 8192:
                raise ValueError("publisher key file exceeds 8 KiB")
            publisher = json.loads(encoded)
        if publisher["algorithm"] != "ML-DSA-65" or not publisher["key_id"]:
            raise ValueError("expected an independently installed ML-DSA-65 publisher key")
        public = base64.b64decode(publisher["public_key"], validate=True)
        if len(public) != 1952:
            raise ValueError("invalid ML-DSA-65 public key length")
        key_id, signature_size = publisher["key_id"], 3309
        key = bytes.fromhex("308207b2300b0609608648016503040312038207a100") + public
    else:
        key_id, signature_size = "komari-release-8372cfc532b8f1bf", 64
        key = bytes.fromhex("302a300506032b6570032100") + base64.b64decode(
            "Bii7plda32t+iJAWXT2zBoy3uOiUuLqZa8dLqwmBQ6o="
        )
    if signed["key_id"] != key_id:
        raise ValueError("unexpected publisher key ID")
    payload = base64.b64decode(signed["payload"], validate=True)
    signature = base64.b64decode(signed["signature"], validate=True)
    if len(signature) != signature_size:
        raise ValueError("invalid publisher signature length")
    with tempfile.TemporaryDirectory(dir=pathlib.Path(manifest).parent) as work:
        directory = pathlib.Path(work)
        (directory / "key").write_bytes(key)
        (directory / "payload").write_bytes(payload)
        (directory / "signature").write_bytes(signature)
        subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
             "-inkey", str(directory / "key"), "-rawin", "-in", str(directory / "payload"),
             "-sigfile", str(directory / "signature")],
            check=True, stdout=subprocess.DEVNULL,
        )
    digest = hashlib.sha256()
    with open(binary, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    expected = dict(schema="komari.release.v1", component=component,
                    version=version, os=platform, arch=arch, sha256=digest.hexdigest())
    if json.loads(payload) != expected:
        raise ValueError("component, version, platform or SHA-256 did not match")
    print(digest.hexdigest())
except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
    sys.exit(f"Release verification failed for {component} {version}: {error}")
PY
}

prepare_release_verification() {
    release_manifest_suffix=.release.json
    case "$(openssl version)" in
        'OpenSSL '[3-9].*|'OpenSSL '[1-9][0-9].*) ;;
        *) log_error "OpenSSL 3 or newer is required for release verification."; return 1 ;;
    esac
    if [ -n "${KOMARI_AGENT_PQ_PIN_FILE:-}" ] && [ -n "${KOMARI_AGENT_PQ_CA:-}" ]; then
        log_error "Choose only one of KOMARI_AGENT_PQ_PIN_FILE and KOMARI_AGENT_PQ_CA."; return 1
    fi
    if [ -n "${KOMARI_AGENT_PQ_PIN_FILE:-}" ]; then
        KOMARI_AGENT_PQ_PIN_FILE=$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "$KOMARI_AGENT_PQ_PIN_FILE") || return 1
        if [ ! -f "$KOMARI_AGENT_PQ_PIN_FILE" ] || [ ! -r "$KOMARI_AGENT_PQ_PIN_FILE" ]; then
            log_error "KOMARI_AGENT_PQ_PIN_FILE must identify a readable panel public key."; return 1
        fi
        export KOMARI_AGENT_PQ_PIN_FILE
    fi
    if [ -n "${KOMARI_AGENT_PQ_CA:-}" ]; then
        KOMARI_AGENT_PQ_CA=$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "$KOMARI_AGENT_PQ_CA") || return 1
        if [ ! -f "$KOMARI_AGENT_PQ_CA" ] || [ ! -r "$KOMARI_AGENT_PQ_CA" ]; then
            log_error "KOMARI_AGENT_PQ_CA must identify a readable CA file."; return 1
        fi
        export KOMARI_AGENT_PQ_CA
    fi
    if [ "$legacy_enrollment" = true ] && [ -n "$panel_fingerprint${KOMARI_AGENT_PQ_PIN_FILE:-}${KOMARI_AGENT_PQ_CA:-}" ]; then
        log_error "Choose either --legacy enrollment or a post-quantum panel pin."
        return 1
    fi
    if [ "$legacy_release" = true ]; then
        [ -z "${KOMARI_RELEASE_PQ_PUBLIC_FILE:-}" ] || { log_error "Use either an ML-DSA publisher override or --install-legacy-release."; return 1; }
        return 0
    fi
    if [ -n "${KOMARI_RELEASE_PQ_PUBLIC_FILE:-}" ]; then
    KOMARI_RELEASE_PQ_PUBLIC_FILE=$(python3 - "$KOMARI_RELEASE_PQ_PUBLIC_FILE" <<'PY'
import base64
import json
import os
import pathlib
import stat
import sys

try:
    path = pathlib.Path(os.path.abspath(sys.argv[1]))
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError(f"untrusted publisher pin directory: {parent}")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or not 0 < info.st_size <= 8192:
        raise ValueError("publisher pin must be a root-owned, non-writable-by-others regular file of at most 8 KiB")
    with path.open("rb") as source:
        encoded = source.read(8193)
    if len(encoded) > 8192:
        raise ValueError("publisher pin exceeds 8 KiB")
    publisher = json.loads(encoded)
    key_id = publisher.get("key_id")
    if publisher.get("algorithm") != "ML-DSA-65" or not isinstance(key_id, str) or not key_id or any(c in key_id for c in '\x00\r\n'):
        raise ValueError("expected an independently provisioned ML-DSA-65 publisher pin")
    if len(base64.b64decode(publisher.get("public_key"), validate=True)) != 1952:
        raise ValueError("invalid ML-DSA-65 public key length")
    if any(c in str(path) for c in '\x00\r\n'):
        raise ValueError("invalid publisher pin path")
    print(path)
except (OSError, ValueError, TypeError, AttributeError) as error:
    sys.exit(f"KOMARI_RELEASE_PQ_PUBLIC_FILE: {error}")
PY
    ) || return 1
    export KOMARI_RELEASE_PQ_PUBLIC_FILE
    fi
    if openssl list -signature-algorithms | grep -Ei '(^|[^[:alnum:]-])ML-DSA-65([^[:alnum:]-]|$)' >/dev/null; then
        release_manifest_suffix=.release.pq.json
    elif [ -n "${KOMARI_RELEASE_PQ_PUBLIC_FILE:-}" ]; then
        log_error "The configured ML-DSA-65 publisher requires OpenSSL with ML-DSA-65 enabled."
        return 1
    fi
}

installed_rescue_release_profile() {
    [ -n "$1" ] && [ -f "$1" ] || return 0
    python3 - "$1" <<'PY'
import json
import pathlib
import sys

manifest = pathlib.Path(sys.argv[1])
with manifest.open() as source:
    installation = json.load(source)
policy = pathlib.Path(installation["host_policy_file"])
with policy.open() as source:
    if not json.load(source)["helper_installed"]:
        sys.exit(0)
with policy.with_name(installation["service_name"] + ".trust.json").open() as source:
    trust = json.load(source)
algorithms = {key["algorithm"] for key in trust["release_keys"]}
if algorithms == {1}:
    print(".release.json")
elif algorithms == {6}:
    print(".release.pq.json")
else:
    sys.exit("Installed Rescue has no supported pinned publisher profile")
PY
}

# GitHub metadata selects a candidate. The pinned publisher still authenticates
# all staged components. An invalid signature never triggers an algorithm retry.
resolve_release_version() {
    local platform="$1" arch="$2" version="$3" host_required="$4"
    local profile_required="${5:-}" needs_fingerprint="${6:-}" url selection
    if [ -n "$version" ] && [[ ! "$version" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ || "$version" = latest ]]; then
        log_error "A concrete release tag is required." >&2
        return 1
    fi
    if [ -n "$version" ] && { [ "$release_manifest_suffix" = .release.json ] || [ -n "$profile_required" ]; }; then
        resolved_version="$version"
        return 0
    fi
    url="https://api.github.com/repos/${release_repository}/releases"
    if [ -n "$version" ]; then url="$url/tags/$version"; else url="$url?per_page=30"; fi
    selection=$(curl -fsSL --max-time 30 "$url" | python3 -c '
import json, re, sys

platform, arch, host_required, preferred, required, needs_fingerprint = sys.argv[1:]
prefixes = [f"komari-agent-{platform}-{arch}"]
if host_required == "true":
    prefixes.append(f"komari-host-{platform}-{arch}")
if required in (".release.json", ".release.pq.json"):
    prefixes.append(f"komari-agent-rescue-{platform}-{arch}")
profiles = (preferred, ".release.json") if preferred == ".release.pq.json" and not required else (preferred,)
releases = json.load(sys.stdin)
exact = isinstance(releases, dict)
if exact:
    releases = [releases]
    needs_fingerprint = ""
stable_releases = [release for release in releases if not release["prerelease"]]
previews = sorted((release for release in releases if release["prerelease"]),
                  key=lambda release: release["tag_name"], reverse=True)
for release in stable_releases + previews:
    tag = release["tag_name"]
    if release["draft"] or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", tag):
        continue
    snapshot = re.fullmatch(r"Snapshot-[0-9]{10}", tag)
    if release["prerelease"] and not snapshot and not exact:
        continue
    if needs_fingerprint:
        stable = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+)", tag)
        if not ((snapshot and tag > "Snapshot-2612050452") or (stable and tuple(map(int, stable.groups())) > (1, 2, 99))):
            continue
    names = {asset["name"] for asset in release["assets"]}
    for profile in profiles:
        if all(name + profile in names for name in prefixes):
            print(tag, profile)
            sys.exit(0)
sys.exit("No compatible signed Agent release found for this platform. SHA-256 enrollment requires a release with fingerprint support.")
' "$platform" "$arch" "$host_required" "$release_manifest_suffix" "$profile_required" "$needs_fingerprint") || return 1
    read -r resolved_version release_manifest_suffix <<< "$selection"
    if [[ "$resolved_version" == Snapshot-* && -z "$version" ]]; then
        log_warning "Using signed preview $resolved_version because no compatible stable release is available."
    fi
}
# Default values
service_name="komari-agent"
target_dir="/usr/lib/komari/komari-agent"
github_proxy=""
release_repository="r11234567/komari-agent"
install_version="" # New parameter for specifying version
runtime_identity="service-account"
uninstall_only=false
rescue_enabled=false
setup_rescue_ssh=false
setup_qga_audit=false
rescue_endpoint=""
rescue_token=""
legacy_discovery_requested=false
cf_access_client_id=""
cf_access_client_secret=""
ignore_unsafe_cert=false
service_user="root"
install_dir_explicit=false
runtime_identity_explicit=false
register_only=false
metrics_only=false
panel_key_id=""
panel_public_key=""
panel_fingerprint=""
preauth_token=""
legacy_release=false
legacy_enrollment=false
host_service_user=""
host_access_config=""
 

# Detect OS
os_type=$(uname -s)
case $os_type in
    Darwin)
        os_name="darwin"
        target_dir="/usr/local/komari"
        ;;
    Linux)
        os_name="linux"
        ;;
    FreeBSD)
        os_name="freebsd"
        ;;
    MINGW*|MSYS*|CYGWIN*)
        os_name="windows"
        target_dir="/c/komari"  # Use C:\komari on Windows
        ;;
    *)
        log_error "Unsupported operating system: $os_type"
        exit 1
        ;;
esac

# Parse install-specific arguments
komari_args=""
komari_argv=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --install-dir|--install-service-name|--install-ghproxy|--install-version|--install-runtime-identity|-e|--endpoint|-t|--token|--auto-discovery|--cf-access-client-id|--cf-access-client-secret|--runtime-state-file|--credentials-file|--privileged-state-file|--replay-state-file)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then log_error "Missing value for $1"; exit 64; fi ;;
    esac
    case $1 in
        --interval|--interval=*|-i|-i[0-9]*|--memory-include-cache|--memory-include-cache=*|--include-nics|--include-nics=*|--exclude-nics|--exclude-nics=*|--include-mountpoint|--include-mountpoint=*|--month-rotate|--month-rotate=*|--get-ip-addr-from-nic|--get-ip-addr-from-nic=*|--enable-gpu|--enable-gpu=*|--gpu|--gpu=*|--detailed-gpu|--detailed-gpu=*|--max-retries|--max-retries=*|-r|-r[0-9]*|--disable-compression|--disable-compression=*)
            log_error "Removed agent option: $1; use panel configuration or administrator migration"
            exit 64
            ;;
        --install-dir)
            target_dir="$2"
            install_dir_explicit=true
            shift 2
            ;;
        --install-service-name)
            service_name="$2"
            shift 2
            ;;
        --install-ghproxy)
            github_proxy="$2"
            shift 2
            ;;
        --install-version)
            install_version="$2"
            shift 2
            ;;
        --install-runtime-identity)
            runtime_identity="$2"
            runtime_identity_explicit=true
            shift 2
            ;;
        --install-register-only)
            register_only=true
            shift
            ;;
        --install-metrics-only)
            metrics_only=true
            shift
            ;;
        --install-panel-key-id|--install-panel-public-key|--install-host-service-user|--install-host-access-config)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then log_error "Missing value for $1"; exit 64; fi
            case "$1" in
                --install-panel-key-id) panel_key_id="$2" ;;
                --install-panel-public-key) panel_public_key="$2" ;;
                --install-host-service-user) host_service_user="$2" ;;
                --install-host-access-config) host_access_config="$2" ;;
            esac
            shift 2
            ;;
        --uninstall)
            uninstall_only=true
            shift
            ;;
        --install-rescue)
            rescue_enabled=true
            shift
            ;;
        --install-setup-rescue-ssh)
            setup_rescue_ssh=true
            shift
            ;;
        --install-qga-audit)
            setup_qga_audit=true
            shift
            ;;
        --legacy)
            legacy_enrollment=true
            shift
            ;;
        --install-legacy-release)
            legacy_release=true
            shift
            ;;
        --panel-fingerprint)
            [ "$#" -ge 2 ] && [[ "$2" =~ ^[a-fA-F0-9]{64}$ ]] || { log_error "--panel-fingerprint needs the complete SHA-256 shown on /bind."; exit 64; }
            panel_fingerprint="$2"
            shift 2
            ;;
        --preauth-token)
            [ "$#" -ge 2 ] && [ -n "$2" ] || { log_error "--preauth-token requires a non-empty token."; exit 64; }
            preauth_token="$2"
            shift 2
            ;;
        --endpoint=*)
            rescue_endpoint="${1#*=}"
            komari_argv+=(--endpoint "$rescue_endpoint")
            komari_args="$komari_args --endpoint $rescue_endpoint"
            shift
            ;;
        -e|--endpoint)
            rescue_endpoint="$2"
            komari_argv+=("$1" "$2")
            komari_args="$komari_args $1 $2"
            shift 2
            ;;
        -t|--token)
            rescue_token="$2"
            komari_argv+=("$1" "$2")
            komari_args="$komari_args $1 $2"
            shift 2
            ;;
        --auto-discovery)
            legacy_discovery_requested=true
            komari_argv+=("$1" "$2")
            komari_args="$komari_args $1 $2"
            shift 2
            ;;
        --auto-discovery=?*)
            legacy_discovery_requested=true
            komari_argv+=("$1")
            komari_args="$komari_args $1"
            shift
            ;;
        --cf-access-client-id)
            cf_access_client_id="$2"
            komari_argv+=("$1" "$2")
            komari_args="$komari_args $1 $2"
            shift 2
            ;;
        --cf-access-client-secret)
            cf_access_client_secret="$2"
            komari_argv+=("$1" "$2")
            komari_args="$komari_args $1 $2"
            shift 2
            ;;
        -u|--ignore-unsafe-cert)
            ignore_unsafe_cert=true
            komari_argv+=("$1")
            komari_args="$komari_args $1"
            shift
            ;;
        --runtime-state-file|--credentials-file|--privileged-state-file|--replay-state-file)
            case "$1" in
                --runtime-state-file) runtime_state_override="$2" ;;
                --credentials-file) credentials_override="$2" ;;
                --privileged-state-file) privileged_state_override="$2" ;;
                --replay-state-file) replay_state_override="$2" ;;
            esac
            shift 2
            ;;
        --runtime-state-file=*|--credentials-file=*|--privileged-state-file=*|--replay-state-file=*)
            case "${1%%=*}" in
                --runtime-state-file) runtime_state_override="${1#*=}" ;;
                --credentials-file) credentials_override="${1#*=}" ;;
                --privileged-state-file) privileged_state_override="${1#*=}" ;;
                --replay-state-file) replay_state_override="${1#*=}" ;;
            esac
            shift
            ;;
        --install*)
            log_error "Unknown install parameter: $1"
            exit 64
            ;;
        *)
            # Non-install arguments go to komari_args
            komari_argv+=("$1")
            komari_args="$komari_args $1"
            shift
            ;;
    esac
done

# A discovery key cannot register a node. Do this before any platform install
# path can create an account, install packages or touch the registered service.
if [ "$uninstall_only" != true ] && [ "$legacy_discovery_requested" = true ]; then
    legacy_discovery_dir="$target_dir"
    if [ "$os_name" = linux ] && [ "$install_dir_explicit" = false ]; then
        legacy_discovery_dir="/usr/lib/komari/$service_name"
    fi
    legacy_discovery_file="${AGENT_AUTO_DISCOVERY_FILE:-$legacy_discovery_dir/auto-discovery.json}"
    if [ ! -f "$legacy_discovery_file" ] || [ ! -s "$legacy_discovery_file" ]; then
        log_error "Legacy auto-discovery cannot register a node. Remove --auto-discovery and enroll using komari-agent login."
        exit 1
    fi
fi

if { [ -n "$cf_access_client_id" ] && [ -z "$cf_access_client_secret" ]; } || { [ -z "$cf_access_client_id" ] && [ -n "$cf_access_client_secret" ]; }; then
    log_error "--cf-access-client-id and --cf-access-client-secret must be provided together"
    exit 1
fi

# Decide the installation path before creating accounts or touching services.
init_system=""
if [ "$setup_qga_audit" = true ] && { [ "$register_only" = true ] || [ "$metrics_only" = true ] || [ "$uninstall_only" = true ]; }; then
    log_error "--install-qga-audit requires an enrolled Linux systemd installation with host preparation"; exit 64
fi
if [ "$setup_rescue_ssh" = true ] && { [ "$rescue_enabled" != true ] || [ "$uninstall_only" = true ]; }; then
    log_error "--install-setup-rescue-ssh requires --install-rescue"; exit 64
fi
if [ "$uninstall_only" != true ]; then
    if [[ ! "$service_name" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || [[ "$service_name" = *.service ]]; then
        log_error "Invalid service name"; exit 64
    fi
    if [ "$EUID" -ne 0 ]; then
        log_error "Run this installer as root"; exit 1
    fi
    case "$os_name" in
        linux)
            if [ -d /run/systemd/system ]; then
                if ! command -v systemctl >/dev/null 2>&1 || ! systemctl list-units >/dev/null 2>&1; then
                    log_error "systemd is present but unavailable"; exit 1
                fi
                init_system=systemd
            elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1 && [ -x /sbin/openrc-run ]; then
                if [ ! -s /run/openrc/softlevel ]; then
                    log_error "OpenRC is installed but has no active runlevel"; exit 1
                fi
                init_system=openrc
            else
                log_error "Linux installation requires a running systemd or OpenRC"; exit 1
            fi
            ;;
        darwin) init_system=launchd ;;
        *) log_error "This installer supports Linux systemd, Linux OpenRC and macOS launchd"; exit 1 ;;
    esac
    if [ "$init_system" != systemd ]; then
        if [ "$setup_qga_audit" = true ]; then
            log_error "--install-qga-audit requires Linux systemd"; exit 64
        fi
        if [ "$rescue_enabled" = true ] || [ "$runtime_identity" = root-or-administrator ] ||
           [ -n "$panel_key_id$panel_public_key$host_service_user$host_access_config" ]; then
            log_error "Host privilege changes and rescue require Linux systemd. $init_system installs monitoring under a service account."; exit 64
        fi
        if [ "$register_only" = true ] || [ -n "$runtime_state_override$credentials_override$privileged_state_override$replay_state_override" ]; then
            log_error "$init_system uses the installed state directory and separate browser enrollment"; exit 64
        fi
        for argument in "${komari_argv[@]}"; do
            case "$argument" in
                --|--service-manifest|--service-manifest=*)
                    log_error "$init_system uses the installed monitoring service configuration"; exit 64 ;;
            esac
        done
        case "$init_system" in
            openrc) [ "$install_dir_explicit" = true ] || target_dir="/usr/lib/komari/$service_name" ;;
            launchd) command -v launchctl >/dev/null 2>&1 || { log_error "launchctl unavailable"; exit 1; } ;;
        esac
    fi
fi

# Detect before account creation: updates preserve the actual installed identity.
install_mode=fresh
installed_manifest="/etc/komari/services/$service_name.json"
if [ "$init_system" = systemd ]; then
    if [[ ! "$service_name" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || [[ "$service_name" = *.service ]]; then
        log_error "Invalid service name"; exit 64
    fi
    if [ -e "$installed_manifest" ] || [ -L "$installed_manifest" ]; then
        install_mode=update
    elif systemctl cat "${service_name}.service" >/dev/null 2>&1; then
        install_mode=migrate
    fi
    if [ "$install_mode" != fresh ] && [ "$runtime_identity_explicit" = true ]; then
        log_error "An update preserves service identity; change it through an approved host action"; exit 64
    fi
    if [ "$install_dir_explicit" = false ]; then
        target_dir="/usr/lib/komari/$service_name"
        # SELinux treats /usr/lib as library data. A third-party daemon in
        # /usr/libexec inherits the executable type from the system policy.
        if [ "$install_mode" = fresh ] && [ -e /sys/fs/selinux/enforce ]; then
            target_dir="/usr/libexec/komari/$service_name"
        fi
    fi
fi

case "$runtime_identity" in
    root-or-administrator)
        service_user="root"
        ;;
    current-user|service-account)
        runtime_identity="service-account"
        if [ "$os_name" = "darwin" ]; then
            service_user="_komari"
        else
            service_user="komari"
        fi
        ;;
    *)
        log_error "--install-runtime-identity must be root-or-administrator or service-account"
        exit 1
        ;;
esac

# A dedicated service account must be created by an administrator. The legacy
# current-user spelling is accepted above, but no longer runs as the invoking
# interactive user.
if [ "$uninstall_only" != true ] && [ "$runtime_identity" = "service-account" ] && [ "$os_name" = "freebsd" ]; then
    log_error "service-account runtime is not yet supported by this installer on FreeBSD"
    exit 1
fi
if [ "$runtime_identity" = "service-account" ] && [ "$EUID" -ne 0 ]; then
    log_error "service-account runtime requires running the installer as root"
    exit 1
fi
if [ "$uninstall_only" != true ] && [ "$os_name" = "linux" ]; then
    create_linux_service_account() {
    local execution_account="${1:-$service_user}"
    local nologin_shell user_shell
    if ! id -u "$execution_account" >/dev/null 2>&1; then
        log_info "Creating the unprivileged ${execution_account} service user..."
        if command -v useradd >/dev/null 2>&1; then
            nologin_shell=$(command -v nologin || printf '/usr/sbin/nologin')
            useradd --system --no-create-home --home-dir /nonexistent --shell "$nologin_shell" "$execution_account" || exit 1
        elif command -v adduser >/dev/null 2>&1; then
            adduser -S -D -H -h /nonexistent -s /sbin/nologin "$execution_account" || exit 1
        else
            log_error "Cannot create the unprivileged komari user: useradd/adduser is unavailable"
            exit 1
        fi
    elif [ "$(id -u "$execution_account")" -eq 0 ]; then
        log_error "The existing komari account is privileged; refusing a non-privileged installation"
        exit 1
    elif id -nG "$execution_account" | tr ' ' '\n' | grep -Eq '^(sudo|wheel|admin)$'; then
        log_error "The existing komari account belongs to an administrative group; refusing installation"
        exit 1
    elif user_shell=$(getent passwd "$execution_account" | cut -d: -f7) && [ "$user_shell" != "/usr/sbin/nologin" ] && [ "$user_shell" != "/sbin/nologin" ] && [ "$user_shell" != "/bin/false" ]; then
        log_error "The existing komari account has a login shell; refusing installation"
        exit 1
    fi
    }
elif [ "$uninstall_only" != true ] && [ "$runtime_identity" = "service-account" ] && [ "$os_name" = "darwin" ]; then
    create_darwin_service_account() {
    if ! id -u "$service_user" >/dev/null 2>&1; then
		service_group="_komari"
		if ! dscl . -read "/Groups/${service_group}" >/dev/null 2>&1; then
			service_gid=$(dscl . -list /Groups PrimaryGroupID | awk '$2 >= 200 && $2 < 500 { used[$2] = 1 } END { for (id = 499; id >= 200; id--) if (!used[id]) { print id; exit } }')
			if [ -z "$service_gid" ]; then
				log_error "Cannot allocate a system GID for ${service_group}"
				exit 1
			fi
			dscl . -create "/Groups/${service_group}"
			dscl . -create "/Groups/${service_group}" PrimaryGroupID "$service_gid"
		else
			service_gid=$(dscl . -read "/Groups/${service_group}" PrimaryGroupID | awk '{print $2}')
		fi
        service_uid=$(dscl . -list /Users UniqueID | awk '$2 >= 200 && $2 < 500 { used[$2] = 1 } END { for (id = 499; id >= 200; id--) if (!used[id]) { print id; exit } }')
        if [ -z "$service_uid" ]; then
            log_error "Cannot allocate a system UID for ${service_user}"
            exit 1
        fi
        log_info "Creating the non-login ${service_user} service user..."
        dscl . -create "/Users/${service_user}"
        dscl . -create "/Users/${service_user}" UniqueID "$service_uid"
        dscl . -create "/Users/${service_user}" PrimaryGroupID "$service_gid"
        dscl . -create "/Users/${service_user}" UserShell /usr/bin/false
        dscl . -create "/Users/${service_user}" NFSHomeDirectory /var/empty
        dscl . -create "/Users/${service_user}" IsHidden 1
    elif [ "$(id -u "$service_user")" -eq 0 ]; then
        log_error "The existing ${service_user} account is privileged; refusing installation"
        exit 1
    elif id -nG "$service_user" | tr ' ' '\n' | grep -Eq '^(admin|wheel)$'; then
        log_error "The existing ${service_user} account belongs to an administrative group; refusing installation"
        exit 1
    elif user_shell=$(dscl . -read "/Users/${service_user}" UserShell | awk '{print $2}') && [ "$user_shell" != "/usr/bin/false" ] && [ "$user_shell" != "/usr/sbin/nologin" ]; then
        log_error "The existing ${service_user} account has a login shell; refusing installation"
        exit 1
    fi
    }
fi

# Installation, identity-preserving migration and binary updates use the same
# reviewed host tool. Re-running this script never uninstalls an existing node.
if [ "$init_system" = systemd ]; then
    if [ "$EUID" -ne 0 ]; then
        log_error "Run this installer as root"
        exit 1
    fi
    if [ "$rescue_enabled" = true ] && { [ "$register_only" = true ] || [ "$metrics_only" = true ]; }; then
        log_error "--install-rescue requires enrollment and full host preparation"; exit 64
    fi
    if [ -n "$runtime_state_override$credentials_override$privileged_state_override$replay_state_override" ]; then
        log_error "Custom state paths require an explicit reviewed host migration"
        exit 1
    fi
    [[ "$target_dir" = /* ]] || target_dir="$PWD/$target_dir"
    ensure_root_dir() {
        local path="$1" owner mode
        if [ -L "$path" ]; then log_error "Symlink in trusted path: $path"; exit 1; fi
        if [ ! -d "$path" ]; then
            ensure_root_dir "$(dirname "$path")"
            mkdir -m 755 "$path" || exit 1
        fi
        owner=$(stat -c '%u' "$path") || exit 1
        mode=$(stat -c '%a' "$path") || exit 1
        if [ "$owner" != 0 ] || (( (8#$mode & 0022) != 0 )); then
            log_error "Untrusted owner or permissions at $path"; exit 1
        fi
        [ "$path" = / ] || ensure_root_dir "$(dirname "$path")"
    }
    ensure_root_file() {
        local path="$1" owner mode
        ensure_root_dir "$(dirname "$path")"
        if [ -L "$path" ] || [ ! -f "$path" ]; then
            log_error "Trusted regular file required: $path"; exit 1
        fi
        owner=$(stat -c '%u' "$path") || exit 1
        mode=$(stat -c '%a' "$path") || exit 1
        if [ "$owner" != 0 ] || (( (8#$mode & 0022) != 0 )); then
            log_error "Untrusted owner or permissions at $path"; exit 1
        fi
    }
    prepare_service_directories() {
        local binary_dir="$1" path
        # Host's mkdir(0755) inherits our private umask(077). Prepare the
        # public program/registry directories explicitly, including repair of
        # mode-0700 directories left by earlier installs or migrations. Never
        # recurse into credentials, state, bootstrap files or host journals.
        ensure_root_dir "$binary_dir"
        for path in /etc/komari /etc/komari/services; do
            ensure_root_dir "$path"
            chmod 755 "$path" || exit 1
        done
        case "$binary_dir" in
            "/usr/lib/komari/$service_name"|"/usr/libexec/komari/$service_name")
                chmod 755 "$(dirname "$binary_dir")" || exit 1 ;;
        esac
        chmod 755 "$binary_dir" || exit 1
    }
    prepare_state_parent() {
        local path=/var/lib/komari owner mode legacy_uid legacy_home
        ensure_root_dir /var/lib
        if [ -L "$path" ] || { [ -e "$path" ] && [ ! -d "$path" ]; }; then
            log_error "State parent must be a real directory: $path"; exit 1
        fi
        if [ -d "$path" ]; then
            owner=$(stat -c '%u' "$path") || exit 1
            mode=$(stat -c '%a' "$path") || exit 1
            if [ "$owner" != 0 ]; then
                legacy_uid=$(id -u komari 2>/dev/null) || { log_error "Unknown state parent owner"; exit 1; }
                legacy_home=$(getent passwd komari | cut -d: -f6) || exit 1
                if [ "$owner" != "$legacy_uid" ] || [ "$legacy_home" != "$path" ] || (( (8#$mode & 0022) != 0 )); then
                    log_error "Refusing to adopt an unknown or writable state parent: $path"; exit 1
                fi
                # /var/lib is already trusted, so the account cannot rename this
                # entry. Remove its ownership before chmod; never recurse into
                # state or credentials, follow a link, or reset node identity.
                chown --no-dereference root:root "$path" || exit 1
                chmod 755 "$path" || exit 1
                log_info "Repaired the legacy service-home/state-parent collision; existing contents retained."
            fi
        fi
        ensure_root_dir "$path"
        chmod 755 "$path" || exit 1
    }
    # Ubuntu may grant syslog group write access to /var/log. Keep recovery
    # binaries and private diagnostics under the protected host state tree.
    ensure_root_dir /var/lib/komari-host/installer-logs
    log_directory=$(mktemp -d /var/lib/komari-host/installer-logs/run.XXXXXXXX) || exit 1
    chmod 700 "$log_directory" || exit 1
    install_log="$log_directory/install.log"
    (umask 077; touch "$install_log") || exit 1
    exec > >(tee -a "$install_log") 2>&1
    installer_cleanup() {
        local status=$?
        trap - EXIT
        set +e
        [ -z "${host_stage:-}" ] || rm -f -- "$host_stage"
        if [ "$status" -ne 0 ] && [ "${update_started:-false}" = true ]; then
            log_error "Update did not complete; restoring the previous Agent and Host binaries."
            rollback_ok=true
            if [ -n "${agent_rollback:-}" ] && [ -f "$agent_rollback" ]; then
                rollback_stage=$(mktemp "$(dirname "$agent_path")/.komari-agent-rollback.XXXXXXXX") || {
                    rollback_ok=false
                    log_error "Could not stage the previous Agent binary."
                    rollback_stage=""
                }
                if [ -n "$rollback_stage" ]; then
                    if install -m 755 "$agent_rollback" "$rollback_stage" && mv -fT -- "$rollback_stage" "$agent_path"; then
                        log_info "Restored previous Agent binary."
                    else
                        rm -f -- "$rollback_stage"
                        rollback_ok=false
                        log_error "Could not restore the previous Agent binary."
                    fi
                fi
            else
                rollback_ok=false
                log_error "Previous Agent binary backup is missing."
            fi
            if [ -n "${host_rollback:-}" ] && [ -f "$host_rollback" ]; then
                rollback_stage=$(mktemp "$(dirname "$host_path")/.komari-host-rollback.XXXXXXXX") || {
                    rollback_ok=false
                    log_error "Could not stage the previous Host binary."
                    rollback_stage=""
                }
                if [ -n "$rollback_stage" ]; then
                    if install -m 755 "$host_rollback" "$rollback_stage" && mv -fT -- "$rollback_stage" "$host_path"; then
                        log_info "Restored previous Host binary."
                    else
                        rm -f -- "$rollback_stage"
                        rollback_ok=false
                        log_error "Could not restore the previous Host binary."
                    fi
                fi
            else
                rollback_ok=false
                log_error "Previous Host binary backup is missing."
            fi
            if [ "${service_was_active:-false}" = true ]; then
                systemctl reset-failed "${service_name}.service" >/dev/null 2>&1
                if systemctl restart "${service_name}.service" && systemctl is-active --quiet "${service_name}.service"; then
                    log_info "Restarted the service with the previous binaries."
                else
                    rollback_ok=false
                    log_error "Service did not recover after binary rollback; inspect the retained journal."
                fi
            fi
            if [ "$rollback_ok" = true ]; then log_info "Binary rollback completed."; else log_error "Binary rollback was incomplete; manual recovery is required."; fi
        fi
        if [ "$status" -ne 0 ]; then
            systemctl show "${service_name}.service" --property=ActiveState,SubState,Result,NRestarts > "$log_directory/service-status.log" 2>&1 || true
            journalctl -u "${service_name}.service" -n 120 --no-pager > "$log_directory/service-journal.log" 2>&1 || true
            systemctl show "${service_name}-rescue.service" --property=ActiveState,SubState,Result,NRestarts > "$log_directory/rescue-status.log" 2>&1 || true
            journalctl -u "${service_name}-rescue.service" -n 120 --no-pager > "$log_directory/rescue-journal.log" 2>&1 || true
            log_error "Installation failed (exit $status). Logs: $log_directory"
        else
            log_info "Installation log: $install_log"
        fi
        printf '%s\n' "$status" > "$log_directory/exit-code.txt"
        [ -z "${staging:-}" ] || rm -rf -- "$staging"
        exit "$status"
    }
    trap installer_cleanup EXIT
    trap 'log_error "Installer failed at line $LINENO"' ERR
    set -Ee -o pipefail
    umask 077
    log_info "Service: $service_name; operation: $install_mode"
    # Install every missing dependency in one package-manager transaction,
    # before account creation, downloads or replacement of installed binaries.
    missing_packages=()
    require_command() { command -v "$1" >/dev/null 2>&1 || missing_packages+=("$2"); }
    require_command python3 python3
    require_command curl curl
    require_command openssl openssl
    require_command flock util-linux
    require_command runuser util-linux
    require_command useradd passwd
    if [ "$metrics_only" != true ]; then
        [ -x /usr/bin/pamtester ] || missing_packages+=(pamtester)
    fi
    has_system_ca_bundle() {
        [ -s /etc/ssl/certs/ca-certificates.crt ] ||
            [ -s /etc/pki/tls/certs/ca-bundle.crt ] ||
            [ -s /etc/ssl/ca-bundle.pem ]
    }
    has_system_ca_bundle || missing_packages+=(ca-certificates)
    apt_updated=false
    if [ "${#missing_packages[@]}" -gt 0 ]; then
        mapfile -t missing_packages < <(printf '%s\n' "${missing_packages[@]}" | sort -u)
        log_info "Installing host prerequisites in one package-manager transaction: ${missing_packages[*]}"
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update
            apt_updated=true
            apt-get install -y --no-install-recommends "${missing_packages[@]}"
        elif command -v dnf >/dev/null 2>&1; then
            for i in "${!missing_packages[@]}"; do
                case "${missing_packages[$i]}" in
                    passwd) missing_packages[$i]=shadow-utils ;;
                esac
            done
            dnf install -y "${missing_packages[@]}"
        elif command -v yum >/dev/null 2>&1; then
            for i in "${!missing_packages[@]}"; do
                case "${missing_packages[$i]}" in
                    passwd) missing_packages[$i]=shadow-utils ;;
                esac
            done
            yum install -y "${missing_packages[@]}"
        elif command -v pacman >/dev/null 2>&1; then
            for i in "${!missing_packages[@]}"; do
                case "${missing_packages[$i]}" in passwd) missing_packages[$i]=shadow ;; esac
            done
            pacman -S --noconfirm --needed "${missing_packages[@]}"
        elif command -v apk >/dev/null 2>&1; then
            if [ "$metrics_only" != true ] && [ ! -x /usr/bin/pamtester ]; then
                log_error "Alpine Linux does not package pamtester; install with --install-metrics-only or provide /usr/bin/pamtester before installing the full Agent."
                exit 1
            fi
            for i in "${!missing_packages[@]}"; do
                case "${missing_packages[$i]}" in
                    passwd) missing_packages[$i]=shadow ;;
                    pamtester) missing_packages[$i]= ;;
                esac
            done
            apk_packages=()
            for pkg in "${missing_packages[@]}"; do
                [ -z "$pkg" ] || apk_packages+=("$pkg")
            done
            [ "${#apk_packages[@]}" -eq 0 ] || apk add --no-cache "${apk_packages[@]}"
        elif command -v zypper >/dev/null 2>&1; then
            for i in "${!missing_packages[@]}"; do
                case "${missing_packages[$i]}" in passwd) missing_packages[$i]=shadow ;; esac
            done
            zypper --non-interactive install "${missing_packages[@]}"
        else
            log_error "Install these dependencies with your distribution package manager, then retry: ${missing_packages[*]}"; exit 1
        fi
    fi
    for required_command in python3 curl openssl flock runuser useradd; do
        command -v "$required_command" >/dev/null 2>&1 || { log_error "Required command remains unavailable after dependency installation: $required_command"; exit 1; }
    done
    if [ "$metrics_only" != true ] && [ ! -x /usr/bin/pamtester ]; then
        log_error "pamtester is still unavailable at /usr/bin/pamtester after dependency installation"; exit 1
    fi
    has_system_ca_bundle || { log_error "No usable system CA bundle found after dependency installation"; exit 1; }
    ensure_plugin_sandbox_prereqs() {
        local bwrap_ok=false candidate pkg_ok=false restrict_file=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
        for candidate in /usr/bin/bwrap /bin/bwrap; do
            if [ -x "$candidate" ]; then bwrap_ok=true; break; fi
        done
        if [ "$bwrap_ok" != true ]; then
            log_info "Installing Bubblewrap (bwrap) for plugin sandboxes..."
            if command -v apt-get >/dev/null 2>&1; then
                if [ "$apt_updated" != true ]; then
                    apt-get update || true
                    apt_updated=true
                fi
                if apt-get install -y --no-install-recommends bubblewrap; then pkg_ok=true; fi
            elif command -v dnf >/dev/null 2>&1; then
                if dnf install -y bubblewrap; then pkg_ok=true; fi
            elif command -v yum >/dev/null 2>&1; then
                if yum install -y bubblewrap; then pkg_ok=true; fi
            elif command -v pacman >/dev/null 2>&1; then
                if pacman -S --noconfirm --needed bubblewrap; then pkg_ok=true; fi
            elif command -v apk >/dev/null 2>&1; then
                if apk add --no-cache bubblewrap; then pkg_ok=true; fi
            elif command -v zypper >/dev/null 2>&1; then
                if zypper --non-interactive install bubblewrap; then pkg_ok=true; fi
            fi
            if [ "$pkg_ok" != true ]; then
                log_warning "Bubblewrap (bubblewrap) could not be auto-installed; offline/sandboxed plugin jobs will remain unavailable until bubblewrap is installed."
            fi
        fi
        if [ -r "$restrict_file" ] && [ "$(tr -d '[:space:]' < "$restrict_file" 2>/dev/null || true)" = "1" ] &&
           [ -d /etc/apparmor.d ] && [ -x /usr/sbin/apparmor_parser ]; then
            if [ -f /etc/apparmor.d/bwrap ] && grep -q 'userns' /etc/apparmor.d/bwrap 2>/dev/null; then
                if [ -f /etc/apparmor.d/komari-bwrap ] && grep -q 'komari' /etc/apparmor.d/komari-bwrap 2>/dev/null; then
                    rm -f -- /etc/apparmor.d/komari-bwrap || true
                fi
                if ! /usr/sbin/apparmor_parser -r /etc/apparmor.d/bwrap; then
                    log_warning "Could not reload /etc/apparmor.d/bwrap; AppArmor userns restriction may affect plugin sandboxes."
                fi
            else
                local profile_stage
                profile_stage=$(mktemp /etc/apparmor.d/.komari-bwrap.XXXXXXXX) || profile_stage=""
                if [ -n "$profile_stage" ]; then
                    cat > "$profile_stage" <<'APPARMOR_BWRAP'
# Managed by komari-agent installer
abi <abi/4.0>,
include <tunables/global>

profile komari-bwrap /{usr/,}bin/bwrap flags=(unconfined) {
  userns,
}
APPARMOR_BWRAP
                    chmod 644 "$profile_stage"
                    mv -fT -- "$profile_stage" /etc/apparmor.d/komari-bwrap
                    if ! /usr/sbin/apparmor_parser -r /etc/apparmor.d/komari-bwrap; then
                        log_warning "Could not load /etc/apparmor.d/komari-bwrap; AppArmor userns restriction may affect plugin sandboxes."
                    fi
                fi
            fi
        fi
    }
    if [ "$metrics_only" != true ]; then
        ensure_plugin_sandbox_prereqs
    fi
    # Serialize installer invocations; host commands retain their own independent lock.
    # /run/lock is normally shared and writable. Do not chmod it or require
    # exclusive root ownership of the distribution's shared lock directory.
    ensure_root_dir /run/komari-installer
    installer_lock=/run/komari-installer/installer.lock
    if [ -e "$installer_lock" ] || [ -L "$installer_lock" ]; then ensure_root_file "$installer_lock"; fi
    exec 9>"$installer_lock"
    flock -n 9 || { log_error "Another installer is running"; exit 1; }
    create_linux_service_account komari
    if [ "$install_mode" = fresh ]; then
        prepare_state_parent
        if [ -e "/var/lib/komari/$service_name" ] || [ -L "/var/lib/komari/$service_name" ]; then
            log_error "Existing node state has no service registration: /var/lib/komari/$service_name. Preserve it and recover its registration before reinstalling."
            exit 1
        fi
        ensure_root_dir "$target_dir"
    fi
    if [ "$install_mode" != fresh ]; then
        for arg in "${komari_argv[@]}"; do
            case "$arg" in
                --endpoint|-e|"$rescue_endpoint") ;;
                *) log_error "Existing node configuration is preserved. Change local flags in the installed config, not update arguments."; exit 64 ;;
            esac
        done
    fi
    service_was_active=false
    if systemctl is-active --quiet "${service_name}.service"; then service_was_active=true; fi
    case "$(uname -m)" in
        x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; i?86) arch=386 ;;
        armv7*|armv6*) arch=arm ;; loongarch64) arch=loong64 ;;
        *) log_error "Unsupported architecture"; exit 1 ;;
    esac
    release_base="https://github.com/${release_repository}/releases"
    [ -z "$github_proxy" ] || release_base="${github_proxy%/}/${release_base}"
    prepare_release_verification || exit 1
    if [ "$install_mode" = update ]; then
        ensure_root_file "$installed_manifest"
        installed_policy_path=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["host_policy_file"])' "$installed_manifest") || exit 1
        ensure_root_file "$installed_policy_path"
    fi
    rescue_profile=$(installed_rescue_release_profile "$installed_manifest") || exit 1
    if [ "$rescue_profile" = .release.pq.json ] && [ "$release_manifest_suffix" != .release.pq.json ]; then
        log_error "The installed Rescue pins an ML-DSA-65 publisher. Use OpenSSL with ML-DSA-65 to upgrade it."
        exit 1
    elif [ "$rescue_profile" = .release.json ]; then
        if [ -n "${KOMARI_RELEASE_PQ_PUBLIC_FILE:-}" ]; then
            log_error "The configured publisher conflicts with the installed Rescue's Ed25519 publisher."
            exit 1
        fi
        release_manifest_suffix=$rescue_profile
    fi
    needs_fingerprint="$panel_fingerprint"
    if [ "$legacy_enrollment" != true ] && [ "$install_mode" = fresh ] && [ "$register_only" != true ]; then
        needs_fingerprint=true
    elif [ "$rescue_profile" = .release.pq.json ]; then
        needs_fingerprint=true
    fi
    resolve_release_version linux "$arch" "$install_version" true "${rescue_profile:-${KOMARI_RELEASE_PQ_PUBLIC_FILE:-}}" "$needs_fingerprint" || exit 1
    install_version=$resolved_version
    release_path="download/${install_version}"
    ensure_root_dir /var/cache/komari-installer
    staging=$(mktemp -d /var/cache/komari-installer/download.XXXXXXXX) || exit 1
    publisher_file="${KOMARI_RELEASE_PQ_PUBLIC_FILE:-$staging/publisher.json}"
    if [ -z "${KOMARI_RELEASE_PQ_PUBLIC_FILE:-}" ]; then
        printf '%s\n' "$official_pq_publisher" > "$publisher_file"
    fi
    agent_digest=""
    host_digest=""
    for component in komari-agent komari-host; do
        asset="${component}-linux-${arch}"
        binary_path="${staging}/${component}"
        checksum=$(curl -fsSL "${release_base}/${release_path}/${asset}.sha256") || exit 1
        expected="${checksum%% *}"
        [[ "$expected" =~ ^[a-fA-F0-9]{64}$ ]] || { log_error "Invalid release checksum"; exit 1; }
        (umask 077; curl -fsSL -o "$binary_path" "${release_base}/${release_path}/${asset}") || exit 1
        curl -fsSL -o "$binary_path.release.json" "${release_base}/${release_path}/${asset}${release_manifest_suffix}" || {
            log_error "Publisher signature unavailable for $asset ($install_version). Choose a signed release."
            exit 1
        }
        actual=$(verify_release_asset "$binary_path" "$binary_path.release.json" "$component" "$install_version" linux "$arch") || exit 1
        [ "$actual" = "$expected" ] || { log_error "Checksum mismatch for $asset"; exit 1; }
        chmod 755 "$binary_path" || exit 1
        [ "$component" != komari-agent ] || agent_digest="$expected"
        [ "$component" != komari-host ] || host_digest="$expected"
    done
    if [ -n "$needs_fingerprint" ] && ! "$staging/komari-agent" login --help | grep -F -- --panel-fingerprint >/dev/null; then
        log_error "The verified Agent release does not support SHA-256 enrollment. Choose a newer signed release."
        exit 1
    fi
    if [ "$setup_qga_audit" = true ]; then
        qga_usage=$("$staging/komari-host" setup-qga-audit -h 2>&1) || true
        if [[ "$qga_usage" != *"Usage of setup-qga-audit:"* ]]; then
            log_error "Signed Host $install_version lacks QGA setup. Use --install-version with a signed QGA-capable release."; exit 1
        fi
    fi
    case "$install_mode" in
        fresh)
            prepare_service_directories "$target_dir"
            # Failed attempts may have left trusted binaries but no node. Both
            # downloads are complete and verified before either is published.
            for component in komari-agent komari-host; do
                destination="${target_dir}/${component}"
                if [ -e "$destination" ] || [ -L "$destination" ]; then ensure_root_file "$destination"; fi
            done
            for component in komari-agent komari-host; do
                destination="${target_dir}/${component}"
                # Create the executable in its destination directory so it
                # inherits the local file type instead of the download cache's.
                binary_stage=$(mktemp "${target_dir}/.${component}.XXXXXXXX") || exit 1
                if ! install -m 755 "$staging/$component" "$binary_stage" || ! mv -fT -- "$binary_stage" "$destination"; then
                    rm -f -- "$binary_stage"
                    exit 1
                fi
            done
            "${target_dir}/komari-host" install --service "$service_name" --user "$service_user" --binary-dir "$target_dir" -- "${komari_argv[@]}" || exit 1
            agent_path="${target_dir}/komari-agent"
            host_path="${target_dir}/komari-host"
            ;;
        migrate)
            if systemctl cat "${service_name}-rescue.service" >/dev/null 2>&1; then
                log_error "An existing legacy rescue service needs a reviewed migration; refusing to upgrade only its Agent."
                exit 1
            fi
            log_info "Migrating the existing service; preserving node files, service identity and local remote-control restrictions."
            "$staging/komari-host" migrate --service "$service_name" --legacy-disable preserve > "$log_directory/migration-preview.json" || exit 1
            prepare_service_directories "/usr/lib/komari/$service_name"
            "$staging/komari-host" migrate --service "$service_name" --legacy-disable preserve --agent-artifact "$staging/komari-agent" --sha256 "$agent_digest" --commit || exit 1
            agent_path="/usr/lib/komari/$service_name/komari-agent"
            host_path="/usr/lib/komari/$service_name/komari-host"
            ;;
        update)
            ensure_root_file "$installed_manifest"
            python3 - "$installed_manifest" "$service_name" > "$staging/installed-paths" <<'INSTALLED_PATHS'
import json, os, sys
with open(sys.argv[1]) as f:
    m = json.load(f)
if m.get('version') != 2 or m.get('service_name') != sys.argv[2]:
    raise SystemExit('Installed manifest version or service does not match')
for field in ('executable', 'host_tool', 'host_policy_file'):
    path = m.get(field)
    if not isinstance(path, str) or not os.path.isabs(path) or any(c in path for c in '\x00\r\n'):
        raise SystemExit('Invalid installed binary path')
    sys.stdout.write(path + '\n')
INSTALLED_PATHS
            [ "$?" -eq 0 ] || exit 1
            mapfile -t installed_paths < "$staging/installed-paths"
            agent_path="${installed_paths[0]}"
            host_path="${installed_paths[1]}"
            ensure_root_file "$agent_path"
            ensure_root_file "$host_path"
            # Both installed and staged tools must understand the protected
            # installation. The staged target also checks pending transactions
            # before any rollback copies, programs or services are changed.
            "$host_path" diagnose --manifest "$installed_manifest" || exit 1
            "$staging/komari-host" diagnose --manifest "$installed_manifest" > "$log_directory/target-host-readiness.log" || {
                log_error "Target Host binary cannot read this installed manifest; refusing an incompatible upgrade/downgrade before changing files."
                exit 1
            }
            "$staging/komari-host" check-upgrade --manifest "$installed_manifest" || exit 1
            installed_policy="${installed_paths[2]}"
            ensure_root_file "$installed_policy"
            installed_helper=$(python3 - "$installed_policy" <<'HELPER_STATE'
import json, sys
with open(sys.argv[1]) as f:
    policy = json.load(f)
if not isinstance(policy.get('helper_installed'), bool):
    raise SystemExit('Installed policy has no valid helper installation state')
print('true' if policy['helper_installed'] else 'false')
HELPER_STATE
            ) || exit 1
            helper_path="$(dirname "$host_path")/komari-agent-rescue"
            helper_config="$(dirname "$host_path")/rescue.json"
            helper_unit="/etc/systemd/system/${service_name}-rescue.service"
            helper_found=false
            for path in "$helper_path" "$helper_config" "$helper_unit"; do
                if [ -e "$path" ] || [ -L "$path" ]; then helper_found=true; fi
            done
            if [ "$installed_helper" != true ] && { [ "$helper_found" = true ] || systemctl cat "${service_name}-rescue.service" >/dev/null 2>&1; }; then
                log_error "Rescue files/service exist but the protected policy does not register them. Reconcile the installation before upgrading; no binaries were changed."
                exit 1
            fi
            if [ "$installed_helper" = true ]; then
                if [ "$register_only" = true ]; then
                    log_error "Registration-only mode cannot coordinate an installed rescue upgrade; rerun without --install-register-only."
                    exit 1
                fi
                for path in "$helper_path" "$helper_config" "$helper_unit"; do ensure_root_file "$path"; done
                helper_asset="komari-agent-rescue-linux-${arch}"
                log_info "Installed rescue detected. Staging $install_version and its publisher signature before changing any installed program."
                curl -fsSL -o "$staging/komari-agent-rescue" "${release_base}/${release_path}/${helper_asset}" || exit 1
                curl -fsSL -o "$staging/komari-agent-rescue.release.json" "${release_base}/${release_path}/${helper_asset}${release_manifest_suffix}" || {
                    log_error "Target release lacks signed rescue metadata; previous Agent, Host and rescue remain unchanged."
                    exit 1
                }
                publisher_args=()
                if [ -n "${KOMARI_RELEASE_PQ_PUBLIC_FILE:-}" ]; then
                    publisher_args+=(--pq-publisher-file "$KOMARI_RELEASE_PQ_PUBLIC_FILE")
                fi
                "$staging/komari-host" upgrade-installed-rescue --manifest "$installed_manifest" \
                    --agent-artifact "$staging/komari-agent" --agent-sha256 "$agent_digest" \
                    --host-artifact "$staging/komari-host" --host-sha256 "$host_digest" \
                    --agent-release-manifest "$staging/komari-agent.release.json" \
                    --host-release-manifest "$staging/komari-host.release.json" \
                    --helper-artifact "$staging/komari-agent-rescue" \
                    --release-manifest "$staging/komari-agent-rescue.release.json" --version "$install_version" \
                    "${publisher_args[@]}" || exit 1
                rescue_upgrade_complete=true
                # The coordinator holds the host operation lock, preserves both
                # services' states, checks health and restores all three on error.
            else
                prepare_service_directories "$(dirname "$agent_path")"
                # Prepare both rollback copies and the replacement Host before the
                # Agent is touched. Keep recovery copies in the protected log dir.
                agent_rollback="$log_directory/agent.previous"
                host_rollback="$log_directory/host.previous"
                install -m 700 "$agent_path" "$agent_rollback" || exit 1
                install -m 700 "$host_path" "$host_rollback" || exit 1
                host_stage=$(mktemp "$(dirname "$host_path")/.komari-host-update.XXXXXXXX") || exit 1
                if ! cp "$staging/komari-host" "$host_stage" || ! chmod 755 "$host_stage"; then
                    rm -f -- "$host_stage"; exit 1
                fi
                ensure_root_dir "/var/lib/komari-host/$service_name"
                host_backup="/var/lib/komari-host/$service_name/host.previous"
                if [ -e "$host_backup" ] || [ -L "$host_backup" ]; then ensure_root_file "$host_backup"; fi
                install -m 700 "$host_rollback" "$host_backup" || { rm -f -- "$host_stage"; exit 1; }
                "$staging/komari-host" update --manifest "$installed_manifest" --artifact "$staging/komari-agent" --sha256 "$agent_digest" || exit 1
                update_started=true
                # The host binary is not resident in the daemon. Replace it only
                # after the target Host has atomically updated the Agent.
                mv -fT -- "$host_stage" "$host_path" || { rm -f -- "$host_stage"; exit 1; }
            fi
            ;;
    esac
    ensure_root_dir /usr/local/bin
    if [ "$service_name" = komari-agent ]; then
        for component in komari-agent komari-host; do
            link_path="/usr/local/bin/$component"
            if [ -e "$link_path" ] && [ ! -L "$link_path" ]; then
                log_warning "Existing regular command retained: $link_path"
                continue
            fi
            if [ "$component" = komari-agent ]; then link_target="$agent_path"; else link_target="$host_path"; fi
            ln -sfnT -- "$link_target" "$link_path" || exit 1
        done
    fi
    # Read only reviewed root-owned metadata. Never source JSON as shell code.
    ensure_root_file "$installed_manifest"
    python3 - "$installed_manifest" "$service_name" > "$staging/service-fields" <<'SERVICE_FIELDS'
import json, os, re, sys
with open(sys.argv[1]) as f:
    m = json.load(f)
if m.get('version') != 2 or m.get('service_name') != sys.argv[2]:
    raise SystemExit('Installed manifest version or service does not match')
for field in ('service_user', 'executable', 'host_tool', 'credentials_file', 'host_policy_file'):
    value = m.get(field)
    if not isinstance(value, str) or not value or any(c in value for c in '\x00\r\n'):
        raise SystemExit('Invalid installed service field')
    if field == 'service_user':
        if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]*', value):
            raise SystemExit('Invalid service account')
    elif not os.path.isabs(value):
        raise SystemExit('Absolute installed paths required')
    print(value)
SERVICE_FIELDS
    mapfile -t service_fields < "$staging/service-fields"
    # The manifest keeps the original account for demotion. A host operation
    # changes the effective systemd User and ownership without rewriting it.
    service_user=$(systemctl show "${service_name}.service" --property=User --value)
    service_user="${service_user:-root}"
    if [[ ! "$service_user" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || ! id -u "$service_user" >/dev/null 2>&1; then
        log_error "Cannot establish the effective installed service account"; exit 1
    fi
    agent_path="${service_fields[1]}"
    host_path="${service_fields[2]}"
    credentials_path="${service_fields[3]}"
    trust_path="$(dirname "${service_fields[4]}")/$service_name.trust.json"
    ensure_root_file "$agent_path"
    ensure_root_file "$host_path"
    # Root can execute through a mode-0700 parent, so root-only diagnostics
    # missed broken non-root migrations. Check as the actual service account
    # before enrollment or declaring even a registration-only install ready.
    if ! runuser -u "$service_user" -- test -x "$agent_path" ||
       ! runuser -u "$service_user" -- test -r "$installed_manifest" ||
       ! runuser -u "$service_user" -- test -r "${service_fields[4]}"; then
        log_error "Service account $service_user cannot access its executable or installation metadata. Inspect parent directory permissions; node state has been preserved."
        exit 1
    fi
    enrolled_now=false
    if [ "$register_only" != true ]; then
        # Read node metadata as its own account, never log the credentials JSON.
        read_identity() {
            runuser -u "$service_user" -- python3 - "$credentials_path" > "$staging/identity-fields" <<'IDENTITY_FIELDS'
import json, os, sys, uuid
if not os.path.exists(sys.argv[1]):
    raise SystemExit(0)
try:
    with open(sys.argv[1]) as f:
        i = json.load(f)
    agent = str(uuid.UUID(i['agent_id']))
    endpoint = i['endpoint']
    if not isinstance(endpoint, str) or not endpoint or any(c in endpoint for c in '\x00\r\n'):
        raise ValueError()
    ca = i.get('agent_ca_file', '')
    pin = i.get('agent_pin_file', '')
    panel = i.get('agent_panel_key', '')
    pq = i.get('key_algorithm') == 6
    if sum(bool(anchor) for anchor in (ca, pin, panel)) != int(pq):
        raise ValueError()
    if panel:
        import base64
        if len(base64.b64decode(panel, validate=True)) != 1952:
            raise ValueError()
    for path in (ca, pin):
        if not isinstance(path, str) or any(c in path for c in '\x00\r\n'):
            raise ValueError()
        if path and (not os.path.isabs(path) or not os.path.isfile(path) or not os.access(path, os.R_OK)):
            raise ValueError()
except Exception:
    raise SystemExit('Existing credentials cannot be read; preserve them and use reauth/recovery instead of reinstalling')
print(agent)
print(endpoint)
print(ca)
print(pin)
print(panel)
IDENTITY_FIELDS
        }
        read_identity || exit 1
        mapfile -t identity_fields < "$staging/identity-fields"
        if [ "${#identity_fields[@]}" -eq 0 ]; then
            if [ -z "$rescue_endpoint" ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
                read -r -p 'Panel HTTPS address: ' rescue_endpoint </dev/tty
            fi
            [ -n "$rescue_endpoint" ] || { log_error "Enrollment needs --endpoint https://your-panel; rerun this command with it. Registration is retained."; exit 1; }
            log_info "Opening browser approval enrollment as $service_user (no system password is requested)."
            login_options=()
            if [ "$legacy_enrollment" = true ]; then
                login_options+=(--legacy)
            elif [ -n "$panel_fingerprint" ]; then
                login_options+=(--panel-fingerprint "$panel_fingerprint")
            fi
            if [ -n "$preauth_token" ]; then
                login_options+=(--preauth-token "$preauth_token")
            fi
            runuser -u "$service_user" -- env "KOMARI_AGENT_PQ_CA=${KOMARI_AGENT_PQ_CA:-}" \
                "KOMARI_AGENT_PQ_PIN_FILE=${KOMARI_AGENT_PQ_PIN_FILE:-}" \
                "AGENT_CF_ACCESS_CLIENT_ID=$cf_access_client_id" "AGENT_CF_ACCESS_CLIENT_SECRET=$cf_access_client_secret" \
                "$agent_path" login --credentials-file "$credentials_path" --endpoint "$rescue_endpoint" "${login_options[@]}" || exit 1
            read_identity || exit 1
            mapfile -t identity_fields < "$staging/identity-fields"
            [ "${#identity_fields[@]}" -eq 5 ] || { log_error "Enrollment did not create a node identity"; exit 1; }
            enrolled_now=true
        fi
        node_id="${identity_fields[0]}"
        node_endpoint="${identity_fields[1]}"
        node_ca="${identity_fields[2]}"
        node_pin="${identity_fields[3]}"
        node_panel="${identity_fields[4]}"
        if [ -n "${KOMARI_AGENT_PQ_CA:-}" ] && [ "$KOMARI_AGENT_PQ_CA" != "$node_ca" ]; then
            log_error "KOMARI_AGENT_PQ_CA differs from the enrolled Agent CA path. Use the saved path or perform an explicit migration."; exit 1
        fi
        if [ -n "${KOMARI_AGENT_PQ_PIN_FILE:-}" ] && [ "$KOMARI_AGENT_PQ_PIN_FILE" != "$node_pin" ]; then
            log_error "KOMARI_AGENT_PQ_PIN_FILE differs from the enrolled panel pin path. Use the saved path or run explicit reauth."; exit 1
        fi
        # Agent login stores an HTTPS URL when given a bare panel address.
        requested_endpoint="${rescue_endpoint#"${rescue_endpoint%%[![:space:]]*}"}"
        requested_endpoint="${requested_endpoint%"${requested_endpoint##*[![:space:]]}"}"
        if [[ -n "$requested_endpoint" && "$requested_endpoint" != *://* ]]; then
            requested_endpoint="https://$requested_endpoint"
        fi
        if [ -n "$rescue_endpoint" ] && [ "${requested_endpoint%/}" != "${node_endpoint%/}" ]; then
            log_error "Endpoint differs from the enrolled node; existing credentials are preserved"; exit 1
        fi
        if [ "$metrics_only" != true ]; then
            if [ -e "$trust_path" ] || [ -L "$trust_path" ]; then
                ensure_root_file "$trust_path"
                # Reuse trust only for this node/endpoint. Never silently rotate keys.
                python3 - "$trust_path" "$node_id" "$node_endpoint" "$panel_key_id" "$panel_public_key" "$host_service_user" "$host_access_config" "$node_ca" "$node_pin" "$node_panel" "$install_mode" "$agent_path" <<'CHECK_TRUST' || exit 1
import json, shlex, sys
with open(sys.argv[1]) as f:
    t = json.load(f)
if t.get('agent_id') != sys.argv[2] or t.get('endpoint', '').rstrip('/') != sys.argv[3].rstrip('/'):
    raise SystemExit('Host trust belongs to another node or endpoint; explicit reviewed trust rotation required')
if (sys.argv[4] or sys.argv[5]) and not any(k.get('key_id') == sys.argv[4] and k.get('value') == sys.argv[5] for k in t.get('panel_keys', [])):
    raise SystemExit('Panel pin differs from installed host trust; explicit reviewed rotation required')
if sys.argv[6] and t.get('service_user') != sys.argv[6]:
    raise SystemExit('Demotion account differs from existing trust')
if sys.argv[7] and t.get('access_config_file') != sys.argv[7]:
    raise SystemExit('Access configuration differs from existing trust')
if t.get('agent_ca_file', '') != sys.argv[8] or t.get('agent_pin_file', '') != sys.argv[9] or t.get('agent_panel_key', '') != sys.argv[10]:
    if sys.argv[11] == 'update' and sys.argv[10] and not t.get('agent_panel_key'):
        print('The previous Agent switched to post-quantum credentials before Host trust was updated. The signed software upgrade can proceed. To reconnect, run: sudo ' + shlex.quote(sys.argv[12]) + ' reauth --post-quantum', file=sys.stderr)
        raise SystemExit(0)
    raise SystemExit('Agent CA or panel pin differs from installed Host trust; explicit reviewed rotation required')
CHECK_TRUST
            else
                if [ -n "$node_panel" ]; then
                    if [ -z "$panel_fingerprint" ]; then
                        panel_fingerprint=$(python3 - "$node_panel" <<'DERIVE_PIN'
import base64, hashlib, sys
print(hashlib.sha256(base64.b64decode(sys.argv[1], validate=True)).hexdigest())
DERIVE_PIN
                        ) || { log_error "Could not derive panel SHA-256 fingerprint from enrolled credentials."; exit 1; }
                        log_info "Derived panel SHA-256 fingerprint from HTTPS enrollment: $panel_fingerprint"
                    fi
                    [[ "$panel_fingerprint" =~ ^[a-fA-F0-9]{64}$ ]] || { log_error "Host trust requires --panel-fingerprint from the verified panel."; exit 1; }
                    python3 - "$node_panel" "$panel_fingerprint" <<'CHECK_PIN' || exit 1
import base64, hashlib, sys
if hashlib.sha256(base64.b64decode(sys.argv[1], validate=True)).hexdigest() != sys.argv[2].lower():
    raise SystemExit("Verified fingerprint differs from the Agent enrollment. Reauthenticate before configuring Host trust.")
CHECK_PIN
                elif [ -r /dev/tty ] && [ -w /dev/tty ]; then
                    log_info "Copy the panel signing key ID and public key from the browser approval result on your verified panel."
                    [ -n "$panel_key_id" ] || read -r -p 'Panel signing key ID: ' panel_key_id </dev/tty
                    [ -n "$panel_public_key" ] || read -r -p 'Panel signing public key (base64): ' panel_public_key </dev/tty
                fi
                if [ -z "$node_panel" ] && { [ -z "$panel_key_id" ] || [ -z "$panel_public_key" ]; }; then
                    log_error "Host preparation needs --install-panel-key-id and --install-panel-public-key (public data). Use --install-metrics-only only when host actions are intentionally unnecessary."
                    exit 1
                fi
                if [ -z "$host_service_user" ]; then
                    host_service_user="$service_user"
                    if [ "$service_user" = root ]; then
                        if [ -r /dev/tty ] && [ -w /dev/tty ]; then
                            read -r -p 'Existing non-root account for later demotion: ' host_service_user </dev/tty
                        else
                            log_error "Root installs need --install-host-service-user naming the original non-root account"; exit 1
                        fi
                    fi
                fi
                host_trust_args=(--manifest "$installed_manifest" --endpoint "$node_endpoint" --agent-id "$node_id"
                    --service-user "$host_service_user")
                if [ -n "$node_panel" ]; then
                    host_trust_args+=(--panel-fingerprint "$panel_fingerprint")
                else
                    host_trust_args+=(--panel-key-id "$panel_key_id" --panel-public-key "$panel_public_key")
                fi
                if [ -n "$node_ca$node_pin$node_panel" ]; then
                    publisher_fields=$(python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["key_id"]); print(p["public_key"])' "$publisher_file") || exit 1
                    mapfile -t publisher <<< "$publisher_fields"
                    if [ -n "$node_pin" ]; then
                        host_trust_args+=(--pq-pin-file "$node_pin")
                    elif [ -n "$node_ca" ]; then
                        host_trust_args+=(--pq-ca "$node_ca")
                    fi
                    host_trust_args+=(--release-key-id "${publisher[0]}" --release-public-key "${publisher[1]}")
                else
                    host_trust_args+=(--release-key-id komari-release-8372cfc532b8f1bf
                        --release-public-key Bii7plda32t+iJAWXT2zBoy3uOiUuLqZa8dLqwmBQ6o=)
                fi
                [ -z "$host_access_config" ] || host_trust_args+=(--access-config "$host_access_config")
                [ "$rescue_enabled" != true ] || host_trust_args+=(--allow-rescue-helper)
                "$host_path" trust "${host_trust_args[@]}" || exit 1
            fi
            if [ "$rescue_enabled" = true ]; then
                log_info "Verifying and caching the signed rescue release; the rescue service will be installed only by a separately approved host action."
                "$host_path" fetch-helper --manifest "$installed_manifest" --version "$install_version"
                policy_path="${service_fields[4]}"
                ensure_root_file "$policy_path"
                # Compatibility prefetch; a later PAM-authorized apply can grant consent.
                # Publish atomically; preserve every other policy field.
                python3 - "$policy_path" <<'ALLOW_HELPER'
import json, os, sys, tempfile
path = sys.argv[1]
with open(path) as f:
    policy = json.load(f)
if policy.get('force_deny_rescue_helper'):
    raise SystemExit('Rescue is prohibited by protected local policy; explicit local policy review required')
if policy.get('allow_rescue_helper') is not True:
    policy['allow_rescue_helper'] = True
    fd, temporary = tempfile.mkstemp(prefix='.helper-policy-', dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(policy, f, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(), 0o644)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)
ALLOW_HELPER
            fi
            ensure_root_dir /etc/pam.d
            if [ -e /etc/pam.d/komari-host ] || [ -L /etc/pam.d/komari-host ]; then
                ensure_root_file /etc/pam.d/komari-host
            else
                pam_stage=$(mktemp /etc/pam.d/.komari-host.XXXXXXXX)
                printf '# Komari host: fresh local password and account validity\nauth required pam_unix.so\naccount required pam_unix.so\n' > "$pam_stage"
                chmod 644 "$pam_stage"
                mv -fT -- "$pam_stage" /etc/pam.d/komari-host
            fi
            "$host_path" diagnose --manifest "$installed_manifest" | tee "$log_directory/host-readiness.log"
            if ! grep -qx 'host_actions_ready=true' "$log_directory/host-readiness.log"; then
                log_error "Host preparation is incomplete; inspect $log_directory/host-readiness.log"; exit 1
            fi
            if [ "$setup_rescue_ssh" = true ]; then
                if ! "$host_path" setup-rescue-ssh --manifest "$installed_manifest"; then
                    log_warning "Temporary SSH setup was not completed. Run komari-host setup-rescue-ssh locally after addressing the reported cause."
                fi
            fi
        else
            log_warning "Metrics-only mode: privileged host action preparation was explicitly skipped."
        fi
        if [ "${rescue_upgrade_complete:-false}" = true ]; then
            log_info "Agent and rescue restart/health checks completed by the coordinated upgrade."
        elif [ "$service_was_active" = true ] || [ "$enrolled_now" = true ] || [ "$install_mode" = fresh ]; then
            systemctl reset-failed "${service_name}.service"
            systemctl restart "${service_name}.service"
            initial_restarts=$(systemctl show "${service_name}.service" --property=NRestarts --value)
            for observation in 1 2 3 4 5; do
                sleep 1
                if ! systemctl is-active --quiet "${service_name}.service" || [ "$(systemctl show "${service_name}.service" --property=NRestarts --value)" != "$initial_restarts" ]; then
                    log_error "Service failed after restart; the installer will restore the previous binaries. No node state was erased."; exit 1
                fi
            done
        else
            log_info "Previously stopped service remains stopped. Start with: sudo systemctl start $service_name"
        fi
    else
        log_info "Registration-only mode: enrollment, host setup and service restart were explicitly skipped."
    fi
    if [ "$register_only" != true ] && [ -f "$trust_path" ] &&
       "$host_path" renew-panel-trust --help 2>&1 | grep -F -- 'Usage of renew-panel-trust:' >/dev/null &&
       ! "$host_path" renew-panel-trust --manifest "$installed_manifest" --enable-timer; then
        log_warning "Automatic Host panel key renewal could not be enabled. Check the Host output above."
    fi
    log_success "$install_mode complete: $install_version. Node identity and existing state retained."
    [ "$install_mode" != update ] || log_info 'Check the panel for a fresh Agent report to verify that the node is online.'
    if [ "$setup_qga_audit" = true ]; then
        # Core installation and health checks have committed. An optional PAM
        # cancellation must not roll back a successfully upgraded service.
        update_started=false
        log_info "Authorizing QGA journal monitoring for this node in this SSH session."
        "$host_path" setup-qga-audit --manifest "$installed_manifest" || {
            log_error "Agent installed; QGA authorization did not complete. Retry: sudo komari-host setup-qga-audit --manifest $installed_manifest"; exit 1
        }
    fi
    log_info "Privileged changes still require panel approval and local PAM authentication via komari-host apply."
    exit 0
fi

# Remote command execution and terminal access run with the Agent process
# identity and therefore require root/administrator privileges. Persist the canonical
# all-remote-control switch for every unprivileged installation.
if [ "$uninstall_only" != true ]; then
    # Keep the local deny authoritative even when an earlier flag or config sets false.
    komari_argv+=("--disable-remote-control=true")
fi

if [ "$EUID" -ne 0 ] && [ "$runtime_identity" = "root-or-administrator" ]; then
    log_error "root-or-administrator runtime requires running the installer as root"
    exit 1
fi
if [ "$rescue_enabled" = true ]; then
    if [ "$os_name" != "linux" ]; then
        log_error "The privileged rescue helper is currently supported by this installer only on Linux"
        exit 1
    fi
    if [ "$EUID" -ne 0 ]; then
        log_error "The rescue helper must be installed by root even when the ordinary Agent runs as the current user"
        exit 1
    fi
    case " $komari_args " in
        *" --disable-remote-control "*) ;;
        *)
            log_error "The rescue helper is available only when normal remote control is disabled"
            exit 1
            ;;
    esac
    if [ -z "$rescue_endpoint" ] || [ -z "$rescue_token" ]; then
        log_error "The rescue helper requires explicit --endpoint and --token Agent arguments"
        exit 1
    fi
fi

# Remove leading space from komari_args if present
komari_args="${komari_args# }"

if [[ ! "$service_name" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]]; then
    log_error "Invalid service name: $service_name"
    exit 1
fi
[[ "$target_dir" = /* ]] || target_dir="$PWD/$target_dir"
komari_agent_path="${target_dir}/agent"
runtime_state_path="${runtime_state_override:-${target_dir}/runtime-config.json}"
# Credentials and privileged state live beside the installation rather than in
# a user home. The service runs as an unprivileged account whose home may not
# exist, and the separately privileged helper has to read the same files
# without guessing which user installed the Agent.
credentials_path="${credentials_override:-${target_dir}/credentials.json}"
privileged_state_path="${privileged_state_override:-${target_dir}/privileged.json}"
replay_state_path="${replay_state_override:-${target_dir}/nonces.json}"
[[ "$runtime_state_path" = /* ]] || runtime_state_path="$target_dir/$runtime_state_path"
[[ "$credentials_path" = /* ]] || credentials_path="$target_dir/$credentials_path"
[[ "$privileged_state_path" = /* ]] || privileged_state_path="$target_dir/$privileged_state_path"
[[ "$replay_state_path" = /* ]] || replay_state_path="$target_dir/$replay_state_path"

echo -e "${WHITE}===========================================${NC}"
echo -e "${WHITE}    Komari Agent Installation Script     ${NC}"
echo -e "${WHITE}===========================================${NC}"
echo ""
log_config "Installation configuration:"
log_config "  Service name: ${GREEN}$service_name${NC}"
log_config "  Service user: ${GREEN}$service_user${NC}"
log_config "  Runtime identity: ${GREEN}$runtime_identity${NC}"
log_config "  Rescue helper: ${GREEN}$rescue_enabled${NC}"
log_config "  Install directory: ${GREEN}$target_dir${NC}"
log_config "  GitHub proxy: ${GREEN}${github_proxy:-"(direct)"}${NC}"
if [ -n "$install_version" ]; then
    log_config "  Specified agent version: ${GREEN}$install_version${NC}"
else
    log_config "  Agent version: ${GREEN}Latest${NC}"
fi
echo ""

# Function to uninstall the previous installation
uninstall_previous() {
    log_step "Checking for previous installation..."
    
    # Stop and disable service if it exists
    if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files | grep -q "${service_name}.service"; then
        log_info "Stopping and disabling existing systemd service..."
        systemctl stop ${service_name}.service
        trust_unit="komari-trust-renew-${service_name}"
        if [ -f "/etc/systemd/system/$trust_unit.timer" ]; then
            systemctl disable --now "$trust_unit.timer" || return 1
            systemctl stop "$trust_unit.service" || return 1
            rm -f -- "/etc/systemd/system/$trust_unit.timer" "/etc/systemd/system/$trust_unit.service"
        fi
        systemctl disable ${service_name}.service
        rm -f "/etc/systemd/system/${service_name}.service"
        systemctl daemon-reload
    elif command -v rc-service >/dev/null 2>&1 && [ -f "/etc/init.d/${service_name}" ]; then
        log_info "Stopping and disabling existing OpenRC service..."
        rc-service ${service_name} stop
        rc-update del ${service_name} default
        rm -f "/etc/init.d/${service_name}" "/etc/komari/openrc/${service_name}"
    elif command -v uci >/dev/null 2>&1 && [ -f "/etc/init.d/${service_name}" ]; then
        log_info "Stopping and disabling existing procd service..."
        /etc/init.d/${service_name} stop
        /etc/init.d/${service_name} disable
        rm -f "/etc/init.d/${service_name}"
    elif command -v initctl >/dev/null 2>&1 && [ -f "/etc/init/${service_name}.conf" ]; then
        log_info "Stopping and removing existing upstart service..."
        initctl stop ${service_name}
        rm -f "/etc/init/${service_name}.conf"
    elif [ "$os_name" = "darwin" ] && command -v launchctl >/dev/null 2>&1; then
        # macOS launchd service - check both system and user locations
        system_plist="/Library/LaunchDaemons/com.komari.${service_name}.plist"
        user_plist="$HOME/Library/LaunchAgents/com.komari.${service_name}.plist"
        
        if [ -f "$system_plist" ]; then
            log_info "Stopping and removing existing system launchd service..."
            launchctl bootout system "$system_plist" 2>/dev/null || true
            rm -f "$system_plist"
        fi
        
        if [ -f "$user_plist" ]; then
            log_info "Stopping and removing existing user launchd service..."
            launchctl bootout gui/$(id -u) "$user_plist" 2>/dev/null || true
            rm -f "$user_plist"
        fi
    fi
    
    # Remove old binary and symlinks
    rm -f /usr/local/bin/komari-agent /usr/local/bin/komari-elevate /usr/local/bin/komari-uninstall
    if [ -f "$komari_agent_path" ]; then
        log_info "Removing old binary..."
        rm -f "$komari_agent_path"
    fi
    rescue_service_name="${service_name}-rescue"
    if [ "$EUID" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files | grep -q "${rescue_service_name}.service"; then
        systemctl disable --now "${rescue_service_name}.service" || true
        rm -f "/etc/systemd/system/${rescue_service_name}.service"
        systemctl daemon-reload
    fi
	rescue_env_dir="/etc/komari-agent"
	# Remove the marker/rule created by older installers. New installations do
	# not install a firewall package or change firewall policy.
	rescue_marker="${rescue_env_dir}/${rescue_service_name}.firewall-managed"
    if [ "$EUID" -eq 0 ] && [ -f "$rescue_marker" ] && command -v ufw >/dev/null 2>&1; then
        ufw --force delete allow out 443/tcp comment 'komari-rescue' || true
    fi
    if [ "$EUID" -eq 0 ]; then
		rm -f "${rescue_env_dir}/${rescue_service_name}.env" "${rescue_env_dir}/${rescue_service_name}.instance" \
			"${rescue_env_dir}/${rescue_service_name}.network-isolation.json" "$rescue_marker"
        rm -f "/usr/local/lib/komari-agent/komari-agent-rescue"
    fi
}

if [ "$uninstall_only" = true ]; then
    uninstall_previous
    case "$target_dir" in
        /opt/komari|/usr/local/komari|/c/komari|"$HOME/.komari")
            rm -rf -- "$target_dir"
            ;;
        *)
            log_warning "Custom install directory was not removed automatically: $target_dir"
            ;;
    esac
    log_success "Komari Agent uninstalled. The dedicated service account was retained."
    exit 0
fi

install_dependencies() {
    log_step "Checking and installing dependencies..."

    local deps="curl python3 openssl"
    local missing_deps=""
    for cmd in $deps; do
        if ! command -v $cmd >/dev/null 2>&1; then
            missing_deps="$missing_deps $cmd"
        fi
    done

    if [ -n "$missing_deps" ]; then
        if [ "$EUID" -ne 0 ]; then
            log_error "Missing required dependencies:$missing_deps"
            log_info "Install them with your system package manager, then run this script again."
            exit 1
        fi
        # Check package manager and install dependencies
        if command -v apt >/dev/null 2>&1; then
            log_info "Using apt to install dependencies..."
            apt update
            apt install -y $missing_deps
        elif command -v yum >/dev/null 2>&1; then
            log_info "Using yum to install dependencies..."
            yum install -y $missing_deps
        elif command -v apk >/dev/null 2>&1; then
            log_info "Using apk to install dependencies..."
            apk add $missing_deps
        elif command -v pkg >/dev/null 2>&1; then
            log_info "Using pkg to install dependencies..."
            pkg install -y $missing_deps
        else
            log_error "No supported package manager found (apt/yum/apk/brew)"
            exit 1
        fi
        
        # Verify installation
        for cmd in $missing_deps; do
            if ! command -v $cmd >/dev/null 2>&1; then
                log_error "Failed to install $cmd"
                exit 1
            fi
        done
        log_success "Dependencies installed successfully"
    else
        log_success "Dependencies already satisfied"
    fi
}

 
# Install dependencies
install_dependencies
prepare_release_verification || exit 1

 

# Architecture detection with platform-specific support
arch=$(uname -m)
case $arch in
    x86_64)
        arch="amd64"
        ;;
    aarch64|arm64)
        arch="arm64"
        ;;
    loongarch64|loong64)
        arch="loong64"
        ;;
    i386|i686)
        # x86 (32-bit) support
        case $os_name in
            freebsd|linux|windows)
                arch="386"
                ;;
            *)
                log_error "32-bit x86 architecture not supported on $os_name"
                exit 1
                ;;
        esac
        ;;
    armv7*|armv6*)
        # ARM 32-bit support
        case $os_name in
            freebsd|linux)
                arch="arm"
                ;;
            *)
                log_error "32-bit ARM architecture not supported on $os_name"
                exit 1
                ;;
        esac
        ;;
    *)
        log_error "Unsupported architecture: $arch on $os_name"
        exit 1
        ;;
esac
log_info "Detected OS: ${GREEN}$os_name${NC}, Architecture: ${GREEN}$arch${NC}"

if [ "$os_name" = windows ]; then
    log_error "Use install.ps1 for Windows."
    exit 1
fi
if [ "$rescue_enabled" = true ]; then
    log_error "Rescue installation requires Linux with a running systemd service manager."
    exit 1
fi
resolve_release_version "$os_name" "$arch" "$install_version" false "${KOMARI_RELEASE_PQ_PUBLIC_FILE:-}" "$panel_fingerprint" || exit 1
version_to_install=$resolved_version
file_name="komari-agent-${os_name}-${arch}"
release_base="https://github.com/${release_repository}/releases"
[ -z "$github_proxy" ] || release_base="${github_proxy%/}/${release_base}"
download_url="$release_base/download/$version_to_install/$file_name"

stage=$(mktemp -d /tmp/komari-install.XXXXXXXX) || exit 1
trap 'rm -f -- "$stage/agent" "$stage/agent.release.json"; rmdir -- "$stage"' EXIT
curl -fsSL -o "$stage/agent" "$download_url" || exit 1
curl -fsSL -o "$stage/agent.release.json" "$download_url$release_manifest_suffix" || {
    log_error "Publisher signature unavailable for $file_name ($version_to_install). Choose a signed release."
    exit 1
}
verify_release_asset "$stage/agent" "$stage/agent.release.json" komari-agent "$version_to_install" "$os_name" "$arch" >/dev/null || exit 1
case "$init_system" in
    openrc) create_linux_service_account ;;
    launchd) create_darwin_service_account ;;
esac

# Protect executables in the installation directory, including upgrades
# from the old service-owned layout. Only the state child is writable.
python3 - "$target_dir" "$service_user" <<'PY' || exit 1
import os
import pathlib
import pwd
import shutil
import stat
import sys
import tempfile

target = pathlib.Path(os.path.abspath(sys.argv[1]))
account = pwd.getpwnam(sys.argv[2])

def require_directory(path, owners, writable=False):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners or (not writable and info.st_mode & 0o022):
        sys.exit(f"Untrusted installation directory: {path}")

for parent in reversed(target.parents):
    parent.mkdir(mode=0o755, exist_ok=True)
    require_directory(parent, {0})
target.mkdir(mode=0o755, exist_ok=True)
require_directory(target, {0, account.pw_uid}, writable=True)
directory = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    os.fchown(directory, 0, 0)
    os.fchmod(directory, 0o755)
finally:
    os.close(directory)

state = target / "state"
try:
    state.mkdir(mode=0o700)
    os.chown(state, account.pw_uid, account.pw_gid, follow_symlinks=False)
except FileExistsError:
    require_directory(state, {account.pw_uid})
for name in ("credentials.json", "runtime-config.json", "privileged.json", "nonces.json"):
    source = target / name
    if not source.exists() and not source.is_symlink():
        continue
    destination = state / name
    if destination.exists() or destination.is_symlink():
        continue
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        info = os.fstat(src.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, account.pw_uid} or info.st_nlink != 1:
            sys.exit(f"Invalid existing Agent state file: {source}")
        fd, temporary = tempfile.mkstemp(prefix='.state.', dir=target)
        try:
            with os.fdopen(fd, 'wb') as dst:
                shutil.copyfileobj(src, dst)
                dst.flush()
                os.fsync(dst.fileno())
                os.fchown(dst.fileno(), account.pw_uid, account.pw_gid)
            try:
                os.link(temporary, destination)
            except FileExistsError:
                pass
        finally:
            os.unlink(temporary)
PY
runtime_state_path="${runtime_state_override:-$target_dir/state/runtime-config.json}"
credentials_path="${credentials_override:-$target_dir/state/credentials.json}"
privileged_state_path="${privileged_state_override:-$target_dir/state/privileged.json}"
replay_state_path="${replay_state_override:-$target_dir/state/nonces.json}"
for name in runtime_state_path credentials_path privileged_state_path replay_state_path; do
    [[ "${!name}" = /* ]] || printf -v "$name" '%s/%s' "$target_dir" "${!name}"
done

if [ -L "$komari_agent_path" ] || { [ -e "$komari_agent_path" ] && [ ! -f "$komari_agent_path" ]; }; then
    log_error "Invalid existing executable path: $komari_agent_path"
    exit 1
fi
staged_binary=$(mktemp "$target_dir/.agent.XXXXXXXX") || exit 1
install -m 0755 "$stage/agent" "$staged_binary" && mv -f "$staged_binary" "$komari_agent_path" || exit 1
log_success "Komari-agent installed to ${GREEN}$komari_agent_path${NC}"

# Do not publish privileged links to the retired scripts from old installs.
if [ -d /usr/local/bin ] && [ ! -L /usr/local/bin ]; then
    for name in elevate uninstall; do
        link="/usr/local/bin/komari-$name"
        if [ -L "$link" ] && [ "$(readlink "$link")" = "$target_dir/$name.sh" ]; then
            rm -f -- "$link"
        fi
    done
fi

komari_argv+=("--runtime-state-file" "$runtime_state_path" "--credentials-file" "$credentials_path"
    "--privileged-state-file" "$privileged_state_path" "--replay-state-file" "$replay_state_path")

# Preserve argument boundaries in service definitions (paths may contain spaces).
shell_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
komari_args=""
systemd_args=""
systemd_quote() {
    local escaped="${1//\\/\\\\}"
    escaped="${escaped//\"/\\\"}"
    escaped="${escaped//%/%%}"
    escaped="${escaped//\$/\$\$}"
    printf '"%s"' "$escaped"
}
for argument in "${komari_argv[@]}"; do
    komari_args="$komari_args $(shell_quote "$argument")"
    systemd_args="$systemd_args $(systemd_quote "$argument")"
done
komari_args="${komari_args# }"
shell_args_literal=$(shell_quote "$komari_args")
xml_escape() {
    printf '%s' "$1" | sed 's/\&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g; s/'"'"'/\&apos;/g'
}
json_string() {
    local value="$1"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    value="${value//$'\n'/\\n}"
    value="${value//$'\r'/\\r}"
    value="${value//$'\t'/\\t}"
    printf '"%s"' "$value"
}

# Detect init system and configure service
log_step "Configuring system service..."

log_info "Detected init system: ${GREEN}$init_system${NC}"
if [ "$rescue_enabled" = true ] && [ "$init_system" != "systemd" ]; then
    log_error "The rescue helper requires Linux systemd to keep its privileged guardian separate from the ordinary Agent service"
    exit 1
fi

# Share the exact state paths with every CLI subcommand. This manifest contains
# no tokens or private keys and is readable by operators without exposing them.
service_config_path="${target_dir}/service-config.json"
staged_config=$(mktemp "$target_dir/.service-config.XXXXXXXX") || exit 1
if ! (cat > "$staged_config" << EOF
{
  "service_name": $(json_string "$service_name"),
  "service_user": $(json_string "$service_user"),
  "init_system": $(json_string "$init_system"),
  "credentials_file": $(json_string "$credentials_path"),
  "runtime_state_file": $(json_string "$runtime_state_path"),
  "privileged_state_file": $(json_string "$privileged_state_path"),
  "replay_state_file": $(json_string "$replay_state_path")
}
EOF
); then
    log_error "Could not write installed service configuration"
    exit 1
fi
chmod 644 "$staged_config" || exit 1
if [ -L "$service_config_path" ] || [ -d "$service_config_path" ]; then
    log_error "Invalid service configuration path: $service_config_path"
    exit 1
fi
mv -f "$staged_config" "$service_config_path" || exit 1

agent_ready=false
if [ -s "$credentials_path" ] || [ -n "$rescue_token" ] || [ "$legacy_discovery_requested" = true ]; then
    agent_ready=true
fi
for argument in "${komari_argv[@]}"; do
    case "$argument" in
        --token=?*|-t=?*|--config|--config=?*) agent_ready=true ;;
    esac
done

# Handle each init system
if [ "$init_system" = "nixos" ]; then
    log_warning "NixOS detected. System services must be configured declaratively."
    log_info "Please add the following to your NixOS configuration:"
    echo ""
    echo -e "${CYAN}systemd.services.${service_name} = {${NC}"
    echo -e "${CYAN}  description = \"Komari Agent Service\";${NC}"
    echo -e "${CYAN}  after = [ \"network.target\" ];${NC}"
    echo -e "${CYAN}  wantedBy = [ \"multi-user.target\" ];${NC}"
    echo -e "${CYAN}  serviceConfig = {${NC}"
    echo -e "${CYAN}    Type = \"simple\";${NC}"
    echo -e "${CYAN}    ExecStart = \"${komari_agent_path} ${komari_args}\";${NC}"
    echo -e "${CYAN}    WorkingDirectory = \"${target_dir}\";${NC}"
    echo -e "${CYAN}    Restart = \"always\";${NC}"
    echo -e "${CYAN}    User = \"${service_user}\";${NC}"
    echo -e "${CYAN}    AmbientCapabilities = [ \"CAP_NET_RAW\" ];${NC}"
    echo -e "${CYAN}    CapabilityBoundingSet = [ \"CAP_NET_RAW\" ];${NC}"
    echo -e "${CYAN}  };${NC}"
    echo -e "${CYAN}};${NC}"
    echo ""
    log_info "Then run: sudo nixos-rebuild switch"
    log_warning "Service not started automatically on NixOS. Please rebuild your configuration."
elif [ "$init_system" = "openrc" ]; then
    # OpenRC service configuration
    log_info "Using OpenRC for service management"
    service_file="/etc/init.d/${service_name}"
    if [ -L "$service_file" ] || { [ -e "$service_file" ] && [ ! -f "$service_file" ]; }; then
        log_error "Invalid existing OpenRC service definition"; exit 1
    fi
    # OpenRC's supervisor can split a command path containing spaces. Keep
    # the supervisor entry point fixed and quote the actual path and argv there.
    launcher_dir=/etc/komari/openrc
    for launcher_parent in /etc/komari "$launcher_dir"; do
        if [ -L "$launcher_parent" ]; then
            log_error "Invalid OpenRC launcher directory"; exit 1
        fi
        if [ ! -e "$launcher_parent" ]; then
            install -d -o root -g root -m 0755 "$launcher_parent" || exit 1
        fi
        directory_mode=$(stat -c '%a' "$launcher_parent") || exit 1
        if [ ! -d "$launcher_parent" ] || [ "$(stat -c '%u' "$launcher_parent")" != 0 ] ||
            (( (8#$directory_mode & 0022) != 0 )); then
            log_error "OpenRC launcher directory must be owned by root"; exit 1
        fi
    done
    launcher="$launcher_dir/$service_name"
    if [ -L "$launcher" ] || { [ -e "$launcher" ] && [ ! -f "$launcher" ]; }; then
        log_error "Invalid existing OpenRC launcher"; exit 1
    fi
    launcher_stage=$(mktemp "$launcher_dir/.komari.XXXXXXXX") || exit 1
    service_group=$(id -gn "$service_user") || exit 1
    printf '#!/bin/sh\ncd %s || exit 1\nexec %s %s\n' \
        "$(shell_quote "$target_dir")" "$(shell_quote "$komari_agent_path")" "$komari_args" > "$launcher_stage" || exit 1
    chown "root:$service_group" "$launcher_stage" && chmod 0750 "$launcher_stage" &&
        mv -f "$launcher_stage" "$launcher" || exit 1
    openrc_stage=$(mktemp "/etc/init.d/.komari.XXXXXXXX") || exit 1
    cat > "$openrc_stage" << EOF
#!/sbin/openrc-run

name="Komari Agent Service"
description="Komari monitoring agent"
command="$launcher"
command_user="${service_user}"
pidfile="/run/${service_name}.pid"
retry="SIGTERM/30"
supervisor=supervise-daemon

depend() {
    after networking
}
EOF

    # Set permissions and enable service
    chmod 0755 "$openrc_stage" && mv -f "$openrc_stage" "$service_file" || exit 1
    if [ "$agent_ready" = true ]; then
        rc-update add "${service_name}" default || exit 1
    fi
    if [ "$agent_ready" = true ]; then
        if rc-service "${service_name}" status >/dev/null 2>&1; then
            rc-service "${service_name}" restart || exit 1
        else
            rc-service "${service_name}" start || exit 1
        fi
    fi
    log_success "OpenRC service configured"
elif [ "$init_system" = "systemd" ]; then
    # Systemd service configuration
    log_info "Using systemd for service management"
    service_file="/etc/systemd/system/${service_name}.service"
    cat > "$service_file" << EOF
[Unit]
Description=Komari Agent Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$(systemd_quote "$komari_agent_path")${systemd_args}
WorkingDirectory=${target_dir//%/%%}
Restart=always
RestartSec=5
User=${service_user}
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

    # Reload systemd and start service
    systemctl daemon-reload || exit 1
    systemctl enable "${service_name}.service" || exit 1
    systemctl reset-failed "${service_name}.service" 2>/dev/null || true
    if [ "$agent_ready" = true ]; then
        if ! systemctl start "${service_name}.service"; then
            journalctl -u "${service_name}.service" -n 30 --no-pager
            exit 1
        fi
        sleep 2
        if ! systemctl is-active --quiet "${service_name}.service"; then
            log_error "Agent service failed to stay running"
            journalctl -u "${service_name}.service" -n 30 --no-pager
            exit 1
        fi
        log_success "Systemd service started"
    else
        log_info "Systemd service enabled; waiting for enrollment before starting"
    fi
elif [ "$init_system" = "procd" ]; then
    # procd service configuration (OpenWrt)
    log_info "Using procd for service management"
    service_file="/etc/init.d/${service_name}"
    cat > "$service_file" << EOF
#!/bin/sh /etc/rc.common

START=99
STOP=10

USE_PROCD=1

PROG=$(shell_quote "$komari_agent_path")

start_service() {
    procd_open_instance
    procd_set_param command "\$PROG" ${komari_args}
    procd_set_param respawn
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_set_param user ${service_user}
    procd_close_instance
}

stop_service() {
    killall \$(basename \$PROG)
}

reload_service() {
    stop
    start
}
EOF

    # Set permissions and enable service
    chmod +x "$service_file"
    /etc/init.d/${service_name} enable
    if [ "$agent_ready" = true ]; then
        /etc/init.d/${service_name} start || exit 1
    fi
    log_success "procd service configured"
elif [ "$init_system" = "launchd" ]; then
    # macOS launchd service configuration
    log_info "Using launchd for service management"
    
    plist_dir="/Library/LaunchDaemons"
    plist_file="$plist_dir/com.komari.${service_name}.plist"
    log_info "Installing as system-level service (LaunchDaemon)"
    log_dir="/var/log"
    if [ -L "$plist_file" ] || { [ -e "$plist_file" ] && [ ! -f "$plist_file" ]; }; then
        log_error "Invalid existing launchd service definition"; exit 1
    fi
    plist_stage=$(mktemp "$plist_dir/.komari.XXXXXXXX") || exit 1
    
    # Create the launchd plist file
    cat > "$plist_stage" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.komari.${service_name}</string>
    <key>ProgramArguments</key>
    <array>
        <string>$(xml_escape "$komari_agent_path")</string>
EOF
    
    for argument in "${komari_argv[@]}"; do
        printf '        <string>%s</string>\n' "$(xml_escape "$argument")" >> "$plist_stage"
    done
    
    cat >> "$plist_stage" << EOF
    </array>
    <key>WorkingDirectory</key>
    <string>$(xml_escape "$target_dir")</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>UserName</key>
    <string>${service_user}</string>
    <key>StandardOutPath</key>
    <string>${log_dir}/${service_name}.log</string>
    <key>StandardErrorPath</key>
    <string>${log_dir}/${service_name}.log</string>
</dict>
</plist>
EOF
    
    # launchd requires a root-owned, non-writable plist. Loading a job does not
    # by itself prove that its child process has stayed alive.
    if ! chown root:wheel "$plist_stage" || ! chmod 600 "$plist_stage" || ! plutil -lint "$plist_stage"; then
        rm -f "$plist_stage"
        log_error "Invalid system-level launchd service definition"
        exit 1
    fi
    # Repeated installation replaces the loaded definition. A fresh identity
    # is left unloaded so KeepAlive cannot repeatedly run an unenrolled Agent.
    if launchctl print "system/com.komari.${service_name}" >/dev/null 2>&1; then
        launchctl bootout "system/com.komari.${service_name}" || exit 1
    fi
    mv -f "$plist_stage" "$plist_file" || exit 1
    if [ "$agent_ready" = true ]; then
        launchctl bootstrap system "$plist_file" || exit 1
        sleep 2
        if ! launchctl print "system/com.komari.${service_name}" | grep -q 'state = running'; then
            log_error "Agent service failed to stay running; see ${log_dir}/${service_name}.log"
            tail -n 30 "${log_dir}/${service_name}.log" 2>/dev/null
            exit 1
        fi
        log_success "System launchd service started as ${service_user}"
    else
        log_info "System launchd service configured; waiting for enrollment"
    fi
elif [ "$init_system" = "upstart" ]; then
    # Upstart service configuration
    log_info "Using upstart for service management"
    service_file="/etc/init/${service_name}.conf"
    cat > "$service_file" << EOF
# KOMARI Agent
description "Komari Agent Service"

chdir ${target_dir}
start on filesystem or runlevel [2345]
stop on runlevel [!2345]

respawn
respawn limit 10 5
umask 022

console none

setuid ${service_user}

pre-start script
    test -x ${komari_agent_path} || { stop; exit 0; }
end script

# Start
script
    exec $(shell_quote "$komari_agent_path") ${komari_args}
end script
EOF
    # enable Upstart unit
    initctl reload-configuration
    if [ "$agent_ready" = true ]; then
        initctl start ${service_name} || exit 1
    fi
    log_success "Upstart service configured"
else
    log_error "Unsupported or unknown init system detected: $init_system"
    log_error "Supported init systems: systemd, openrc, procd, launchd"
    exit 1
fi



echo ""
echo -e "${WHITE}===========================================${NC}"
if [ -f /etc/NIXOS ]; then
    log_success "Komari-agent binary installed!"
    log_warning "NixOS requires declarative service configuration."
    log_info "Please add the service configuration to your NixOS config and rebuild."
else
    log_success "Komari-agent installation completed!"
fi
log_config "Service: ${GREEN}$service_name${NC}"
echo -e "${WHITE}===========================================${NC}"

# An Agent installed without a token is not yet enrolled. Enrolment is a
# separate, deliberate step: it needs a human to approve this machine in the
# panel, so the installer explains it rather than trying to automate it away.
if [ "$agent_ready" != true ]; then
        echo ""
        log_step "This machine is not enrolled yet."
        echo ""
        log_info "Enrol it by running:"
        login_command=(sudo)
        if [ "$runtime_identity" = "service-account" ]; then
            # The credentials file belongs to the service account, so writing it
            # as anyone else would leave the daemon unable to read its own
            # identity.
            login_command+=(-u "$service_user")
        fi
        if [ -n "${KOMARI_AGENT_PQ_PIN_FILE:-}" ]; then
            login_command+=(env "KOMARI_AGENT_PQ_PIN_FILE=$KOMARI_AGENT_PQ_PIN_FILE")
        elif [ -n "${KOMARI_AGENT_PQ_CA:-}" ]; then
            login_command+=(env "KOMARI_AGENT_PQ_CA=$KOMARI_AGENT_PQ_CA")
        fi
        login_command+=("$komari_agent_path" login --endpoint "${rescue_endpoint:-panel.example.com}" --credentials-file "$credentials_path")
        if [ "$legacy_enrollment" = true ]; then
            login_command+=(--legacy)
        elif [ -n "$panel_fingerprint" ]; then
            login_command+=(--panel-fingerprint "$panel_fingerprint")
        fi
        if [ -n "$preauth_token" ]; then
            login_command+=(--preauth-token "$preauth_token")
        fi
        printf '   '
        for arg in "${login_command[@]}"; do printf ' %s' "$(shell_quote "$arg")"; done
        printf '\n'
        echo ""
        log_info "That prints a link. Open it, sign in to the panel, and approve this machine."
        case "$init_system" in
            launchd) restart_command="sudo launchctl bootstrap system /Library/LaunchDaemons/com.komari.${service_name}.plist" ;;
            openrc) restart_command="sudo rc-update add ${service_name} default && sudo rc-service ${service_name} start" ;;
            procd) restart_command="sudo /etc/init.d/${service_name} restart" ;;
            upstart) restart_command="sudo initctl restart ${service_name}" ;;
            nixos) restart_command="sudo nixos-rebuild switch" ;;
            *) restart_command="sudo systemctl reset-failed ${service_name} && sudo systemctl restart ${service_name}" ;;
        esac
        log_info "Then start the service: ${GREEN}${restart_command}${NC}"
        echo -e "${WHITE}===========================================${NC}"
fi
