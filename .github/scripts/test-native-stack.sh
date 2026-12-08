#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/backbone-native.XXXXXX")
built_images=()
cleanup() {
    local result=$?
    if [[ -n "${RUN:-}" ]]; then
        for repo in vera orbis; do
            if [[ -f "$WORK/$repo/Cargo.lock" ]]; then
                cp "$WORK/$repo/Cargo.lock" "$RUN/$repo-Cargo.lock" || result=1
            fi
        done
    fi
    if ((${#built_images[@]})); then
        docker image rm "${built_images[@]}" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$WORK" || result=1
    exit "$result"
}
trap cleanup EXIT
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target/native-stack}"
mkdir -p "$CARGO_TARGET_DIR" "$ROOT/target/native-stack-runs" "$WORK/bin"
export CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"
RUN=$(mktemp -d "$ROOT/target/native-stack-runs/release.XXXXXX")
if [[ -n "${GITHUB_ENV:-}" ]]; then
    echo "NATIVE_STACK_EVIDENCE=$RUN" >> "$GITHUB_ENV"
fi
docker info --format '{{.ServerVersion}}' >/dev/null

# Use repository release profiles and native host binaries, without inherited
# profiling, sanitizer, or development-profile compiler overrides.
while IFS= read -r variable; do
    case "$variable" in
        CARGO_PROFILE_*|CARGO_TARGET_*_RUSTFLAGS) unset "$variable" ;;
    esac
done < <(compgen -e)
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS \
    CARGO_INCREMENTAL CARGO_BUILD_INCREMENTAL CARGO_BUILD_TARGET

ref_for() {
    awk -v section="[components.$1]" '
        $0 == section { found=1; next }
        found && /^\[/ { exit }
        found && /^ref = / { split($0, parts, "\""); print parts[2]; exit }
    ' "$ROOT/backbone.toml"
}

checkout() {
    local repo=$1 ref=$2 destination=$3
    [[ "$ref" =~ ^[0-9a-f]{40}$ ]] || { echo "Expected immutable revision for $repo" >&2; return 1; }
    git init -q "$destination"
    git -C "$destination" fetch -q --depth 1 "https://github.com/sourcenetwork/$repo.git" "$ref"
    git -C "$destination" checkout -q --detach FETCH_HEAD
    [[ $(git -C "$destination" rev-parse HEAD) == "$ref" ]]
}

vera_ref=$(ref_for verad)
orbis_ref=$(ref_for orbis-node)
defra_ref=$(ref_for defra)
checkout vera.rs "$vera_ref" "$WORK/vera"
checkout orbis-rs "$orbis_ref" "$WORK/orbis"
# Check every existing inline git declaration, not just the presence of one pin.
check_fixture_pin() {
    local repo=$1 revision=$2
    [[ "$revision" =~ ^[0-9a-f]{40}$ ]] || { echo "Expected immutable revision for $repo" >&2; return 1; }
    if ! awk -v dependency="git = \"https://github.com/sourcenetwork/$repo\"" \
        -v revision="rev = \"$revision\"" '
        index($0, dependency) { found=1; if (!index($0, revision)) mismatch=1 }
        END { exit !found || mismatch }
    ' "$WORK/orbis/Cargo.toml" "$WORK/orbis/bin/orbis-node/Cargo.toml"; then
        echo "Orbis fixture dependencies do not match the $repo release pin" >&2
        return 1
    fi
}
if [[ $(cat "$WORK/orbis/docker/VERA_REF") != "$vera_ref" ]]; then
    echo "Orbis fixture selects a different Vera daemon" >&2
    exit 1
fi
# Vera's published crates come from crates.io and its unpublished crates from
# the release commit: Orbis must resolve both the way this workspace does.
check_registry_pin() {
    local version=$1
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Expected exact Vera crate version" >&2; return 1; }
    if ! awk -v version="version = \"$version\"" '
        /^\[\[package\]\]$/ { name = ""; next }
        /^name = "vera-(client|crypto|domain|identity|light-client|modules|permission)"$/ { name = $0; next }
        name != "" && /^version = / { if ($0 != version) mismatch=1; next }
        name != "" && /^source = / { found=1; if (index($0, "source = \"registry+") != 1) mismatch=1; name = "" }
        END { exit !found || mismatch }
    ' "$WORK/orbis/Cargo.lock"; then
        echo "Orbis fixture does not take Vera's published crates at $version" >&2
        return 1
    fi
}
backbone_dependencies=$(cargo +1.99.1 metadata --frozen --no-deps --format-version 1 \
    --manifest-path "$ROOT/Cargo.toml" | \
    jq -ec '[.packages[] | select(.name == "backbone") | .dependencies[]]')
vera_sdk_ref=$(jq -er '.[] | select(.name == "vera-harness") | .source
    | capture("^git\\+https://github\\.com/sourcenetwork/vera\\.rs[?]rev=(?<rev>[0-9a-f]{40})$").rev' \
    <<< "$backbone_dependencies")
vera_sdk_version=$(jq -er '.[] | select(.name == "vera-light-client") | .req
    | capture("^=(?<version>[0-9]+[.][0-9]+[.][0-9]+)$").version' <<< "$backbone_dependencies")
check_fixture_pin vera.rs "$vera_sdk_ref"
check_registry_pin "$vera_sdk_version"
check_fixture_pin defradb.rs "$defra_ref"

export RUST_LOG=info,vera_node::tx_gossip=trace
export RUST_BACKTRACE=1
export VERA_E2E_KEEP=1
# Qualify production Argon2id defaults, even on a runner used for cheaper unit tests.
unset ORBIS_LOCAL_STORAGE_KDF_M_COST_KIB ORBIS_LOCAL_STORAGE_KDF_T_COST
{
    echo "backbone=$(git -C "$ROOT" rev-parse HEAD)"
    echo "vera=$vera_ref vera_sdk=$vera_sdk_ref vera_crates=$vera_sdk_version orbis=$orbis_ref defra=$defra_ref"
    echo "profile=release curves=bls12-381,jubjub default_features=false"
    echo "kdf=production-defaults (262144 KiB, 3 iterations)"
    rustc +1.99.1 --version --verbose
} | tee "$RUN/provenance.log"

cargo +1.99.1 build --release --locked --manifest-path "$WORK/vera/Cargo.toml" \
    -p verad --bin verad 2>&1 | tee "$RUN/build-verad.log"
cp "$CARGO_TARGET_DIR/release/verad" "$WORK/bin/verad"
export VERAD_BINARY="$WORK/bin/verad"
ORBIS_VERA_IMAGE="backbone-native-$$-vera:local"
docker build --file "$ROOT/.github/scripts/native-runtime.Dockerfile" \
    --build-arg EXECUTABLE=verad --tag "$ORBIS_VERA_IMAGE" "$WORK/bin"
built_images+=("$ORBIS_VERA_IMAGE")
export ORBIS_VERA_IMAGE
docker image inspect --format '{{.Id}}' "$ORBIS_VERA_IMAGE" > "$RUN/vera-image-id.txt"
for curve in bls12-381 jubjub; do
    native=(--manifest-path "$WORK/orbis/Cargo.toml" -p orbis-node
        --no-default-features --features "vera,redb,iroh,$curve")
    native_test=(--manifest-path "$WORK/orbis/Cargo.toml" -p orbis-node
        --no-default-features --features "integration-test,vera,redb,iroh,$curve")
    echo "curve=$curve profile=release orbis_features=vera,redb,iroh,$curve default_features=false" \
        | tee "$RUN/provenance-$curve.log"
    # Stage each curve's production binary before test dev-dependencies can
    # enable extra features.
    cargo +1.99.1 build --release --locked "${native[@]}" --bin orbis-node \
        2>&1 | tee "$RUN/build-orbis-$curve.log"
    mkdir -p "$WORK/bin/$curve"
    cp "$CARGO_TARGET_DIR/release/orbis-node" "$WORK/bin/$curve/orbis-node"
    export ORBIS_NODE_BINARY="$WORK/bin/$curve/orbis-node"
    cargo +1.99.1 tree --locked "${native[@]}" --color never --edges normal,build \
        --prefix none > "$RUN/native-dependencies-$curve.log"
    if grep -E '^(cosmrs|tendermint(-rpc|-config|-proto)?|cosmos-sdk-proto) v' "$RUN/native-dependencies-$curve.log"; then
        echo "Native $curve node includes Cosmos transport dependencies" >&2
        exit 1
    fi
    ORBIS_VERA_NODE_IMAGE="backbone-native-$$-$curve:local"
    docker build --file "$ROOT/.github/scripts/native-runtime.Dockerfile" \
        --build-arg EXECUTABLE=orbis-node --tag "$ORBIS_VERA_NODE_IMAGE" "$WORK/bin/$curve"
    built_images+=("$ORBIS_VERA_NODE_IMAGE")
    export ORBIS_VERA_NODE_IMAGE
    docker image inspect --format '{{.Id}}' "$ORBIS_VERA_NODE_IMAGE" > "$RUN/orbis-image-id-$curve.txt"
    shasum -a 256 "$VERAD_BINARY" "$ORBIS_NODE_BINARY" "$WORK/vera/Cargo.lock" \
        "$WORK/orbis/Cargo.lock" | tee -a "$RUN/provenance-$curve.log"

    cargo +1.99.1 test --release --locked "${native_test[@]}" --lib --no-run \
        2>&1 | tee "$RUN/build-tests-$curve.log"
    cargo +1.99.1 test --release --locked "${native_test[@]}" --lib \
        -- --list | tee "$RUN/scenarios-$curve.log"
    scenarios=(
        tests::e2e::restart_scenario::test_restarted_member_keeps_identity_and_polynomial
        tests::e2e::member_replacement::test_spare_member_replaces_original
        tests::e2e::integration::test_cli_calls_dkg_for_pet_ring
    )
    for scenario in "${scenarios[@]}"; do
        grep -Fx "$scenario: test" "$RUN/scenarios-$curve.log" >/dev/null
        NATIVE_STACK_CURVE="$curve" bash "$ROOT/.github/scripts/run-native-scenario.sh" "$RUN" "$scenario" \
            cargo +1.99.1 test --release --locked "${native_test[@]}" --lib \
            "$scenario" -- --exact --test-threads=1 --nocapture
    done
done
