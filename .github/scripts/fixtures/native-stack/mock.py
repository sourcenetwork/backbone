#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

tool = Path(sys.argv[0]).name
args = sys.argv[1:]
if tool == "git":
    if args[:2] == ["init", "-q"]:
        Path(args[2]).mkdir(parents=True)
    else:
        assert args[0] == "-C", args
        repo = Path(args[1])
        command = args[2]
        if command == "fetch":
            (repo / "ref").write_text(args[-1])
        elif command == "checkout":
            (repo / "Cargo.toml").write_text("[workspace]\n")
            (repo / "Cargo.lock").write_text("# fixture lockfile\n")
            if repo.name == "orbis":
                (repo / "Cargo.lock").write_text(
                    '[[package]]\nname = "vera-light-client"\nversion = "0.2.0"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                )
                (repo / "docker").mkdir()
                (repo / "docker/VERA_REF").write_text("1" * 40 + "\n")
                manifest = repo / "bin/orbis-node/Cargo.toml"
                manifest.parent.mkdir(parents=True)
                (repo / "Cargo.toml").write_text(
                    'vera = { git = "https://github.com/sourcenetwork/vera.rs", rev = "' + "5" * 40 + '" }\n'
                )
                manifest.write_text(
                    'defra = { git = "https://github.com/sourcenetwork/defradb.rs", rev = "' + "3" * 40 + '" }\n'
                )
        elif command == "rev-parse":
            print((repo / "ref").read_text() if (repo / "ref").exists() else "4" * 40)
        else:
            raise AssertionError(args)
    sys.exit(0)
if tool == "rustc":
    print("rustc fixture")
    sys.exit(0)
if tool == "docker":
    if args == ["info", "--format", "{{.ServerVersion}}"]:
        print("fixture")
        sys.exit(0)
    if args[:2] == ["image", "rm"]:
        sys.exit(0)
    if args[:2] == ["image", "inspect"]:
        assert args[2:4] == ["--format", "{{.Id}}"]
        print("sha256:" + "a" * 64)
        sys.exit(0)
    assert args[0] == "build", args
    executable = args[args.index("--build-arg") + 1].removeprefix("EXECUTABLE=")
    assert executable in ("verad", "orbis-node")
    source = Path(args[-1]) / executable
    value = source.read_text()
    if executable == "verad":
        assert value == "vera production\n"
        event = "image vera"
    else:
        curve = source.parent.name
        assert curve in ("bls12-381", "jubjub")
        assert value == curve + " production\n"
        event = "image " + curve
    with open(os.environ["MOCK_TRACE"], "a") as trace:
        trace.write(event + "\n")
    sys.exit(0)
assert tool == "cargo" and args.pop(0) == "+1.99.1", (tool, args)
command = args.pop(0)
if command == "metadata":
    assert "--no-deps" in args and "--frozen" in args
    assert args[-1].endswith("/repo/Cargo.toml"), args
    print(json.dumps({"packages": [{"name": "backbone", "dependencies": [
        {"name": "vera-harness",
         "source": "git+https://github.com/sourcenetwork/vera.rs?rev=" + "5" * 40},
        {"name": "vera-light-client", "req": "=0.2.0",
         "source": "registry+https://github.com/rust-lang/crates.io-index"}
    ]}]}))
    sys.exit(0)
for variable in os.environ:
    assert not variable.startswith("CARGO_PROFILE_"), variable
    assert not (variable.startswith("CARGO_TARGET_") and variable.endswith("_RUSTFLAGS")), variable
for variable in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS",
                 "CARGO_INCREMENTAL", "CARGO_BUILD_INCREMENTAL", "CARGO_BUILD_TARGET",
                 "ORBIS_LOCAL_STORAGE_KDF_M_COST_KIB", "ORBIS_LOCAL_STORAGE_KDF_T_COST"):
    assert variable not in os.environ, variable
assert os.environ["VERA_E2E_KEEP"] == "1"
assert "--manifest-path" in args
if command != "tree":
    assert "--release" in args
release = Path(os.environ["CARGO_TARGET_DIR"]) / "release"
release.mkdir(exist_ok=True)
if args[args.index("-p") + 1] == "verad":
    assert command == "build" and "--locked" in args
    (release / "verad").write_text("vera production\n")
    event = "build vera"
else:
    features = args[args.index("--features") + 1]
    expected_prefix = "integration-test,vera,redb,iroh," if command == "test" else "vera,redb,iroh,"
    assert features.startswith(expected_prefix), features
    curve = features.removeprefix(expected_prefix)
    assert curve in ("bls12-381", "jubjub"), features
    assert "--no-default-features" in args and "--config" not in args
    event = command + " " + curve
    if command == "build":
        assert args[args.index("--bin") + 1] == "orbis-node" and "--locked" in args
        (release / "orbis-node").write_text(curve + " production\n")
    elif command == "tree":
        assert "--locked" in args and args[args.index("--edges") + 1] == "normal,build"
        assert args[args.index("--prefix") + 1] == "none"
        print("cosmrs v0.21.1" if os.environ["MOCK_FORBIDDEN"] == curve else "orbis-node v0.1.0")
    else:
        assert command == "test" and "--locked" in args
        assert os.environ["ORBIS_VERA_IMAGE"].endswith("-vera:local")
        assert os.environ["ORBIS_VERA_NODE_IMAGE"].endswith("-" + curve + ":local")
        assert "--lib" in args
        staged = Path(os.environ["ORBIS_NODE_BINARY"])
        assert staged.parts[-3:] == ("bin", curve, "orbis-node"), staged
        assert staged.read_text() == curve + " production\n", staged
        assert Path(os.environ["VERAD_BINARY"]).read_text() == "vera production\n"
        (release / "orbis-node").write_text("test feature unification\n")
        if "--no-run" in args:
            event = "compile " + curve
        elif "--list" in args:
            assert "--ignored" not in args
            event = "list " + curve
            print('tests::e2e::restart_scenario::test_restarted_member_keeps_identity_and_polynomial: test')
            print('tests::e2e::member_replacement::test_spare_member_replaces_original: test')
            print('tests::e2e::integration::test_cli_calls_dkg_for_pet_ring: test')
        else:
            scenario = args[args.index("--lib") + 1]
            assert "--ignored" not in args and "--exact" in args and "--test-threads=1" in args
            assert "--nocapture" in args and os.environ["NATIVE_STACK_CURVE"] == curve
            expected = curve + "-" + scenario.replace("::", "--")
            assert Path(os.environ["VERA_E2E_DIR"]).parts[-3:] == (expected, "attempt-1", "clusters")
            retained = Path(os.environ["ORBIS_VERA_E2E_DIR"])
            assert retained.parts[-3:] == (expected, "attempt-1", "orbis-clusters")
            assert retained.is_dir()
            event = "run " + curve + " " + scenario
            print("test " + scenario + " ... ok")
            print("test result: ok. 1 passed; 0 failed; 0 ignored;")
with open(os.environ["MOCK_TRACE"], "a") as trace:
    trace.write(event + "\n")
