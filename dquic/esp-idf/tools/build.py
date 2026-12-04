#!/usr/bin/env python3
"""Build an example using an existing or managed ESP-IDF SDK."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tomllib

root = Path(__file__).resolve().parents[1]
os.chdir(root)
binary = sys.argv[1] if len(sys.argv) > 1 else "dependencies"
chip = sys.argv[2] if len(sys.argv) > 2 else "esp32c3"
targets = {"esp32c3": "riscv32imc-esp-espidf", "esp32c6": "riscv32imac-esp-espidf"}
if len(sys.argv) > 3 or binary not in ("dependencies", "echo", "wifi") or chip not in targets:
    raise SystemExit("usage: python3 tools/build.py [dependencies|echo|wifi] [esp32c3|esp32c6]")

env = os.environ.copy()
env["RUSTC_BOOTSTRAP"] = "1"  # Rust 1.88's build-std; application code is stable.
env["MCU"] = chip
env.setdefault("CARGO_BUILD_JOBS", "2")
for variable in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH"):
    env.pop(variable, None)
target = root / "target" / chip
if binary == "wifi":
    target /= "wifi"
    env["CARGO_TARGET_DIR"] = str(root / "target/wifi")
    env["CARGO_WORKSPACE_DIR"] = str(root)
target.mkdir(parents=True, exist_ok=True)
defaults = target / "sdkconfig.defaults"
contents = (root / "sdkconfig.defaults").read_text().replace('"partitions.csv"', '"' + str(root / "partitions.csv") + '"')
chip_defaults = root / f"sdkconfig.defaults.{chip}"
if chip_defaults.exists():
    contents += "\n" + chip_defaults.read_text()
if binary == "wifi":
    contents += "\n" + (root / "sdkconfig.defaults.wifi").read_text()
    # esp-idf-sys tracks binding headers, but not extra C sources or embedded assets.
    sources = hashlib.sha256()
    for source in sorted((root / "components/dquic_network").rglob("*")):
        if source.is_file():
            sources.update(str(source.relative_to(root)).encode() + b"\0" + source.read_bytes())
    sources.update((root / "wifi-components.toml").read_bytes())
    contents += f"\n# dquic_network sources: {sources.hexdigest()}\n"
    contents = contents.replace('"' + str(root / "partitions.csv") + '"', '"' + str(root / "partitions.wifi.csv") + '"')
    metadata = tomllib.loads((root / "Cargo.toml").read_text())["package"]["metadata"]["esp-idf-sys"]
    env["ESP_IDF_COMPONENTS"] = ";".join(metadata["esp_idf_components"] + ["dquic_network"])
    extras = target / "extra-components.toml"
    extras.write_text((root / "wifi-components.toml").read_text().replace('"components/', '"' + str(root / "components") + '/'))
    env["ESP_IDF_SYS_EXTRA_COMPONENTS_FILE"] = str(extras)
if not defaults.exists() or defaults.read_text() != contents:
    defaults.write_text(contents)
env["ESP_IDF_SDKCONFIG_DEFAULTS"] = str(defaults)
env["ESP_IDF_SDKCONFIG"] = str(target / "sdkconfig")
tools = root / ".embuild/espressif"
sdk = tools / "esp-idf/v5.4.2"
gcc = sorted(tools.glob("tools/riscv32-esp-elf/*/riscv32-esp-elf/bin"))
python_env = sorted(tools.glob("python_env/idf5.4_py*_env"))
if sdk.is_dir() and gcc and python_env:
    env["IDF_PATH"] = str(sdk)
    env["IDF_TOOLS_PATH"] = str(tools)
    env["IDF_PYTHON_ENV_PATH"] = str(python_env[-1])
    env["ESP_IDF_TOOLS_INSTALL_DIR"] = "fromenv"
    paths = [python_env[-1] / "bin", gcc[-1], sdk / "tools"]
    env["PATH"] = os.pathsep.join(map(str, paths)) + os.pathsep + env["PATH"]
    roms = sorted(tools.glob("tools/esp-rom-elfs/*"))
    if roms:
        env["ESP_ROM_ELF_DIR"] = str(roms[-1])
    if "LIBCLANG_PATH" not in env and Path("/Library/Developer/CommandLineTools/usr/lib/libclang.dylib").exists():
        env["LIBCLANG_PATH"] = "/Library/Developer/CommandLineTools/usr/lib"

cargo = ["cargo", "build", "--locked", "--target", targets[chip], "-Z", "build-std=std,panic_abort"]
if binary == "wifi":
    cargo.append("--release")
# SDK setup must precede ring's C build. Repeating this is incremental.
subprocess.run(cargo + ["-p", "esp-idf-sys"], env=env, check=True)
if not gcc:
    gcc = sorted(tools.glob("tools/riscv32-esp-elf/*/riscv32-esp-elf/bin"))
    if gcc:
        env["PATH"] = str(gcc[-1]) + os.pathsep + env["PATH"]
args = ["--bin", binary]
if binary in ("echo", "wifi"):
    args += ["--features", binary]
subprocess.run(cargo + args, env=env, check=True)
