#!/bin/sh
# R1 build recipe (runs inside the build stage, no network). Fails on the first error. Assumptions marked [H]
# in doc 58 are checked by the first authorized build; any failure refuses the candidate (nothing is relaxed).
set -eu
umask 022
: "${SOURCE_DATE_EPOCH:?fixed by the specification}"
export SOURCE_DATE_EPOCH TZ=UTC LC_ALL=C.UTF-8
I=/inputs; B=/opt/build; W=/work; O=/out
mkdir -p "$W" "$O" "$W/assets" "$W/ext"

# Python build tools: offline, hash-locked, from the verified wheels only.
python3 -m venv "$W/venv"
"$W/venv/bin/python" -m pip install --no-index --no-deps --require-hashes --find-links "$I/wheels" -r "$B/build-requirements.txt"
export PATH="$W/venv/bin:$PATH"

# Sources (tar reads the verified archives; nothing else is fetched).
unpack() { mkdir -p "$2"; tar -xf "$1" -C "$2" --strip-components=1 --no-same-owner; }
unpack "$I/duckdb-python.tar.gz" "$W/duckdb-python"
rm -rf "$W/duckdb-python/external/duckdb"; unpack "$I/duckdb.tar.gz" "$W/duckdb-python/external/duckdb"
unpack "$I/duckdb-httpfs.tar.gz" "$W/ext/httpfs"
unpack "$I/duckdb-postgres.tar.gz" "$W/ext/postgres_scanner"
unpack "$I/ducklake.tar.gz" "$W/ext/ducklake"
unpack "$I/vcpkg.tar.gz" "$W/vcpkg"
unpack "$I/vcpkg-curl-port.tar.gz" "$W/vcpkg-curl"
install -m 0755 "$I/vcpkg-tool" "$W/vcpkg/vcpkg"

# Overlay ports: the official curl 8.24.0 port unchanged; the postgres_scanner libpq port raised to 18.7.
mkdir -p "$W/overlay"
cp -R "$W/vcpkg-curl/ports/curl" "$W/overlay/curl"
cp -R "$W/ext/postgres_scanner/vcpkg_ports/libpq" "$W/overlay/libpq"
PG512=$(awk '$1=="postgresql"{print $2}' "$B/assets.txt")
grep -c '"version": "18.3"' "$W/overlay/libpq/vcpkg.json" | grep -qx 1
sed -i 's/"version": "18.3"/"version": "18.7"/' "$W/overlay/libpq/vcpkg.json"
grep -c '^    SHA512 [0-9a-f]\{128\}$' "$W/overlay/libpq/portfile.cmake" | grep -qx 1
sed -i "s/^    SHA512 [0-9a-f]\{128\}\$/    SHA512 $PG512/" "$W/overlay/libpq/portfile.cmake"

# vcpkg asset cache keyed by SHA-512: ports find their sources without network; any other download is blocked.
while read -r name sha; do
  case "$name" in ''|'#'*) continue ;; esac
  f=$(ls "$I"/"$name".* | head -n 1); [ -f "$f" ]
  [ "$(sha512sum "$f" | cut -d' ' -f1)" = "$sha" ]
  cp "$f" "$W/assets/$sha"
done < "$B/assets.txt"
export X_VCPKG_ASSET_SOURCES="clear;x-azurl,file://$W/assets,,read;x-block-origin"
export VCPKG_FORCE_SYSTEM_BINARIES=1 VCPKG_DISABLE_METRICS=1 VCPKG_ROOT="$W/vcpkg"
export VCPKG_BINARY_SOURCES=clear VCPKG_KEEP_ENV_VARS=SOURCE_DATE_EPOCH

# Reproducibility: no build path in the binaries, fixed version (no .git in the archives).
PFX="-ffile-prefix-map=$W=/src"
export CFLAGS="$PFX" CXXFLAGS="$PFX" SETUPTOOLS_SCM_PRETEND_VERSION=1.5.6 OVERRIDE_GIT_DESCRIBE=v1.5.6-0-g069cc9f9b5

cd "$W/duckdb-python"
export CMAKE_ARGS="-DDUCKDB_EXTENSION_CONFIGS=$B/extensions.cmake -DCMAKE_TOOLCHAIN_FILE=$W/vcpkg/scripts/buildsystems/vcpkg.cmake \
 -DVCPKG_MANIFEST_DIR=$B -DVCPKG_OVERLAY_PORTS=$W/overlay -DVCPKG_TARGET_TRIPLET=x64-linux \
 -DVCPKG_INSTALLED_DIR=$W/vcpkg_installed -DENABLE_EXTENSION_AUTOINSTALL=OFF -DENABLE_EXTENSION_AUTOLOADING=OFF"
EXT_ROOT="$W/ext" python3 -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir "$O" .

# The wheel's hash goes into the runtime stage's hash-locked requirement; the inventory is written from the
# vcpkg SPDX files and the built module's hash.
WHL=$(ls "$O"/duckdb-1.5.6-*.whl); [ -f "$WHL" ]
echo "duckdb @ file://$(echo "/opt/pdr-wheel/$(basename "$WHL")") --hash=sha256:$(sha256sum "$WHL" | cut -d' ' -f1)" > "$O/requirements.txt"
python3 -I "$B/gen_inventory.py" --wheel "$WHL" --spdx "$W/vcpkg_installed/x64-linux/share" --out "$O/inventory.json"
