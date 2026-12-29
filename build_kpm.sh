#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ---- Config ----
KP_TAG="0.14.0"                        # MUST match APatch's KernelPatch version
KP_DIR="${KP_DIR:-/tmp/KernelPatch}"
TARGET_COMPILE="${TARGET_COMPILE:-aarch64-linux-gnu-}"

# ---- Fetch KernelPatch at the exact tag ----
if [ ! -f "${KP_DIR}/kpms/demo-hello/hello.lds" ]; then
  echo "[KP] Cloning KernelPatch ${KP_TAG}..."
  rm -rf "$KP_DIR"
  git clone --depth=1 --branch "$KP_TAG" \
    https://github.com/bmax121/KernelPatch.git "$KP_DIR"
fi

LDS_FILE="${KP_DIR}/kpms/demo-hello/hello.lds"
[ -f "$LDS_FILE" ] || { echo "ERROR: linker script not found: $LDS_FILE"; exit 1; }

# ---- Toolchain ----
CC="${TARGET_COMPILE}gcc"
LD="${TARGET_COMPILE}ld"
STRIP="${TARGET_COMPILE}strip"
READELF="${TARGET_COMPILE}readelf"
NM="${TARGET_COMPILE}nm"

for tool in "$CC" "$LD" "$STRIP" "$READELF" "$NM"; do
  command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: $tool not found"; exit 1; }
done

# ---- Build ----
BUILD_DIR="${SCRIPT_DIR}/build"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

INCLUDE_FLAGS=(
  -I"${KP_DIR}/kernel"
  -I"${KP_DIR}/kernel/include"
  -I"${KP_DIR}/kernel/patch/include"
  -I"${KP_DIR}/kernel/linux/include"
  -I"${KP_DIR}/kernel/linux/arch/arm64/include"
  -I"${KP_DIR}/kernel/linux/tools/arch/arm64/include"
)

CFLAGS=(
  -Wall -Wextra -Werror -std=gnu11 -nostdinc -O2
  -Wno-unused-parameter
  -Wno-cast-function-type
  -fno-builtin -fno-pic -fno-PIC -fno-pie
  -fno-stack-protector -fno-asynchronous-unwind-tables
  -fno-unwind-tables -fno-common -ffixed-x18
  -fno-exceptions -mno-outline-atomics
)

OBJ="${BUILD_DIR}/Main.o"
TARGET="${BUILD_DIR}/main.kpm"

echo "[CC] Main.c -> $OBJ"
"$CC" "${CFLAGS[@]}" "${INCLUDE_FLAGS[@]}" -c "${SCRIPT_DIR}/Main.c" -o "$OBJ"

echo "[LD] link -> $TARGET"
"$CC" -r -nostdlib -T "$LDS_FILE" "$OBJ" -o "$TARGET"
"$STRIP" -g "$TARGET"

# ---- Verify ----
echo "=== ELF Header ==="
"$READELF" -h "$TARGET" | grep -E "Type:|Machine:"

echo "=== Undefined Imports ==="
UNDEFS="$("$NM" -u "$TARGET" | awk '{print $NF}' | sort -u)"
echo "$UNDEFS"

ALLOWED_REGEX='^(compat_copy_to_user|compat_strncpy_from_user|compat_sys_call_table|current_uid|has_syscall_wrapper|hook_compat_syscalln|hook_syscalln|kallsyms_lookup_name|kpver|kver|printk|sp_el0_is_current|sp_el0_is_thread_info|task_in_thread_info_offset|task_struct_offset|thread_info_in_task|thread_size|unhook_compat_syscalln|unhook_syscalln|kf_filp_close|kf_filp_open|kf_kernel_read|kf_memcpy|kf_memset|kf_snprintf|kf_strchr)$'
for sym in $UNDEFS; do
  echo "$sym" | grep -qE "$ALLOWED_REGEX" || { echo "ERROR: unexpected symbol: $sym"; exit 1; }
done

echo "=== Relocations ==="
RELOCS="$("$READELF" -r "$TARGET" | awk '/R_AARCH64_/ {print $3}' | sort -u)"
echo "$RELOCS"
echo "$RELOCS" | grep -qE "MOVW_UABS|GOT|PREL32" && { echo "ERROR: unsupported relocation"; exit 1; } || true

# ---- Output ----
mkdir -p "${SCRIPT_DIR}/dist"
cp -f "$TARGET" "${SCRIPT_DIR}/dist/main.kpm"

echo "[SUCCESS] ${SCRIPT_DIR}/dist/main.kpm"
ls -lh "$TARGET"
