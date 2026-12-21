#!/bin/sh
# Linux; uses the existing protobuf/C++ toolchain and does not run a validator.
set -eu
test_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source_root=$(dirname "$test_dir")
scratch=$(mktemp -d "${TMPDIR:-/tmp}/zera-proto-compat.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

protoc --experimental_allow_proto3_optional \
    -I "$source_root/z_validator/proto" --cpp_out="$scratch" \
    "$source_root/z_validator/proto/wallet.proto" \
    "$source_root/z_validator/proto/txn.proto" \
    "$source_root/z_validator/proto/validator.proto"

${CXX:-g++} -std=c++17 -I "$scratch" \
    "$test_dir/block_proto_compat_test.cpp" \
    "$scratch/wallet.pb.cc" "$scratch/txn.pb.cc" "$scratch/validator.pb.cc" \
    -lprotobuf -pthread -o "$scratch/block_proto_compat_test"
"$scratch/block_proto_compat_test"
