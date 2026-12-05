#!/bin/bash
#全モジュールをビルドし、完成品の配置(build/)にまとめる
set -e
cd "$(dirname "$0")"

mvn clean package

rm -rf build
mkdir -p build/plugin/DMARC build/plugin/FS_VBOX

cp API/target/api-*.jar build/
cp Core/target/core-*.jar build/
cp plugin/DMARC/target/dmarc-*.jar build/plugin/DMARC/
cp plugin/FS_VBOX/target/fs_vbox-*.jar build/plugin/FS_VBOX/

echo "build/ に配置した"
