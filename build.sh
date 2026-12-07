#!/bin/bash
#全モジュールをビルドし、完成品の配置(build/)にまとめる
set -e
cd "$(dirname "$0")"

mvn clean package

rm -rf build
mkdir -p build/plugin/DMARC build/plugin/FS_VBOX

#CoreはAPI・依存込みのFatJarなので、これ1つで起動できる
cp Core/target/core-*.jar build/
cp plugin/DMARC/target/dmarc-*.jar build/plugin/DMARC/
cp plugin/FS_VBOX/target/fs_vbox-*.jar build/plugin/FS_VBOX/

#FSVBOXのユーザー一覧サンプル（既にある場合は上書きしない）
cp -n plugin/FS_VBOX/user.csv build/plugin/FS_VBOX/ || true

#設定ファイルサンプル（既にある場合は上書きしない）
cp -n Config.ini.sample build/Config.ini || true

echo "build/ に配置した"
