#!/bin/bash
#build/の配置でCoreを起動する(./plugin はbuild/pluginを見に行く)
set -e
cd "$(dirname "$0")"

if [ ! -d build ]; then
	./build.sh
fi

cd build
CORE_JAR=$(echo core-*.jar)
java -jar "$CORE_JAR" "$@"
