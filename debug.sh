#!/bin/bash
#build/の配置でCoreを起動する(./plugin はbuild/pluginを見に行く)
set -e
cd "$(dirname "$0")"

if [ ! -d build ]; then
	./build.sh
fi

cd build
API_JAR=$(echo api-*.jar)
CORE_JAR=$(echo core-*.jar)
java -cp "$API_JAR:$CORE_JAR" jp.rumi_room.smtpd.core.Main "$@"
