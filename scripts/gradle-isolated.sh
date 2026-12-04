#!/usr/bin/env bash
# Runs Gradle without any process that looks like a Gradle or Kotlin daemon.
#
# Why: on a machine shared with other build sessions, a machine-wide
#   ps ... | grep -E "GradleDaemon|KotlinCompileDaemon" | ... kill
# takes this project's build down too ("Gradle build daemon disappeared unexpectedly"). Here the build runs inside the
# wrapper's own JVM (--no-daemon with matching client JVM arguments) and the Kotlin compiler runs in-process, so neither
# name appears in the process list. This does not protect against `pkill java` or `pkill -f gradle`.
#
# Usage: scripts/gradle-isolated.sh clean check
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
user_home="${GRADLE_USER_HOME:-$HOME/.gradle}"

# Gradle gives the file in the user home precedence over the project's file.
jvmargs=""
for file in "$user_home/gradle.properties" "$repo/gradle.properties"; do
    if [[ -f "$file" ]]; then
        jvmargs="$(sed -n 's/^[[:space:]]*org\.gradle\.jvmargs[[:space:]]*=[[:space:]]*//p' "$file" | tail -n 1)"
        [[ -n "$jvmargs" ]] && break
    fi
done

# The client JVM must satisfy org.gradle.jvmargs, otherwise Gradle forks a single-use GradleDaemon after all.
if [[ -n "$jvmargs" ]]; then
    export GRADLE_OPTS="${GRADLE_OPTS:-} $jvmargs"
fi

exec "$repo/gradlew" -p "$repo" --no-daemon -Pkotlin.compiler.execution.strategy=in-process "$@"
