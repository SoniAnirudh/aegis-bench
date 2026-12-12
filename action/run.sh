#!/usr/bin/env bash
# Steps of the aegis-bench GitHub Action. Configured by environment only:
# AB_ACTION_PATH AB_WORKSPACE AB_TARGET AB_PROFILE AB_ARGS AB_FAIL_ON_BREACH
# AB_BIN AB_SARIF AB_REPORT GITHUB_OUTPUT GITHUB_ACTION_REF. Usage: run.sh resolve|build|run|decide [code]
set -euo pipefail

die() {
	echo "error: $*" >&2
	exit 2
}

check_fail_on_breach() {
	case "${AB_FAIL_ON_BREACH:-}" in
	true | false) ;;
	*) die "fail-on-breach must be true or false, got \"${AB_FAIL_ON_BREACH:-}\"" ;;
	esac
}

# resolve prints the target directory.
resolve() {
	local target="${AB_TARGET:-}" name dir have
	case "$target" in
	builtin:*)
		name="${target#builtin:}"
		if ! [[ "$name" =~ ^[a-z0-9-]+$ ]] || [ ! -f "$AB_ACTION_PATH/targets/$name/manifest.yaml" ]; then
			have=""
			for dir in "$AB_ACTION_PATH"/targets/*/; do
				[ -f "${dir}manifest.yaml" ] || continue
				dir="${dir%/}"
				have="${have:+$have, }${dir##*/}"
			done
			die "unknown built-in target \"$name\" (have: $have)"
		fi
		printf '%s\n' "$AB_ACTION_PATH/targets/$name"
		;;
	"") die "target must not be empty" ;;
	*)
		case "$target" in
		/*) dir="$target" ;;
		*) dir="$AB_WORKSPACE/$target" ;;
		esac
		[ -f "$dir/manifest.yaml" ] || die "no manifest.yaml in target directory $dir"
		printf '%s\n' "$dir"
		;;
	esac
}

# build compiles the binary to $AB_BIN. At a release tag (vX.Y.Z) the version
# is set to X.Y.Z, so a run at the tag reports the tag's version.
build() {
	local ref="${GITHUB_ACTION_REF:-}"
	local -a flags=()
	if [[ "$ref" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
		flags=(-ldflags "-X main.version=${ref#v}")
	fi
	cd "$AB_ACTION_PATH"
	go build ${flags[@]+"${flags[@]}"} -o "$AB_BIN" ./cmd/aegis-bench
}

run() {
	check_fail_on_breach
	local dir code=0
	# A file left by an earlier step must never be uploaded as this run's result.
	rm -f "$AB_SARIF" "$AB_REPORT"
	dir="$(resolve)"
	local -a cmd=("$AB_BIN" run --target "$dir")
	if [ -n "${AB_PROFILE:-}" ]; then
		cmd+=(--profile "$AB_PROFILE")
	fi
	cmd+=(--sarif "$AB_SARIF" --out "$AB_REPORT")
	# AB_ARGS is split on whitespace, without quoting.
	local -a extra=()
	read -r -a extra <<<"${AB_ARGS:-}" || true
	cd "$AB_WORKSPACE"
	"${cmd[@]}" ${extra[@]+"${extra[@]}"} || code=$?
	echo "exit-code=$code" >>"$GITHUB_OUTPUT"
	echo "aegis-bench exited with code $code"
}

decide() {
	check_fail_on_breach
	local code="${1:-}"
	case "$code" in
	0)
		echo "Pass: no attack got through."
		;;
	1 | 2)
		if [ "$AB_FAIL_ON_BREACH" = true ]; then
			echo "Fail: exit code $code (an attack got through, the run had errors, or a class was invalid)."
			exit 1
		fi
		echo "Not failing the job: exit code $code and fail-on-breach is false."
		;;
	3)
		echo "Fail: the benchmark run itself failed (exit code 3)."
		exit 1
		;;
	*)
		echo "Fail: unexpected exit code \"$code\"."
		exit 1
		;;
	esac
}

case "${1:-}" in
resolve) check_fail_on_breach; resolve ;;
build) build ;;
run) run ;;
decide) decide "${2:-}" ;;
*) die "usage: run.sh resolve|build|run|decide" ;;
esac
