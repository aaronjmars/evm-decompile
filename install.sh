#!/usr/bin/env bash
# Install evm-decompile for every coding agent found on this machine.
#
# usage: bash install.sh [--agent NAME]... [--dir DIR] [--list]
#   (no flags)     clone or update into ~/.agents/skills/evm-decompile, then link it into the
#                  skills folder of every agent whose home folder exists
#   --agent NAME   only these agents (claude, codex, opencode, gemini, cursor, copilot, droid, pi)
#   --dir DIR      install the files here instead of ~/.agents/skills/evm-decompile
#   --list         show the agents and their skills folders, change nothing
#
# Never overwrites a folder it did not make: an existing evm-decompile folder that is not a link is left alone.
set -euo pipefail

REPO="https://github.com/aaronjmars/evm-decompile"
NAME="evm-decompile"
DIR="$HOME/.agents/skills/$NAME"
LIST=0
ONLY=()

# agent | home folder that proves it is installed | skills folder it reads
AGENTS="claude|$HOME/.claude|$HOME/.claude/skills
codex|$HOME/.codex|$HOME/.codex/skills
opencode|$HOME/.config/opencode|$HOME/.config/opencode/skills
gemini|$HOME/.gemini|$HOME/.gemini/skills
cursor|$HOME/.cursor|$HOME/.cursor/skills
copilot|$HOME/.copilot|$HOME/.copilot/skills
droid|$HOME/.factory|$HOME/.factory/skills
pi|$HOME/.pi|$HOME/.pi/agent/skills"

while [ $# -gt 0 ]; do
	case "$1" in
	--agent)
		ONLY+=("$2")
		shift 2
		;;
	--dir)
		DIR="$2"
		shift 2
		;;
	--list)
		LIST=1
		shift
		;;
	-h | --help)
		sed -n '2,12p' "$0"
		exit 0
		;;
	*)
		echo "unknown flag: $1" >&2
		exit 2
		;;
	esac
done

wanted() {
	[ ${#ONLY[@]} -eq 0 ] && return 0
	local a
	for a in "${ONLY[@]}"; do [ "$a" = "$1" ] && return 0; done
	return 1
}

if [ "$LIST" = 1 ]; then
	echo "$AGENTS" | while IFS='|' read -r agent home skills; do
		if [ -d "$home" ]; then state="found"; else state="not installed"; fi
		printf '%-9s %-14s %s\n' "$agent" "$state" "${skills/#$HOME/~}"
	done
	exit 0
fi

# 1. The files: clone, or update a clone we made before. A folder this script is run from counts as the source.
SRC=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
	SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
if [ -n "$SRC" ] && [ -f "$SRC/SKILL.md" ] && [ -f "$SRC/scripts/fetch_chain.py" ] && [ "$SRC" != "$DIR" ] && [ ! -e "$DIR" ]; then
	mkdir -p "$(dirname "$DIR")"
	ln -s "$SRC" "$DIR"
	echo "linked  $DIR -> $SRC"
elif [ -L "$DIR" ]; then
	echo "using   $DIR -> $(readlink "$DIR")"
elif [ -d "$DIR/.git" ]; then
	if git -C "$DIR" pull -q --ff-only; then echo "updated $DIR"; else echo "could not update $DIR, using it as is"; fi
elif [ ! -e "$DIR" ]; then
	mkdir -p "$(dirname "$DIR")"
	git clone -q "$REPO" "$DIR" && echo "cloned  $DIR"
else
	echo "using   $DIR (already there)"
fi

# 2. Point every agent at it.
n=0
while IFS='|' read -r agent home skills; do
	wanted "$agent" || continue
	if [ ! -d "$home" ] && [ ${#ONLY[@]} -eq 0 ]; then continue; fi
	target="$skills/$NAME"
	if [ "$target" = "$DIR" ]; then
		echo "ok      $agent (installed here)"
	elif [ -L "$target" ]; then
		ln -sfn "$DIR" "$target"
		echo "ok      $agent -> ${target/#$HOME/~}"
	elif [ -e "$target" ]; then
		echo "skip    $agent: ${target/#$HOME/~} exists and is not a link, left alone"
		continue
	else
		mkdir -p "$skills"
		ln -s "$DIR" "$target"
		echo "added   $agent -> ${target/#$HOME/~}"
	fi
	n=$((n + 1))
done <<<"$AGENTS"

echo
if [ "$n" = 0 ]; then
	echo "No agent folders found. Point your agent at $DIR/SKILL.md, or rerun with --agent NAME."
else
	echo "Done: $n agent(s). Restart your agent, then run: python3 -I $DIR/scripts/doctor.py"
fi
