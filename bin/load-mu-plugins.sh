#!/bin/sh

repo_url="https://github.com/Automattic/vip-go-mu-plugins-built/archive/refs/heads/master.zip"
required_file="000-pre-vip-config/requires.php"

if [ -d "mu-plugins" ]; then
	if [ ! -f "mu-plugins/$required_file" ]; then
		echo "Existing mu-plugins directory is missing $required_file." >&2
		exit 1
	fi

	echo "mu-plugins directory already exists. Skipping download."
	exit 0
fi

workdir=$(mktemp -d ./.mu-plugins.XXXXXXXX) || exit 1
trap 'rm -rf -- "$workdir"' EXIT
trap 'exit 1' HUP INT TERM

archive="$workdir/mu-plugins.zip"
source_dir="$workdir/vip-go-mu-plugins-built-master"

echo "Downloading repository from $repo_url..."
if ! curl --fail --silent --show-error --location --retry 3 --connect-timeout 15 --max-time 300 --output "$archive" "$repo_url"; then
	echo "Failed to download mu-plugins archive." >&2
	exit 1
fi

echo "Extracting repository"
if ! unzip -q "$archive" -d "$workdir"; then
	echo "Failed to extract mu-plugins archive." >&2
	exit 1
fi

if [ ! -f "$source_dir/$required_file" ]; then
	echo "mu-plugins archive is missing $required_file." >&2
	exit 1
fi

if ! mv "$source_dir" "mu-plugins"; then
	echo "Failed to install mu-plugins directory." >&2
	exit 1
fi
