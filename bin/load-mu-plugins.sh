#!/bin/sh

# Last build before the Options API dropped support for WordPress 6.5.
revision="a5ccb5a0480e206a04838b2c76c5f2a53d9fc5f0"
repo_url="https://github.com/Automattic/vip-go-mu-plugins-built/archive/$revision.zip"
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
source_dir="$workdir/vip-go-mu-plugins-built-$revision"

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
