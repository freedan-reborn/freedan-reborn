#!/usr/bin/env bash
# Install a desktop entry for this unpacked setup pack; it must stay in place.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXE="${ROOT}/FreedanRebornSNESRecomp"
ICON="${ROOT}/assets/icon.png"
for path in "$EXE" "$ICON"; do
  if [[ ! -f "$path" || "$path" == *$'\n'* || "$path" == *$'\r'* ]]; then
    echo "install_desktop.sh: missing file or unsupported path: $path" >&2
    exit 1
  fi
done

# Exec is a desktop-entry command line, not a shell command.
exec_path="${EXE//\\/\\\\}"
exec_path="${exec_path//\"/\\\"}"
exec_path="${exec_path//\$/\\\$}"
exec_path="${exec_path//\`/\\\`}"
exec_path="${exec_path//%/%%}"
exec_path="${exec_path//\\/\\\\}"
icon_path="${ICON//\\/\\\\}"
app_dir="${XDG_DATA_HOME:-${HOME}/.local/share}/applications"
mkdir -p "$app_dir"
{
  printf '%s\n' '[Desktop Entry]' 'Type=Application' 'Name=Freedan Reborn'
  printf 'Exec=/usr/bin/env "%s"\n' "$exec_path"
  printf 'Icon=%s\n' "$icon_path"
  printf '%s\n' 'Terminal=false' 'Categories=Game;'
} > "$app_dir/com.freedanreborn.app.desktop"
echo "Installed $app_dir/com.freedanreborn.app.desktop"
