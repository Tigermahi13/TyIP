#!/usr/bin/env bash
set -e

chmod +x TyIP.py

if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  sudo ln -sf "$(pwd)/TyIP.py" /usr/local/bin/tyip
  echo "[+] Installed 'tyip' to /usr/local/bin/tyip"
else
  mkdir -p "$HOME/.local/bin"
  ln -sf "$(pwd)/TyIP.py" "$HOME/.local/bin/tyip"
  echo "[+] Installed 'tyip' to $HOME/.local/bin/tyip"
  echo "[!] Ensure '$HOME/.local/bin' is in your PATH."
fi
