#!/usr/bin/env bash
set -euo pipefail

# Installs the complete static ELF analysis & Ghidra 12.2 headless decompilation toolchain on Ubuntu 24.04.

echo "[1/4] Installing system reverse-engineering tools and OpenJDK 25..."
sudo apt-get update -qq
DEBIAN_FRONTEND=noninteractive sudo apt-get install -y -qq \
  binutils \
  binutils-aarch64-linux-gnu \
  radare2 \
  llvm \
  openjdk-25-jdk-headless \
  curl \
  unzip \
  file

echo "[2/4] Installing Python analysis libraries..."
python3 -m pip install --upgrade pyelftools capstone lief

echo "[3/4] Downloading and extracting Ghidra 12.2..."
INSTALL_DIR="${GHIDRA_INSTALL_DIR:-$HOME/tools}"
mkdir -p "$INSTALL_DIR"
GHIDRA_URL="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip"
curl -fSL -o "$INSTALL_DIR/ghidra.zip" "$GHIDRA_URL"
unzip -q -o "$INSTALL_DIR/ghidra.zip" -d "$INSTALL_DIR"
rm -f "$INSTALL_DIR/ghidra.zip"

echo "[4/4] Symlinking analyzeHeadless and ghidraRun to /usr/local/bin..."
GHIDRA_DIR="$(find "$INSTALL_DIR" -maxdepth 1 -type d -name 'ghidra_*_PUBLIC' | head -n 1)"
sudo ln -sf "$GHIDRA_DIR/support/analyzeHeadless" /usr/local/bin/analyzeHeadless
sudo ln -sf "$GHIDRA_DIR/ghidraRun" /usr/local/bin/ghidra

echo "Done! Installed Ghidra at: $GHIDRA_DIR"
