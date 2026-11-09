#!/bin/bash

# Check if arg was provided
if [ -z "$1" ]; then
    echo "Usage: $0 <target_hostname_or_ip>"
    exit 1
fi

TARGET=$1
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Detect Python
if [ -f "$SCRIPT_DIR/.venv/bin/python" ]; then
    PYTHON_EXEC="$SCRIPT_DIR/.venv/bin/python"
elif [ -f "$SCRIPT_DIR/.venv/Scripts/python.exe" ]; then
    PYTHON_EXEC="$SCRIPT_DIR/.venv/Scripts/python.exe"
else
    PYTHON_EXEC="python3"
fi

echo "Do you want to run the Nmap TLS & Port Recon scan? (y/n)"
read -r RUN_NMAP

if [[ "$RUN_NMAP" =~ ^[Yy]$ ]]; then
    echo "=================================================="
    echo "[*] Running Nmap TLS & Port Recon on $TARGET..."
    echo "=================================================="
    nmap -F -A --script ssl-enum-ciphers "$TARGET" -oN "$SCRIPT_DIR/nmap_tls_scan_results.txt"
else
    echo "> Skipping Nmap TLS & Port Recon scan."
fi

echo ""
echo "=================================================="
echo "[*] Running HNDL Python Scanner on $TARGET..."
echo "=================================================="
# Executes your Python scanner script using the detected environment
"$PYTHON_EXEC" "$SCRIPT_DIR/scan.py" -v "$TARGET" > "$SCRIPT_DIR/hndl_scan_results.txt"

echo ""
echo "[+] Scanning pipeline complete."