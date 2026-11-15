#!/bin/bash

# Check if arg was provided
if [ -z "$1" ]; then
    echo "Usage: $0 <target_hostname_or_ip> [optional: -v for verbose output]"
    exit 1
fi

TARGET=$1
VERBOSE=false

if [ "$2" = "-v" ]; then
    VERBOSE=true
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Detect Python
if [ -f "$SCRIPT_DIR/.venv/bin/python" ]; then
    PYTHON_EXEC="$SCRIPT_DIR/.venv/bin/python"
elif [ -f "$SCRIPT_DIR/.venv/Scripts/python.exe" ]; then
    PYTHON_EXEC="$SCRIPT_DIR/.venv/Scripts/python.exe"
else
    PYTHON_EXEC="python3"
fi

# Nmap 1st
echo "Do you want to run the Nmap TLS & Port Recon scan? (y/n)"
read -r RUN_NMAP

if [[ "$RUN_NMAP" =~ ^[Yy]$ ]]; then
    echo "=================================================="
    echo "[*] Running Nmap TLS & Port Recon on $TARGET..."
    echo "=================================================="
    if [ "$VERBOSE" = true ]; then
        nmap -F -A --script ssl-enum-ciphers "$TARGET" 2>&1 | tee "$SCRIPT_DIR/nmap_tls_scan_results.txt"
    else
        nmap -F -A --script ssl-enum-ciphers "$TARGET" 2>&1 | tee "$SCRIPT_DIR/nmap_tls_scan_results.txt"
    fi
else
    echo "[-] Skipping Nmap TLS & Port Recon scan."
fi

# HNDL Python Scanner 2nd
echo ""
echo "=================================================="
echo "[*] Running HNDL Python Scanner on $TARGET..."
echo "=================================================="
if [ "$VERBOSE" = true ]; then
    "$PYTHON_EXEC" "$SCRIPT_DIR/scan.py" -v "$TARGET" 2>&1 | tee "$SCRIPT_DIR/hndl_scan_results.txt"
else
    "$PYTHON_EXEC" "$SCRIPT_DIR/scan.py" "$TARGET" 2>&1 | tee "$SCRIPT_DIR/hndl_scan_results.txt"
fi
echo ""
echo "[+] Scanning pipeline complete."