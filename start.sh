#!/bin/bash

TARGET=""
PORT=443
VERBOSE=false
SECRECY_YEARS=10

# Scan thru all the args
while [[ $# -gt 0 ]]; do
    case "$1" in
        -p|--port)
            if [[ -z "${2:-}" ]]; then
                echo "** Error: Missing value for $1" >&2
                exit 1
            fi
            PORT="$2"
            shift 2
            ;;
        -v|--verbose)
            VERBOSE=true
            shift
            ;;
        -sy|--secrecy-years)
            if [[ -z "${2:-}" ]]; then
                echo "** Error: Missing value for $1" >&2
                exit 1
            fi
            SECRECY_YEARS="$2"
            shift 2
            ;;
        *)
            if [[ -z "$TARGET" ]]; then
                TARGET="$1"
            else
                echo "** Error: Unknown option $1" >&2
                exit 1
            fi
            shift
            ;;
    esac
done

# If no args
if [ -z "$TARGET" ]; then
    echo "Usage: $0 <target_hostname_or_ip> [optional: -p for the port, -v for verbose output, -sy for the number of secrecy years]"
    exit 1
fi

# Get current path 
SCRIPT_DIR="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Detect Python
if [ -f "$SCRIPT_DIR/.venv/bin/python" ]; then
    PYTHON_EXEC="$SCRIPT_DIR/.venv/bin/python"
elif [ -f "$SCRIPT_DIR/.venv/Scripts/python.exe" ]; then
    PYTHON_EXEC="$SCRIPT_DIR/.venv/Scripts/python.exe"
else
    PYTHON_EXEC="python3"
fi

# Nmap 1st
echo "[!] WARNING: The Network Mapper (Nmap) is a reconnaissance tool that can be used for both legitimate and malicious purposes. Please make sure you are authorized to use it against any target."
echo ""
read -rp "[?] Do you want to run the Nmap TLS & Port Recon scan? (y/n): " RUN_NMAP

# Build Nmap command
if [[ "$RUN_NMAP" =~ ^[Yy]$ ]]; then
    echo "=================================================="
    echo "[*] Running Nmap TLS & Port Recon on $TARGET..."
    echo "=================================================="
    nmap -F -A --script ssl-enum-ciphers "$TARGET" 2>&1 | tee "$SCRIPT_DIR/results/nmap_tls_scan_results.txt"
else
    echo "[-] Skipping Nmap TLS & Port Recon scan."
fi

# HNDL Python Scanner 2nd
echo ""
echo "=================================================="
echo "[*] Running HNDL Python Scanner on $TARGET..."
echo "=================================================="

# Build HNDL command
PY_ARGS=("$TARGET" "-p" "$PORT" "-sy" "$SECRECY_YEARS")
if [ "$VERBOSE" = true ]; then
    PY_ARGS+=("-v")
fi
"$PYTHON_EXEC" "$SCRIPT_DIR/scan.py" "${PY_ARGS[@]}" 2>&1 | tee "$SCRIPT_DIR/results/results.txt"

echo ""
echo "[+] Scanning pipeline complete."
