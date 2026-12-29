# GUI Port Scanner using Nmap
Python Tkinter front end for Nmap: host discovery, TCP/UDP scans, service and OS detection, NSE scripts, text reports.

## Run
1. Install Python 3 and Nmap (Linux: `sudo apt install nmap python3-tk`).
2. `python3 scanner.py` (use `sudo` / Administrator for SYN, UDP and OS detection).

Start with target `127.0.0.1`. Scan only your own machines or ones you have written permission to test.

## Check file
Shows SHA-256, detected type, extension mismatch warning and a VirusTotal hash link. It does not detect malware by itself.
