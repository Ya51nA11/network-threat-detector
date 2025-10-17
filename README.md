# Network Threat Detector

A small Python tool to analyse `.pcap` files and detect suspicious network patterns:
- Port scans
- SYN flood heuristics
- Suspicious DNS queries (possible tunneling)

## How to run (Windows PowerShell / Git Bash / macOS / Linux)

1. Create & activate a Python virtual environment:
    - PowerShell:
      ```powershell
      python -m venv venv
      .\venv\Scripts\Activate.ps1
      ```
    - Git Bash / macOS / Linux:
      ```bash
      python3 -m venv venv
      source venv/bin/activate
      ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt