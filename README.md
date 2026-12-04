# MemScope - Process Memory Scanner

MemScope is a Python-based command-line tool for Linux that reads the memory of a running process and scans it for specific patterns (strings, hex bytes, and regular expressions). Built for memory forensics and incident response.

## Features
- **Ownership Check:** Refuses to scan processes owned by other users.
- **Memory Map Parsing:** Reads `/proc/<pid>/maps` to find readable regions.
- **Chunked Reading:** Reads memory in 4KB chunks to avoid crashes.
- **Rule Engine:** Supports String, Hex, and Regex patterns via a JSON file.
- **Report Generation:** Saves hits with region name, offset, and context bytes.

## Usage
1. Start the lab process and note its PID:
   `python3 lab.py`
2. Run the scanner (requires root/sudo to read memory):
   `sudo python3 memscope.py -p <PID> -r rules.json`
3. View the report:
   `cat report.txt`

## Rule File Format (`rules.json`)
```json
{
  "rules": [
    {"name": "Leaked_Password", "type": "string", "pattern": "SECRET_PASSWORD_123"},
    {"name": "Hex_Backdoor", "type": "hex", "pattern": "deadbeef"},
    {"name": "API_Key_Pattern", "type": "regex", "pattern": "API_KEY_[0-9]+"}
  ]
}
