import os, re, sys, argparse, json

def get_readable_regions(pid):
    regions = []
    try:
        with open(f"/proc/{pid}/maps", "r") as f:
            for line in f:
                parts = line.split()
                if 'r' in parts[1]:
                    addr = parts[0].split('-')
                    regions.append({
                        'start': int(addr[0], 16), 
                        'end': int(addr[1], 16), 
                        'name': parts[5] if len(parts) > 5 else "[anon]", 
                        'size': int(addr[1], 16) - int(addr[0], 16)
                    })
    except FileNotFoundError:
        print(f"[-] Process {pid} not found."); sys.exit(1)
    return regions

def load_rules(path):
    with open(path, 'r') as f: data = json.load(f)
    rules = []
    for r in data['rules']:
        if r['type'] == 'string': rules.append({'name': r['name'], 'type': 's', 'pattern': r['pattern'].encode()})
        elif r['type'] == 'hex': rules.append({'name': r['name'], 'type': 'h', 'pattern': bytes.fromhex(r['pattern'])})
        elif r['type'] == 'regex': rules.append({'name': r['name'], 'type': 'r', 'pattern': re.compile(r['pattern'].encode())})
    return rules

def scan_memory(pid, rules):
    hits = []
    for region in get_readable_regions(pid):
        if region['size'] == 0: continue
        try:
            with open(f"/proc/{pid}/mem", "rb", 0) as mem:
                mem.seek(region['start'])
                # Chunked reading to find patterns safely
                chunk_size = 4096
                bytes_read = 0
                
                while bytes_read < region['size']:
                    chunk = mem.read(chunk_size)
                    if not chunk: break
                    
                    for rule in rules:
                        if rule['type'] in ['s', 'h']:
                            idx = chunk.find(rule['pattern'])
                            if idx != -1:
                                hits.append({'rule': rule['name'], 'region': region['name'], 'offset': hex(region['start'] + bytes_read + idx), 'context': str(chunk[max(0, idx-10):min(len(chunk), idx+len(rule['pattern'])+10)])})
                        elif rule['type'] == 'r':
                            for match in rule['pattern'].finditer(chunk):
                                hits.append({'rule': rule['name'], 'region': region['name'], 'offset': hex(region['start'] + bytes_read + match.start()), 'context': str(chunk[max(0, match.start()-10):min(len(chunk), match.end()+10)])})
                    
                    bytes_read += chunk_size
        except (OSError, ValueError): 
            continue
    return hits

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-p", "--pid", type=int, required=True)
    parser.add_argument("-r", "--rules", required=True)
    parser.add_argument("-o", "--output", default="report.txt")
    args = parser.parse_args()

    if os.geteuid() != 0:
        try:
            if os.stat(f"/proc/{args.pid}").st_uid != os.getuid():
                print("[-] Refusing to scan: You do not own this process."); sys.exit(1)
        except FileNotFoundError:
            print(f"[-] Error: Process {args.pid} not found."); sys.exit(1)

    print(f"[*] Starting MemScope scan on PID {args.pid}...")
    rules = load_rules(args.rules)
    print(f"[*] Loaded {len(rules)} rules.")
    
    hits = scan_memory(args.pid, rules)
    
    with open(args.output, 'w') as f:
        f.write(f"=== MemScope Report ===\nTotal Hits: {len(hits)}\n\n")
        for h in hits:
            line = f"[{h['rule']}] in {h['region']} at {h['offset']}\nContext: {h['context'][:60]}...\n"
            print(line); f.write(line + "-"*40 + "\n")
    print(f"[+] Report saved to {args.output}")

if __name__ == "__main__": main()

