def parse_log_line(line: str):
    """
    Expected format:
    'YYYY-MM-DD HH:MM:SS,IP'
    """
    line = line.strip()
    if not line:
        return None, None
    try:
        timestamp, ip = line.split(",", 1)
        return timestamp.strip(), ip.strip()
    except ValueError:
        return None, None

def process_log_file(file):
    """
    file: an iterable of lines (uploaded file or list)
    Returns: list of (timestamp, ip)
    """
    events = []
    for raw in file:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="ignore")
        ts, ip = parse_log_line(raw)
        if ts and ip:
            events.append((ts, ip))
    return events

if __name__ == "__main__":
    sample_lines = [
        "2025-11-15 10:30:01,185.220.101.34\n",
        "bad line\n",
        "2025-11-15 10:32:11,51.68.204.201\n"
    ]
    print(process_log_file(sample_lines))
