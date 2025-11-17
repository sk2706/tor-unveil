import json
import os

CASES_PATH = "data/cases.json"


def load_cases():
    if not os.path.exists(CASES_PATH):
        return {}
    with open(CASES_PATH, "r") as f:
        return json.load(f)


def save_cases(cases):
    os.makedirs("data", exist_ok=True)
    with open(CASES_PATH, "w") as f:
        json.dump(cases, f, indent=4)


def add_event(case_name: str, event: dict):
    """
    Add an event to a case.

    event = {
        "exit_ip": "...",
        "timestamp": "YYYY-MM-DD HH:MM:SS"
    }
    """
    cases = load_cases()
    cases.setdefault(case_name, [])
    cases[case_name].append(event)
    save_cases(cases)


def aggregate_scores(events, correlate_func):
    """
    Multi-event aggregation.

    For each event:
      - run correlate(exit_ip, timestamp)
      - take top guards and their scores

    We then SUM the scores across events:

      final_score[guard_ip] += score

    So guards that repeatedly appear with high scores get
    the highest final score. This directly models
    "accuracy improvement with each additional event".
    """
    final_scores = {}
    event_count = len(events)

    for ev in events:
        res = correlate_func(ev["exit_ip"], ev["timestamp"])
        if not res.get("is_tor_exit"):
            # skip non-TOR exits for aggregation
            continue

        for g in res.get("best_entry_nodes", []):
            ip = g["ip"]
            score = g["score"]
            final_scores[ip] = final_scores.get(ip, 0.0) + score

    # Normalize optionally by number of events (average score)
    if event_count > 0:
        for ip in final_scores:
            final_scores[ip] = round(final_scores[ip] / event_count, 3)

    # Sort by score DESC for nice display
    sorted_scores = dict(sorted(final_scores.items(), key=lambda x: x[1], reverse=True))
    return sorted_scores
