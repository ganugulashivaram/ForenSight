
from collections import Counter


EVENT_RULES = {
    4624: "SUCCESSFUL_LOGON",
    4625: "FAILED_LOGON",
    4688: "PROCESS_CREATION",
}


def summarize_event(event):
    """Return a compact event record without raw XML."""
    return {
        "event_id": event.get("event_id"),
        "timestamp": event.get("timestamp"),
        "provider": event.get("provider"),
        "computer": event.get("computer"),
        "record_id": event.get("record_id"),
        "event_data": event.get("event_data", {}),
    }


def analyze_events(events):
    """
    Classify important Windows security events.

    This function identifies event categories. It does not
    automatically classify an event as malicious.
    """
    if not isinstance(events, list):
        return {
            "success": False,
            "message": "Events must be supplied as a list.",
        }

    event_counts = Counter()
    failed_logons = []
    successful_logons = []
    process_creations = []

    for event in events:
        if not isinstance(event, dict):
            continue

        event_id = event.get("event_id")

        if not isinstance(event_id, int):
            continue

        event_counts[event_id] += 1

        if event_id == 4625:
            failed_logons.append(summarize_event(event))

        elif event_id == 4624:
            successful_logons.append(summarize_event(event))

        elif event_id == 4688:
            process_creations.append(summarize_event(event))

    return {
        "success": True,
        "total_events": len(events),
        "recognized_events": sum(
            event_counts[event_id]
            for event_id in EVENT_RULES
        ),
        "event_counts": {
            str(event_id): count
            for event_id, count in sorted(event_counts.items())
        },
        "failed_logons": failed_logons,
        "failed_logon_count": len(failed_logons),
        "successful_logons": successful_logons,
        "successful_logon_count": len(successful_logons),
        "process_creations": process_creations,
        "process_creation_count": len(process_creations),
        "rules": EVENT_RULES.copy(),
        "message": "Windows event classification completed.",
    }
