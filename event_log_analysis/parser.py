
import xml.etree.ElementTree as ET
from pathlib import Path

from Evtx.Evtx import Evtx


WINDOWS_EVENT_NAMESPACE = {
    "event": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def get_event_data(root):
    """Extract named EventData fields from an XML event."""
    event_data = {}

    for item in root.findall(
        ".//event:EventData/event:Data",
        WINDOWS_EVENT_NAMESPACE
    ):
        name = item.attrib.get("Name", "Unnamed")
        event_data[name] = item.text or ""

    # Also collect UserData when present.
    user_data = root.find(
        ".//event:UserData",
        WINDOWS_EVENT_NAMESPACE
    )

    if user_data is not None:
        for element in user_data.iter():
            if element is not user_data:
                event_data[element.tag.split("}")[-1]] = (
                    element.text or ""
                )

    return event_data


def parse_event_xml(xml_record):
    """Convert one Windows event XML record into a dictionary."""
    root = ET.fromstring(xml_record)

    system = root.find("event:System", WINDOWS_EVENT_NAMESPACE)

    if system is None:
        raise ValueError("Event XML does not contain a System section.")

    provider = system.find(
        "event:Provider",
        WINDOWS_EVENT_NAMESPACE
    )

    event_id = system.find(
        "event:EventID",
        WINDOWS_EVENT_NAMESPACE
    )

    timestamp = system.find(
        "event:TimeCreated",
        WINDOWS_EVENT_NAMESPACE
    )

    computer = system.find(
        "event:Computer",
        WINDOWS_EVENT_NAMESPACE
    )

    record_id = system.find(
        "event:EventRecordID",
        WINDOWS_EVENT_NAMESPACE
    )

    security = system.find(
        "event:Security",
        WINDOWS_EVENT_NAMESPACE
    )

    return {
        "event_id": (
            int(event_id.text)
            if event_id is not None and event_id.text
            else None
        ),
        "timestamp": (
            timestamp.attrib.get("SystemTime")
            if timestamp is not None
            else None
        ),
        "provider": (
            provider.attrib.get("Name")
            if provider is not None
            else None
        ),
        "provider_guid": (
            provider.attrib.get("Guid")
            if provider is not None
            else None
        ),
        "computer": (
            computer.text
            if computer is not None
            else None
        ),
        "record_id": (
            int(record_id.text)
            if record_id is not None and record_id.text
            else None
        ),
        "user_id": (
            security.attrib.get("UserID")
            if security is not None
            else None
        ),
        "event_data": get_event_data(root),
        "raw_xml": xml_record,
    }


def parse_evtx_file(file_path, max_events=100000):
    """
    Parse a Windows EVTX file.

    Returns extracted records and parsing statistics.
    """
    path = Path(file_path).resolve()

    if not path.is_file():
        return {
            "success": False,
            "status": "ERROR",
            "message": "EVTX evidence file does not exist.",
            "events": [],
            "total_events": 0,
        }

    if path.suffix.lower() != ".evtx":
        return {
            "success": False,
            "status": "REJECTED",
            "message": "Only .evtx files are supported.",
            "events": [],
            "total_events": 0,
        }

    if path.stat().st_size == 0:
        return {
            "success": False,
            "status": "ERROR",
            "message": "EVTX evidence file is empty.",
            "events": [],
            "total_events": 0,
        }

    if not isinstance(max_events, int) or max_events <= 0:
        return {
            "success": False,
            "status": "ERROR",
            "message": "max_events must be a positive integer.",
            "events": [],
            "total_events": 0,
        }

    events = []
    skipped_events = 0

    try:
        with Evtx(str(path)) as log:
            for record in log.records():
                if len(events) >= max_events:
                    break

                try:
                    xml_record = record.xml()
                    event = parse_event_xml(xml_record)
                    events.append(event)
                except (ET.ParseError, ValueError, TypeError):
                    skipped_events += 1

        return {
            "success": True,
            "status": "COMPLETED",
            "filename": path.name,
            "events": events,
            "total_events": len(events),
            "skipped_events": skipped_events,
            "max_events": max_events,
            "truncated": len(events) >= max_events,
            "message": "EVTX parsing completed.",
        }

    except Exception as error:
        return {
            "success": False,
            "status": "FAILED",
            "message": str(error),
            "filename": path.name,
            "events": events,
            "total_events": len(events),
            "skipped_events": skipped_events,
        }
