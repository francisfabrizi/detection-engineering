import argparse
import shlex
import xml.etree.ElementTree as ET

from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path


WINDOW_SECONDS = 300
MIN_CATEGORIES = 3
WINDOW_TYPE = "Sliding"

NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def classify_event(image, command_line):
    image = image.lower()
    command_line = command_line.strip()

    if image.endswith("\\whoami.exe"):
        return "System Owner/User Discovery"

    if image.endswith("\\ipconfig.exe"):
        return "System Network Configuration Discovery"

    if image.endswith("\\systeminfo.exe"):
        return "System Information Discovery"

    if image.endswith(("\\net.exe", "\\net1.exe")):
        try:
            tokens = shlex.split(command_line, posix=False)
        except ValueError:
            tokens = command_line.split()

        if tokens:
            executable = tokens[0].strip('"').lower()
            executable = executable.replace("/", "\\")

            if executable.endswith(("net.exe", "net1.exe", "net", "net1")):
                args = tokens[1:]
            else:
                args = tokens

            subcommand = args[0].lower() if args else ""

            if subcommand == "user":
                return "Account Discovery"

            if subcommand in ("group", "localgroup"):
                return "Permission Groups Discovery"

    if image.endswith("\\nltest.exe"):
        if any(arg in command_line.lower() for arg in [
            "/domain_trusts",
            "/trusted_domains",
            "/dclist",
            "/dsgetdc:"
        ]):
            return "Domain Trust Discovery"

    return None


def load_events(xml_file):
    tree = ET.parse(xml_file)
    root = tree.getroot()

    events = []

    for event in root.findall("e:Event", NS):
        data = {}

        for item in event.findall(".//e:EventData/e:Data", NS):
            name = item.attrib.get("Name")

            if name:
                data[name] = item.text or ""

        image = data.get("NewProcessName", "")
        command_line = data.get("CommandLine", "")
        parent_image = data.get("ParentProcessName", "")

        category = classify_event(image, command_line)

        if not category:
            continue

        timestamp = event.find("e:System/e:TimeCreated", NS)
        computer = event.find("e:System/e:Computer", NS)

        if timestamp is None or computer is None:
            continue

        event_time = datetime.fromisoformat(
            timestamp.attrib["SystemTime"].replace("Z", "+00:00")
        )

        events.append({
            "time": event_time,
            "hostname": computer.text or "Unknown",
            "user": data.get("SubjectUserName", "Unknown"),
            "category": category,
            "image": image,
            "command": command_line,
            "parent": parent_image,
            "pid": data.get("NewProcessId", ""),
            "parent_pid": data.get("ProcessId", "")
        })

    return sorted(events, key=lambda x: x["time"])


def deduplicate_events(events):
    net_processes = {}

    for event in events:
        if event["image"].lower().endswith("\\net.exe"):
            key = (
                event["hostname"],
                event["pid"].lower()
            )
            net_processes[key] = event

    unique_events = []
    seen = set()

    for event in events:
        image = event["image"].lower()

        if image.endswith("\\net1.exe"):
            parent_key = (
                event["hostname"],
                event["parent_pid"].lower()
            )

            parent_event = net_processes.get(parent_key)

            if parent_event:
                time_difference = abs(
                    (event["time"] - parent_event["time"]).total_seconds()
                )

                if time_difference <= 1:
                    continue

        key = (
            event["hostname"],
            event["user"],
            event["time"],
            event["image"].lower(),
            event["command"].lower()
        )

        if key not in seen:
            seen.add(key)
            unique_events.append(event)

    return unique_events


def correlate_events(unique_events):
    grouped = defaultdict(list)

    for event in unique_events:
        key = (event["hostname"], event["user"])
        grouped[key].append(event)

    alerts = []

    for (hostname, username), user_events in grouped.items():
        for start_index, start_event in enumerate(user_events):
            window_end = start_event["time"] + timedelta(
                seconds=WINDOW_SECONDS
            )

            window_events = [
                event for event in user_events[start_index:]
                if event["time"] <= window_end
            ]

            categories = {
                event["category"] for event in window_events
            }

            if len(categories) >= MIN_CATEGORIES:
                alerts.append({
                    "hostname": hostname,
                    "user": username,
                    "start": start_event["time"],
                    "end": window_events[-1]["time"],
                    "categories": categories,
                    "events": window_events
                })

    consolidated = []

    for alert in alerts:
        if not consolidated:
            consolidated.append(alert)
            continue

        previous = consolidated[-1]

        if (
            alert["hostname"] == previous["hostname"]
            and alert["user"] == previous["user"]
            and alert["start"] <= previous["end"]
        ):
            previous["end"] = max(previous["end"], alert["end"])
            previous["categories"].update(alert["categories"])

            existing = {
                (event["time"], event["image"], event["command"])
                for event in previous["events"]
            }

            for event in alert["events"]:
                key = (event["time"], event["image"], event["command"])

                if key not in existing:
                    previous["events"].append(event)
                    existing.add(key)
        else:
            consolidated.append(alert)

    return consolidated


def print_results(events, unique_events, alerts):
    print("=" * 65)
    print("WINDOWS RECONNAISSANCE BEHAVIOURAL DETECTION V2")
    print("=" * 65)

    print(f"Window type: {WINDOW_TYPE}")
    print(f"Window duration: {WINDOW_SECONDS} seconds")
    print(f"Minimum categories: >= {MIN_CATEGORIES}")
    print(f"Raw reconnaissance events: {len(events)}")
    print(f"Unique reconnaissance actions: {len(unique_events)}")
    print(f"Correlation alerts: {len(alerts)}")

    for number, alert in enumerate(alerts, 1):
        print("\n" + "=" * 65)
        print(f"ALERT {number}")
        print(f"Hostname: {alert['hostname']}")
        print(f"Username: {alert['user']}")
        print(f"Start: {alert['start']}")
        print(f"End: {alert['end']}")
        print(f"Window: {WINDOW_SECONDS} seconds (sliding)")
        print(f"Threshold: >= {MIN_CATEGORIES} categories")
        print(f"Distinct categories: {len(alert['categories'])}")

        for category in sorted(alert["categories"]):
            print(f"  - {category}")

        print("\nAssociated process activity:")

        for event in sorted(alert["events"], key=lambda x: x["time"]):
            print("-" * 55)
            print(f"Time: {event['time']}")
            print(f"Image: {event['image']}")
            print(f"CommandLine: {event['command']}")
            print(f"Parent: {event['parent']}")
            print(f"Process ID: {event['pid']}")
            print(f"Parent Process ID: {event['parent_pid']}")


def main():
    parser = argparse.ArgumentParser(
        description="Windows reconnaissance behavioural correlation"
    )

    parser.add_argument(
        "xml_file",
        nargs="?",
        default="/home/kali/Windows-Recon-4688.xml",
        help="Path to exported Windows 4688 XML data"
    )

    args = parser.parse_args()

    events = load_events(args.xml_file)
    unique_events = deduplicate_events(events)
    alerts = correlate_events(unique_events)

    print_results(events, unique_events, alerts)


if __name__ == "__main__":
    main()
