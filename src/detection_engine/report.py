from detection_engine.parser import parse_line


def get_report(year: str, logs: list):
    events = []
    skipped = []
    for i in logs:
        event = parse_line(i, year)
        if event is None:
            skipped.append(i)
        else:
            events.append(event)

    return events, skipped