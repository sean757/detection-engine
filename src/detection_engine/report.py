from detection_engine.parser import parser

def get_report(year: str, file):
    events = []
    skipped = 0
    with open(file, 'r') as file:
        for i in file:
            event = parser(i, year)
            if event is None:
                skipped += 1
            else:
                events.append(event)

    return events, skipped