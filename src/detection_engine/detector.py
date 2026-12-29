from datetime import timedelta


class Detection:
    failures: dict[str, list]
    limit: int
    timeframe: timedelta

    def __init__(self, limit, timeframe):
        self.failures = {}
        self.limit = limit
        self.timeframe = timeframe

    def check(self, event):
        if event.login == True:
            return False
        else:
            if event.ip not in self.failures:
                self.failures[event.ip] = [event.timestamp]
                return False
            else:
                self.failures[event.ip].append(event.timestamp)
                return len(self.failures[event.ip]) == self.limit