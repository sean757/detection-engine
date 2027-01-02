from datetime import timedelta


class Detection:
    failures: dict[str, list]
    limit: int
    timeframe: timedelta
    group_by: str

    def __init__(self, limit, lower_limit, timeframe, group_by='ip'):
        self.failures = {}
        self.limit = limit
        self.lower_limit = lower_limit
        self.timeframe = timeframe
        self.group_by = group_by

    def check(self, event):
        ip_key = getattr(event, self.group_by)
        if event.login == True:
            return False
        else:
            if ip_key not in self.failures:
                self.failures[ip_key] = [event.timestamp]
                return False
            else:
                self.failures[ip_key].append(event.timestamp)
                recent = []
                for time in self.failures[ip_key]:
                    if  event.timestamp - time < self.timeframe:
                        recent.append(time)
                self.failures[ip_key] = recent

                return len(self.failures[ip_key]) >= self.limit

    def check_success(self, event):
        ip_key = getattr(event, self.group_by)
        if event.login == False:
            return False
        else:
            if ip_key not in self.failures:
                return False
            else: 
                recent = []
                for time in self.failures[ip_key]:
                    if  event.timestamp - time < self.timeframe:
                        recent.append(time)

                return len(recent) >= self.lower_limit