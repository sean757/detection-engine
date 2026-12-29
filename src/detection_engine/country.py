class LocationDetector:
    locations: dict[str, set]

    def __init__(self):
        self.locations = {}

    def check_loc(self, event, location):
        if event.login == False:
            return False
        if event.name in self.locations:
            check = location not in self.locations[event.name]
            self.locations[event.name].add(location)
            return check
        else:
            self.locations[event.name] = {location}
            return True