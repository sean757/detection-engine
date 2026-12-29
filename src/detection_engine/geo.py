def geolocation(reader, event):
    location = reader.get(event.ip)
    if location is None:
        return None
    else:
        return location['country']['iso_code']