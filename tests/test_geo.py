from detection_engine.geo import geolocation
from detection_engine.parser import parse_line

database = {
    '8.8.8.8': {'country': {'iso_code': 'US'}}
}

log_line0 = 'Dec 23 01:10:37 web01 sshd[4001]: Accepted password for admin from 1.2.3.4 port 40110 ssh2'
log_line1 = 'Dec 23 01:10:37 web01 sshd[4001]: Accepted password for admin from 8.8.8.8 port 40110 ssh2'

def test_known_ip():
    event0 = parse_line(log_line0, '2026')
    assert geolocation(database, event0) is None

def test_unknownip():
    event1 = parse_line(log_line1, '2026')
    assert geolocation(database, event1) == 'US'