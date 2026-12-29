from detection_engine.country import LocationDetector
from detection_engine.parser import parse_line

log_line0 = 'Dec 23 01:10:37 web01 sshd[4001]: Accepted password for admin from 1.2.3.4 port 40110 ssh2'
log_line1 = 'Dec 28 03:10:00 web01 sshd[6003]: Failed password for sean from 8.8.8.8 port 50003 ssh2'
log_line2 = 'Dec 28 03:10:20 web01 sshd[6004]: Accepted password for sean from 8.8.8.8 port 50004 ssh2'

def test_new_country_flags_once():
    checker = LocationDetector()
    event = parse_line(log_line0, '2026')
    assert checker.check_loc(event, 'GB') == True
    assert checker.check_loc(event, 'GB') == False
    assert checker.check_loc(event, 'BR') == True
    assert checker.check_loc(event, 'BR') == False
    assert checker.check_loc(event, None) == True

def test_false_then_true():
    checker = LocationDetector()
    event1 = parse_line(log_line1, '2026')
    event2 = parse_line(log_line2, '2026')
    assert checker.check_loc(event1, 'US') == False
    assert checker.check_loc(event1, 'US') == False
    assert checker.check_loc(event2, 'US') == True
    assert checker.check_loc(event2, 'US') == False
    assert checker.check_loc(event1, None) == False