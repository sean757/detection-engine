from datetime import timedelta

from detection_engine.detector import Detection
from detection_engine.parser import parse_line

log_line = 'Dec 22 01:10:03 web01 sshd[4001]: Failed password for invalid user admin from 198.51.100.23 port 40110 ssh2'
log_line2 = 'Dec 22 01:10:13 web01 sshd[4001]: Failed password for invalid user admin from 198.51.100.23 port 40110 ssh2'
log_line3 = 'Dec 22 01:10:23 web01 sshd[4001]: Failed password for invalid user admin from 198.51.100.23 port 40110 ssh2'
log_line4 = 'Dec 22 01:10:33 web01 sshd[4001]: Failed password for invalid user admin from 198.51.100.23 port 40110 ssh2'

Detector = Detection(4, timedelta(seconds=60))

def test_detection():
    event = parse_line(log_line, '2026')
    assert Detector.check(event) == False
    
def test_detection2():
    event = parse_line(log_line2, '2026')
    assert Detector.check(event) == False

def test_detection3():
    event = parse_line(log_line3, '2026')
    assert Detector.check(event) == False

def test_detection4():
    event = parse_line(log_line4, '2026')
    assert Detector.check(event) == True