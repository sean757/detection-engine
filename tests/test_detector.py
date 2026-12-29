from datetime import timedelta

from detection_engine.detector import Detection
from detection_engine.parser import parse_line

log_line = 'Dec 22 01:10:03 web01 sshd[4001]: Failed password for admin from 198.51.100.23 port 40110 ssh2'
log_line2 = 'Dec 23 01:10:13 web01 sshd[4001]: Failed password for admin from 198.51.100.23 port 40110 ssh2'
log_line3 = 'Dec 24 01:10:23 web01 sshd[4001]: Failed password for admin from 198.51.100.23 port 40110 ssh2'
log_line4 = 'Dec 25 01:10:33 web01 sshd[4001]: Failed password for admin from 198.51.100.23 port 40110 ssh2'
log_line5 = 'Dec 22 01:10:03 web01 sshd[4001]: Failed password for admin from 198.51.100.23 port 40110 ssh2'
log_line6 = 'Dec 22 01:10:13 web01 sshd[4001]: Failed password for admin from 198.51.100.23 port 40110 ssh2'
log_line7 = 'Dec 22 01:10:23 web01 sshd[4001]: Failed password for admin from 198.51.100.23 port 40110 ssh2'
log_line8 = 'Dec 22 01:10:33 web01 sshd[4001]: Failed password for admin from 198.51.100.23 port 40110 ssh2'
log_line9 = 'Dec 22 01:10:37 web01 sshd[4001]: Failed password for admin from 198.51.100.23 port 40110 ssh2'
log_line0 = 'Dec 23 01:10:37 web01 sshd[4001]: Accepted password for admin from 198.51.100.23 port 40110 ssh2'
log_line11 = 'Dec 22 01:10:37 web01 sshd[4001]: Accepted password for admin from 198.51.100.23 port 40110 ssh2'


def test_quick_failures_flag():
    Detector = Detection(4, 3, timedelta(seconds=60))
    event = parse_line(log_line5, '2026')
    assert Detector.check(event) == False
    event = parse_line(log_line6, '2026')
    assert Detector.check(event) == False
    event = parse_line(log_line7, '2026')
    assert Detector.check(event) == False
    event = parse_line(log_line8, '2026')
    assert Detector.check(event) == True
    event = parse_line(log_line9, '2026')
    assert Detector.check(event) == True

def test_old_failures_then_success_do_not_flag():
    Detector = Detection(4, 3, timedelta(seconds=60))
    event = parse_line(log_line5, '2026')
    assert Detector.check(event) == False
    event = parse_line(log_line6, '2026')
    assert Detector.check(event) == False
    event = parse_line(log_line7, '2026')
    assert Detector.check(event) == False
    event = parse_line(log_line0, '2026')
    assert Detector.check_success(event) == False

def test_quick_failures_then_success_flags():
    Detector = Detection(4, 3, timedelta(seconds=60))
    event = parse_line(log_line5, '2026')
    assert Detector.check(event) == False
    event = parse_line(log_line6, '2026')
    assert Detector.check(event) == False
    event = parse_line(log_line7, '2026')
    assert Detector.check(event) == False
    event = parse_line(log_line11, '2026')
    assert Detector.check_success(event) == True


def test_slow_failures_do_not_flag():
    Detector1 = Detection(4, 3, timedelta(seconds=60))
    event = parse_line(log_line, '2026')
    assert Detector1.check(event) == False
    event = parse_line(log_line2, '2026')
    assert Detector1.check(event) == False
    event = parse_line(log_line3, '2026')
    assert Detector1.check(event) == False
    event = parse_line(log_line4, '2026')
    assert Detector1.check(event) == False