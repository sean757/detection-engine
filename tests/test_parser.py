from datetime import datetime

from detection_engine.parser import parse_line

log_line = 'Dec 21 03:14:07 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.45 port 52814 ssh2'
log_line2 = 'Dec 21 03:20:11 web01 sshd[2240]: Failed password for sean from 198.51.100.7 port 40112 ssh2'
log_line3 = 'Dec 21 03:15:02 web01 CRON[2301]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)'
log_line4 = 'Dec 21 03:22:40 web01 sshd[2251]: Failed password for deploy-bot from 198.51.100.7 port 40990 ssh2'
log_line5 = 'Dec 21 03:22:40 web01 sshd[2251]: Failed password for pi from 198.51.100.7 port 40990 ssh2'
log_line6 = 'Dec 21 03:25:16 web01 sshd[2260]: Invalid user pi from 198.51.100.7 port 41200'
log_line7 = 'Dec 21 03:22:40 web01 sshd[2251]: Failed password for backup$ from 198.51.100.7 port 40990 ssh2'
log_line8 = 'Dec 21 03:14:41 web01 sshd[2219]: Accepted password for sean from 203.0.113.45 port 52977 ssh2'
log_line9 = 'Dec 21 03:14:41 web01 sshd[2219]: Accepted publickey for sean from 203.0.113.45 port 52977 ssh2'
log_line0 = 'Dec 21 03:14:41 web01 sshd[2219]: Failed password for sean from 203.0.113.45 port 52977 ssh2'
log_line11 = 'Dec 21 03:26:02 web01 sshd[2263]: error: maximum authentication attempts exceeded for root from 198.51.100.7 port 41310 ssh2 [preauth]'

def test_parse():
    event = parse_line(log_line, '2026')
    assert event.ip == '203.0.113.45' 
    assert event.name == 'admin'
    

def test_parse2():
    event2 = parse_line(log_line2, '2026')
    assert event2.ip == '198.51.100.7'
    assert event2.name == 'sean'

def test_parse3():
    event3 = parse_line(log_line3, '2026')
    assert event3 is None

def test_parse4():
    event4 = parse_line(log_line4, '2026')
    assert event4.name == 'deploy-bot'

def test_parse5():
    event5 = parse_line(log_line5, '2026')
    assert event5.name == 'pi'

def test_parse6():
    event6 = parse_line(log_line6, '2026')
    assert event6 is None

def test_parse7():
    event7 = parse_line(log_line7, '2026')
    assert event7.name == 'backup$'

def test_parse8():
    event8 = parse_line(log_line8, '2026')
    assert event8.login == True   

def test_parse9():
    event9 = parse_line(log_line9, '2026')
    assert event9.login == True

def test_parse0():
    event0 = parse_line(log_line0, '2026')
    assert event0.timestamp == datetime.strptime('2026 Dec 21 03:14:41', "%Y %b %d %H:%M:%S")
    assert event0.login == False

def test_parse11():
    event = parse_line(log_line11, '2026')
    assert event is None