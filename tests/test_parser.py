from pydantic import BaseModel, ConfigDict
import re

log_line = 'Dec 21 03:14:07 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.45 port 52814 ssh2'
log_line2 = 'Dec 21 03:20:11 web01 sshd[2240]: Failed password for sean from 198.51.100.7 port 40112 ssh2'
log_line3 = 'Dec 21 03:15:02 web01 CRON[2301]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)'
log_line4 = 'Dec 21 03:22:40 web01 sshd[2251]: Failed password for deploy-bot from 198.51.100.7 port 40990 ssh2'

class User(BaseModel):
    ip: str
    name: str


def parser(x):
    ip = re.search(r'from (\d+\.\d+\.\d+\.\d+)', x)
    if ip is None:
        return None
    else:
        ip = ip.group(1)
        username = re.search(r' for (invalid user )?(\w+\S+\w)', x).group(2)
        user = User(ip=ip, name=username) 
        return user


def test_parse():
    event = parser(log_line)
    assert event.ip == '203.0.113.45' 
    assert event.name == 'admin'
    

def test_parse2():
    event2 = parser(log_line2)
    assert event2.ip == '198.51.100.7'
    assert event2.name == 'sean'

def test_parse3():
    event3 = parser(log_line3)
    assert event3 is None

def test_parse4():
    event4 = parser(log_line4)
    assert event4.name == 'deploy-bot'