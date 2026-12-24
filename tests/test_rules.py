from detection_engine.parser import parse_line
from detection_engine.rules import check_rule, load_rule

log_line = 'Dec 21 03:14:07 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.45 port 52814 ssh2'
log_line2 = 'Dec 21 03:14:07 web01 sshd[2211]: Failed password for invalid user sean from 203.0.113.45 port 52814 ssh2'
log_line3 = 'Dec 21 03:14:41 web01 sshd[2219]: Accepted password for admin from 203.0.113.45 port 52977 ssh2'

def test_rules1():
    event = parse_line(log_line, '2026')
    rule = load_rule('rules/admin_login.yml')
    assert check_rule(rule, event) == True

def test_rules2():
    event = parse_line(log_line2, '2026')
    rule = load_rule('rules/admin_login.yml')
    assert check_rule(rule, event) == False

def test_rules3():
    event = parse_line(log_line3, '2026')
    rule = load_rule('rules/admin_login.yml')
    assert check_rule(rule, event) == False

def test_rules4():
    event = parse_line(log_line3, '2026')
    rule = load_rule('rules/known_bad_ip.yml')
    assert check_rule(rule, event) == True
