import json

from detection_engine.parser import parse_line
from detection_engine.rules import Alert, check_rule, find_alerts, load_rule, load_rules

log_line = 'Dec 21 03:14:07 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.45 port 52814 ssh2'
log_line2 = 'Dec 21 03:14:07 web01 sshd[2211]: Failed password for invalid user sean from 203.0.113.45 port 52814 ssh2'
log_line3 = 'Dec 21 03:14:41 web01 sshd[2219]: Accepted password for admin from 203.0.113.45 port 52977 ssh2'
log_line4 = 'Dec 21 03:14:07 web01 sshd[2211]: Failed password for invalid user sean from 198.51.100.7 port 52814 ssh2'

def test_find_alerts():
    events = [parse_line(log_line, '2026'), parse_line(log_line4, '2026')]
    rules = [load_rule('rules/admin_login.yml'), load_rule('rules/known_bad_ip.yml')]
    alerts = find_alerts(events, rules)
    assert len(alerts) == 2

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

def test_rules5():
    event = parse_line(log_line3, '2026')
    alert = Alert(event=event, title='Login after repeated failures', level='critical')
    json_alert = alert.model_dump_json()
    dict_alert = json.loads(json_alert)
    assert dict_alert['title'] == 'Login after repeated failures'
    assert dict_alert['level'] == 'critical'

def test_find_alerts_folder():
    rules = load_rules('rules')
    rules_titles = []
    for rule in rules:
        rules_titles.append(rule['title'])
    assert 'Attempted admin login' in rules_titles
    assert 'Flagged IP address' in rules_titles