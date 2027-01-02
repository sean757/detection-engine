from pathlib import Path

import yaml
from pydantic import BaseModel

from detection_engine.parser import User


class Alert(BaseModel):
    title: str
    level: str
    event: User
    country: str | None = None

def load_rule(file_path):
    with open(file_path, 'r') as file:
        rule = yaml.safe_load(file)
        return rule

def load_rules(folder):
    rules = []
    for file in Path(folder).glob('*.yml'):
        rule = load_rule(file)
        rules.append(rule)
    return rules

def check_rule(rule, event):
    for k, v in rule['detection']['selection'].items():
            actual = getattr(event, k)
            if isinstance(v, list):
                if actual not in v:
                    return False
            else:
                if v != actual:
                    return False
    return True

def find_alerts(events, rules):
    alerts = []
    for event in events:
        for rule in rules:
            if check_rule(rule, event):
                alert = Alert(title=rule['title'], level=rule['level'], event=event) 
                alerts.append(alert)

    return alerts
