import yaml

def load_rule(file_path):
    with open(file_path, 'r') as file:
        rule = yaml.safe_load(file)
        return rule

def check_rule(rule, event):
    rule_path = rule['detection']['selection']
    if event.name in rule_path['name'] and event.login == rule_path['login']:
        return True
    else:
        return False