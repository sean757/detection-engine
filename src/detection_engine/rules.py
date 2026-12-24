import yaml


def load_rule(file_path):
    with open(file_path, 'r') as file:
        rule = yaml.safe_load(file)
        return rule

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