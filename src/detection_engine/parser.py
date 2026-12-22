from pydantic import BaseModel, ConfigDict
import re

class User(BaseModel):
    ip: str
    name: str
    login: bool


def parser(x):
    ip = re.search(r'from (\d+\.\d+\.\d+\.\d+)', x)
    username = re.search(r' for (invalid user )?(\S+)', x)
    login = True if re.search(r'Accepted (password|publickey) for (\S+)',x) else False
    if ip is None:
        return None
    elif username is None:
        return None
    else:
        ip = ip.group(1)
        username = username.group(2)
        user = User(ip=ip, name=username, login=login) 
        return user