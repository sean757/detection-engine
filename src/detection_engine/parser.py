from pydantic import BaseModel, ConfigDict
import re
from datetime import datetime

class User(BaseModel):
    ip: str
    name: str
    login: bool
    timestamp: datetime


def parse_line(x, year):
    ip = re.search(r'from (\d+\.\d+\.\d+\.\d+)', x)
    username = re.search(r' for (invalid user )?(\S+)', x)
    timestamp = re.search(r'(^\w+\s+\w+\s+\S+\d+:\d+:\d+)', x)
    if ip is None:
        return None
    elif username is None:
        return None
    elif timestamp is None:
        return None
    else:
        ip = ip.group(1)
        username = username.group(2)
        timestamp = timestamp.group(1)
        if re.search(r'Accepted (password|publickey) for (\S+)',x):
            login = True
        elif re.search(r'Failed (password|publickey) for (\S+)',x):
            login = False
        else:
            return None

        time_string = f'{year} {timestamp}'
        time = datetime.strptime(time_string, "%Y %b %d %H:%M:%S")
        user = User(ip=ip, name=username, login=login, timestamp=time) 

        return user