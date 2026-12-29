import argparse
from datetime import datetime, timedelta

import maxminddb

from detection_engine.country import LocationDetector
from detection_engine.detector import Detection
from detection_engine.geo import geolocation
from detection_engine.report import get_report
from detection_engine.rules import find_alerts, load_rule


def main() -> None:
    rules = [load_rule('rules/admin_login.yml'), load_rule('rules/known_bad_ip.yml')]
    detector = Detection(4, 3, timedelta(seconds=60))
    locdetector = LocationDetector()
    parser = argparse.ArgumentParser(
        prog='SSH Detection Engine',
        description='Filters SSH logs for suspicious actions'
    )

    parser.add_argument('report', help='display comprehensive report')
    parser.add_argument('-y', '--year', help='set year', default=f'{datetime.now().year}')
    parser.add_argument('-f', '--full', help='enable full logs', default=False, action='store_true')
    args = parser.parse_args()
    with maxminddb.open_database('data/dbip-country-lite-2026-12.mmdb') as reader, open(args.report, 'r') as f:
        count, skipped = get_report(args.year, f)
        alerts = find_alerts(count, rules)
        repeated = []
        break_ins = []
        new_logins = []
        for i in count:
            check = detector.check(i)
            check_success = detector.check_success(i)
            location = geolocation(reader, i)
            check_lo = locdetector.check_loc(i, location)

            if check == True:
                repeated.append(i)
            if check_success == True:
                break_ins.append(i)
            if check_lo == True:
                new_logins.append((i, location))


    if alerts:
        print('Alerts: ')
    for i in alerts:
        print(f'Title: {i.rule['title']} \n\t- Level: {i.rule['level']} \n\t- User: {i.event.name} \n\t- IP: {i.event.ip} \n\t- Time: {i.event.timestamp}')

    if repeated:
        print('Repeated failed logins: ')
    for n in repeated:
        print(f'Title: Repeated failed logins \n\t- User: {n.name} \n\t- IP: {n.ip} \n\t- Time: {n.timestamp}')

    if break_ins:
        print('Successful break-ins: ')
    for x in break_ins:
        print(f'Title: Break-ins \n\t- User: {x.name} \n\t- IP: {x.ip} \n\t- Time: {x.timestamp}')

    if new_logins:
        print('New logins: ')
    for c, z in new_logins:
        print(f'Title: New log-ins \n\t- User: {c.name} \n\t- Location: {z} \n\t- Time: {c.timestamp}')
    
    #for i in count:
    #    print(f'{i.timestamp}: {i.ip}, Account: {i.name}, Login: {i.login}')
    if args.full is True:
        for i in skipped:
            print(f'{i}')

    print(f'Total logged events: {len(count)} \nTotal skipped events: {len(skipped)} \nTotal alerts: {len(alerts)} \nTotal repeated failed logins: {len(repeated)} \nTotal break-ins: {len(break_ins)} \nTotal new log-ins: {len(new_logins)}')
