import argparse
from datetime import datetime, timedelta

import maxminddb

from detection_engine.country import LocationDetector
from detection_engine.detector import Detection
from detection_engine.geo import geolocation
from detection_engine.report import get_report
from detection_engine.rules import Alert, find_alerts, load_rules


def main() -> None:
    rules = load_rules('rules')
    detector = Detection(4, 3, timedelta(seconds=60))
    account_detector = Detection(4, 3, timedelta(seconds=60), 'name')
    locdetector = LocationDetector()
    parser = argparse.ArgumentParser(
        prog='SSH Detection Engine',
        description='Filters SSH logs for suspicious actions'
    )

    parser.add_argument('report', help='display comprehensive report')
    parser.add_argument('-y', '--year', help='set year', default=f'{datetime.now().year}')
    parser.add_argument('-f', '--full', help='enable full logs', default=False, action='store_true')
    parser.add_argument('-j', '--json', help='enable json logs', default=False, action='store_true')
    args = parser.parse_args()
    with maxminddb.open_database('data/dbip-country-lite-2026-12.mmdb') as reader, open(args.report, 'r') as f:
        count, skipped = get_report(args.year, f)
        alerts = find_alerts(count, rules)

        for event in count:
            check = detector.check(event)
            check_success = detector.check_success(event)
            account_check = account_detector.check(event)
            account_check_success = account_detector.check_success(event)
            location = geolocation(reader, event)
            check_lo = locdetector.check_loc(event, location)

            if check == True:
                alert = Alert(event=event, title='Repeated failed logins', level='high')
                alerts.append(alert)
            if check_success == True:
                alert = Alert(event=event, title='Login after repeated failures', level='critical')
                alerts.append(alert)
            if check_lo == True:
                alert = Alert(event=event, title='Login from a new country', level='low', country=location)
                alerts.append(alert)
            if account_check == True:
                alert = Alert(event=event, title='Repeated failed logins on one account', level='high')
                alerts.append(alert)
            if account_check_success == True:
                alert = Alert(event=event, title='Login after repeated failures on one account', level='critical')
                alerts.append(alert)

            
    if args.json is True:
        for alert in alerts:
            print(alert.model_dump_json())
    else:
        if alerts:
            print('Alerts: ') 
        for alert in alerts:
            if alert.country:
                print(f'Title: {alert.title} \n\t- Level: {alert.level} \n\t- User: {alert.event.name} \n\t- IP: {alert.event.ip} \n\t- Time: {alert.event.timestamp} \n\t- Country: {alert.country}')
            else:
                print(f'Title: {alert.title} \n\t- Level: {alert.level} \n\t- User: {alert.event.name} \n\t- IP: {alert.event.ip} \n\t- Time: {alert.event.timestamp}')
        
        if args.full is True:
            for event in skipped:
                print(f'{event}')
        print(f'Total logged events: {len(count)} \nTotal skipped events: {len(skipped)} \nTotal alerts: {len(alerts)}')