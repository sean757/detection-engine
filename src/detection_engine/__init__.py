import argparse
from datetime import datetime

from detection_engine.report import get_report


def main() -> None:
    parser = argparse.ArgumentParser(
        prog='SSH Detection Engine',
        description='Filters SSH logs for suspicious actions'
    )

    parser.add_argument('report', help='display comprehensive report')
    parser.add_argument('-y', '--year', help='set year', default=f'{datetime.now().year}')
    parser.add_argument('-f', '--full', help='enable full logs', default=False, action='store_true')
    args = parser.parse_args()
    
    with open(args.report, 'r') as f:
        count, skipped = get_report(args.year, f)

    for i in count:
        print(f'{i.timestamp}: {i.ip}, Account: {i.name}, Login: {i.login}')
    if args.full is True:
        for i in skipped:
            print(f'{i}')

    print(f'Total logged events: {len(count)} \nTotal skipped events: {len(skipped)}')
