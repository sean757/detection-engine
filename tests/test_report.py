from detection_engine.report import get_report

log_lines = [
    'Dec 21 03:14:07 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.45 port 52814 ssh2',
    'Dec 21 03:15:02 web01 CRON[2301]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)',
    'Dec 21 03:14:41 web01 sshd[2219]: Accepted password for sean from 203.0.113.45 port 52977 ssh2'
]

def test_report():
    count, skipped = get_report('2026', log_lines)
    assert len(count) == 2
    assert skipped == 1