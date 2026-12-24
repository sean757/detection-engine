from detection_engine.report import get_report


def test_report():
    with open(r'tests/sample_auth.log', 'r') as f:
        count, skipped = get_report('2026', f)
    assert len(count) == 8
    assert len(skipped) == 3