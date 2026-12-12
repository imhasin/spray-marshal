from spray_marshal.policy import parse_pass_pol, plan_domain_spray

SAMPLE = """
SMB  10.0.0.1  445  DC01  [+] Dumping password info for domain: CORP
SMB  10.0.0.1  445  DC01  Minimum password length: 7
SMB  10.0.0.1  445  DC01  Account Lockout Threshold: 5
SMB  10.0.0.1  445  DC01  Reset Account Lockout Counter: 30 minutes
SMB  10.0.0.1  445  DC01  Locked Account Duration: 30 minutes
"""

NO_LOCKOUT = """
SMB  10.0.0.1  445  DC01  Account Lockout Threshold: None
"""


def test_parse_threshold_and_window():
    pol = parse_pass_pol(SAMPLE)
    assert pol.lockout_threshold == 5
    assert pol.observation_window_min == 30
    assert pol.min_pwd_length == 7
    assert pol.parsed_ok


def test_parse_none_is_disabled():
    pol = parse_pass_pol(NO_LOCKOUT)
    assert pol.lockout_threshold == 0
    assert pol.lockout_disabled


def test_plan_fail_closed_when_unknown():
    plan = plan_domain_spray(None)
    assert plan.fail_closed
    assert plan.attempts_per_window == 1
    assert plan.inter_round_wait >= 60


def test_plan_respects_threshold_and_margin():
    pol = parse_pass_pol(SAMPLE)
    plan = plan_domain_spray(pol, user_margin=2)
    # threshold 5 - margin 2 = 3, bounded by hard cap 3
    assert plan.attempts_per_window == 3
    assert plan.inter_round_wait == 30 * 60 + 60
    assert not plan.fail_closed


def test_plan_disabled_sprays_freely():
    pol = parse_pass_pol(NO_LOCKOUT)
    plan = plan_domain_spray(pol)
    assert plan.attempts_per_window > 100
    assert plan.inter_round_wait == 0.0


def test_plan_assume_no_lockout():
    plan = plan_domain_spray(None, assume_no_lockout=True)
    assert plan.attempts_per_window > 100
    assert not plan.fail_closed


def test_margin_never_below_one():
    pol = parse_pass_pol("Account Lockout Threshold: 1\n")
    plan = plan_domain_spray(pol, user_margin=5)
    assert plan.attempts_per_window == 1
