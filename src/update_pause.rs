//! Pure renewal decisions. No Windows calls, tasks, registry writes or wall clock.
//! The adapter supplies local calendar days, plus the exact expiry check in UTC.
pub type Day = i32;
pub const LEAD_DAYS: Day = 7;
pub const WINDOW_DAYS: Day = 35;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    Paused {
        feature_end: Day,
        quality_end: Day,
        expired: bool,
    },
    Resumed,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    Off,
    ManagedExternally,
    // Normal fallback when this Windows build has no tested renewal mechanism.
    UserActionOnly,
    // Requires unrevoked local consent and a tested adapter for this exact build.
    ApprovedAndTested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Off,
    RespectExternalPolicy,
    CancelAfterResume,
    Expired,
    NeedsReview,
    CheckOn(Day),
    OpenSettings {
        suggested_end: Day,
    },
    ProposeRenewal {
        expected_end: Day,
        requested_end: Day,
    },
}

pub fn decide(
    today: Day,
    permission: Permission,
    observed: Observation,
    last_confirmed_end: Day,
    unresolved_attempt: bool,
) -> Decision {
    use Decision::*;
    match permission {
        Permission::Off => return Off,
        Permission::ManagedExternally => return RespectExternalPolicy,
        _ => {}
    }
    let end = match observed {
        Observation::Resumed => return CancelAfterResume,
        Observation::Unknown => return NeedsReview,
        Observation::Paused { expired: true, .. } => return Expired,
        Observation::Paused {
            feature_end,
            quality_end,
            ..
        } => {
            if feature_end != quality_end {
                return NeedsReview;
            }
            feature_end
        }
    };
    if end < today {
        return Expired;
    }
    // A changed date might be the user's own edit. Never silently override it.
    if end != last_confirmed_end || unresolved_attempt {
        return NeedsReview;
    }
    let Some(check) = end.checked_sub(LEAD_DAYS) else {
        return NeedsReview;
    };
    if today < check {
        return CheckOn(check);
    }
    let Some(target) = today.checked_add(WINDOW_DAYS) else {
        return NeedsReview;
    };
    match permission {
        Permission::ApprovedAndTested => ProposeRenewal {
            expected_end: end,
            requested_end: target,
        },
        _ => OpenSettings {
            suggested_end: target,
        },
    }
}

/// Re-read BOTH effective deadlines. Never accept just the requested setting.
pub fn verified(plan: Decision, actual: Observation) -> bool {
    match (plan, actual) {
        (
            Decision::ProposeRenewal {
                expected_end,
                requested_end,
            },
            Observation::Paused {
                feature_end,
                quality_end,
                expired: false,
            },
        ) => {
            requested_end > expected_end
                && feature_end == requested_end
                && quality_end == requested_end
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision::*, Permission::ApprovedAndTested, *};
    // In this fixture day 0 is 2027-01-01, day 19 is Jan 20, day 47 is Feb 17.
    fn paused(end: Day) -> Observation {
        Observation::Paused {
            feature_end: end,
            quality_end: end,
            expired: false,
        }
    }
    fn run(today: Day, obs: Observation) -> Decision {
        decide(today, ApprovedAndTested, obs, 19, false)
    }
    #[test]
    fn wait_without_busy_polling() {
        assert_eq!(run(-14, paused(19)), CheckOn(12));
        assert_eq!(run(11, paused(19)), CheckOn(12));
    }
    #[test]
    fn deadline_is_based_on_today() {
        assert_eq!(
            run(12, paused(19)),
            ProposeRenewal {
                expected_end: 19,
                requested_end: 47
            }
        );
        assert_eq!(
            run(17, paused(19)),
            ProposeRenewal {
                expected_end: 19,
                requested_end: 52
            }
        );
        assert_eq!(
            decide(12, ApprovedAndTested, paused(47), 47, false),
            CheckOn(40)
        );
    }
    #[test]
    fn untested_home_build() {
        assert_eq!(
            decide(12, Permission::UserActionOnly, paused(19), 19, false),
            OpenSettings { suggested_end: 47 }
        );
    }
    #[test]
    fn external_resume_cancels_future_actions() {
        assert_eq!(run(12, Observation::Resumed), CancelAfterResume);
        assert_eq!(run(12, paused(18)), NeedsReview);
    }
    #[test]
    fn missing_or_partial_state() {
        assert_eq!(run(12, Observation::Unknown), NeedsReview);
        assert_eq!(
            run(
                12,
                Observation::Paused {
                    feature_end: 19,
                    quality_end: 16,
                    expired: false
                }
            ),
            NeedsReview
        );
    }
    #[test]
    fn no_replay_after_failure_or_interruption() {
        assert_eq!(
            decide(13, ApprovedAndTested, paused(19), 19, true),
            NeedsReview
        );
    }
    #[test]
    fn cannot_renew_expired_pause() {
        assert_eq!(run(20, paused(19)), Expired);
        assert_eq!(
            run(
                19,
                Observation::Paused {
                    feature_end: 19,
                    quality_end: 19,
                    expired: true
                }
            ),
            Expired
        );
    }
    #[test]
    fn revoked_or_managed() {
        assert_eq!(decide(12, Permission::Off, paused(19), 19, false), Off);
        assert_eq!(
            decide(12, Permission::ManagedExternally, paused(19), 19, false),
            RespectExternalPolicy
        );
    }
    #[test]
    fn verify_both_deadlines() {
        let plan = run(12, paused(19));
        assert!(verified(plan, paused(47)));
        assert!(!verified(plan, paused(19)));
        assert!(!verified(plan, Observation::Unknown));
        assert!(!verified(
            plan,
            Observation::Paused {
                feature_end: 47,
                quality_end: 19,
                expired: false
            }
        ));
    }
}
