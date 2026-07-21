use super::*;

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn exact_interactive_decisions_are_bounded() {
    assert_eq!(
        parse_interactive_decision(" 发布 "),
        Some(TrustedDecisionAction::Publish)
    );
    assert_eq!(parse_interactive_decision("请发布"), None);
    assert_eq!(parse_interactive_decision("publish"), None);
}

#[test]
fn parses_one_fully_bound_plan_command() {
    let command = format!(
        "python3 /repo/scripts/trusted-cross-host-plan.py execute --proposal-id proposal-7 --plan-id plan-7 --plan-digest {DIGEST} --action publish --summary '发布当前配对版本'"
    );
    assert_eq!(
        TrustedPlanBinding::from_command(&command),
        Some(TrustedPlanBinding {
            proposal_id: "proposal-7".to_string(),
            plan_id: "plan-7".to_string(),
            plan_digest: DIGEST.to_string(),
            action: TrustedDecisionAction::Publish,
            summary: "发布当前配对版本".to_string(),
        })
    );
}

#[test]
fn accepts_one_shell_wrapper_without_widening_the_contract() {
    let payload = format!(
        "trusted-cross-host-plan execute --proposal-id proposal-8 --plan-id plan-8 --plan-digest {DIGEST} --action merge --summary '合并当前唯一 PR'"
    );
    let command = shlex::try_join(["/bin/zsh", "-lc", &payload]).expect("valid shell wrapper");
    let binding = TrustedPlanBinding::from_command(&command).expect("trusted plan binding");
    assert_eq!(binding.action, TrustedDecisionAction::Merge);
}

#[test]
fn rejects_missing_duplicate_or_unbounded_bindings() {
    let missing = "trusted-cross-host-plan execute --proposal-id proposal-9 --plan-id plan-9 --action publish --summary x";
    assert_eq!(TrustedPlanBinding::from_command(missing), None);

    let duplicate = format!(
        "trusted-cross-host-plan execute --proposal-id proposal-9 --plan-id a --plan-id b --plan-digest {DIGEST} --action publish --summary x"
    );
    assert_eq!(TrustedPlanBinding::from_command(&duplicate), None);

    let arbitrary = format!(
        "python3 other.py execute --proposal-id proposal-9 --plan-id a --plan-digest {DIGEST} --action publish --summary x"
    );
    assert_eq!(TrustedPlanBinding::from_command(&arbitrary), None);

    let prefixed = format!(
        "echo unsafe && trusted-cross-host-plan execute --proposal-id proposal-9 --plan-id a --plan-digest {DIGEST} --action publish --summary x"
    );
    assert_eq!(TrustedPlanBinding::from_command(&prefixed), None);
}
