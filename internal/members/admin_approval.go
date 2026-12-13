package members

// adminApproval is the pilot's approval route for the plain HQ account
// plan on macOS. The Homebrew prefix owner, who is the account
// agent-machine runs as and the one that pairs HQ with "daemon pair",
// approves by running "sudo managed-machine members apply <plan-id>
// --admin" from their own session. The sudo is the approval: no file is
// written, the plan is still rebuilt against the host and must match the
// saved digest, and the receipt still allows one apply.
//
// It is refused once an owner-presence pin exists, for any plan that
// carries a service, upgrade, harness or Soul purpose, and for any caller
// other than the prefix owner. Those keep their owner-proof routes.
func adminApproval(deps Deps, saved Saved, platform, owner, daemonDir, daemonAccount string) (Approval, string) {
	if why := adminPlanShape(saved, platform); why != "" {
		return Approval{}, why
	}
	if owner != daemonAccount {
		return Approval{}, "--admin must be run with sudo by " + daemonAccount + ", the account agent-machine runs as"
	}
	if deps.OwnerPinned == nil {
		return Approval{}, "--admin cannot check for an owner-presence pin"
	}
	pinned, err := deps.OwnerPinned(daemonDir)
	if err != nil {
		return Approval{}, "--admin cannot read the owner pairing record: " + err.Error()
	}
	if pinned {
		return Approval{}, "this Machine has an owner-presence pin; use first-hq instead of --admin"
	}
	return Approval{PlanID: saved.PlanID, PlanDigest: saved.PlanDigest}, ""
}

// adminPlanShape refuses every plan but the plain macOS HQ account plan:
// the standard account and directory, no credential accounts, and no
// service, upgrade, harness, Soul or qualification purpose. The apply
// command checks it before any of those plans' own reconcile paths run.
func adminPlanShape(saved Saved, platform string) string {
	if platform != PlatformDarwin {
		return "--admin is for macOS; approve this plan in the local web UI's Approvals tab"
	}
	if saved.UpgradeFrom != nil || saved.HQService != nil || saved.HarnessLaunch != nil || saved.Plan.Purpose != "" ||
		len(saved.SoulRunnerAccounts) != 0 || len(saved.SoulBridgeAccounts) != 0 || saved.SoulProtectedLaunch != nil ||
		saved.SoulCooperativeLaunch != nil || saved.SoulProtectedRetire != nil || saved.QualificationRun != nil || len(saved.Plan.Members) != 0 {
		return "--admin approves only the plain HQ account plan, with no credential accounts; this plan needs its owner approval route"
	}
	if saved.Plan.HQAccount != DarwinHQAccount || saved.Plan.Dir != DarwinDir {
		return "--admin approves only the plain " + DarwinHQAccount + " account plan; this plan needs its owner approval route"
	}
	return ""
}
