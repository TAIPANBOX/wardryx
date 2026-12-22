# Provenance: @decided 2026-12-22 (paraphrased): the two gaps the reference model
# of the decision left written down are closed. The scenarios are @claude's wording.
#
# Each scenario names the test that holds it. scripts/scenarios-bind-to-tests.sh
# checks that binding in both directions.

Feature: A rule reaches every agent its target covers, and a rule that names nothing is refused

  Scenario: A rule on every agent reaches an id with a line break in it
    Given a deny_tool, a ceiling, an allow-list or any other restriction on every agent
    When a request arrives under an agent id with a line break in it
    Then the restriction applies as it does to any other id
    # -> internal/pdp:TestEveryPolicyReachesAnAgentIDWithALineBreak
    # -> internal/api:TestARuleOnEveryAgentReachesAnIDWithALineBreakOverTheWire
    # -> internal/pdp:TestDecideAgreesWithItsModel

  Scenario: Reaching further never opens anything
    Given a floor on every agent and a grant to a trust domain
    When a tool call arrives under an id of that domain with a line break in it
    Then it is held: such an id is granted nothing
    # -> internal/pdp:TestNoGrantReachesAnAgentIDWithALineBreak
    # -> internal/pdp:TestAnAgentIDWithALineBreakDoesNotEscapeTheFloor

  Scenario: A list of blanks is refused where a policy is written
    Given a deny_tool or an allow_domains that holds only blank entries
    When it is loaded from a file or written through the API
    Then it is refused, and the refusal names the policy, the field and what to write
    # -> internal/policy:TestAListThatNamesNothingIsRefusedAtLoad
    # -> internal/api:TestAPolicyWriteWithAListThatNamesNothingIsRefused

  Scenario: A list of blanks an earlier version stored locks nothing
    Given a stored policy whose deny_tool holds only a blank entry
    When the service starts and other policies are written and removed
    Then it starts, says which policy it is and what its list does, and every write works
    # -> internal/policy:TestAStoredListThatNamesNothingStillCompiles
    # -> internal/api:TestAStoredListThatNamesNothingLocksNothing
    # -> cmd/wardryx:TestTheStartNamesAStoredListThatNamesNothing
