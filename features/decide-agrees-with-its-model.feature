# Provenance: @decided 2026-12-22 (paraphrased): after the budget ledger of the
# gateway, the decision whether an agent may act is the next thing to be checked
# against a reference model. The scenarios are @claude's wording.
#
# Each scenario names the test that holds it. scripts/scenarios-bind-to-tests.sh
# checks that binding in both directions.

Feature: Every decision agrees with a second reading of the rules

  Scenario: The service and the model give the same answer to random questions
    Given a model of the decision rules written apart from the service
    And random policies, requests, signals and approvals drawn so that rules collide
    When both are asked the same question
    Then they name the same verdict, the same rule and the same policy
    And every rule was the one that decided at least fifty times
    # -> internal/pdp:TestDecideAgreesWithItsModel

  Scenario: The order policies are written in, and another org's policies, change nothing
    Given the same policies in another order, with a policy of an org nobody asks in
    When the same question is asked
    Then the answer is the same
    # -> internal/pdp:TestDecideAgreesWithItsModel

  Scenario: A new policy field cannot be left out of the comparison unnoticed
    Given a policy, a signal rule or a request that gains a field
    When the model has not learned it
    Then the test fails and names the field
    # -> internal/pdp:TestTheModelReadsEveryField

  Scenario: Being dear does not get a call past a missing risk signal
    Given a rule that holds a tool call whose risk signal never arrived, and a cost threshold
    And an approval of the cost that names no call
    When the call costs more than the threshold
    Then it is held for a person, as the same call is when it costs less
    And an approval of that very call lets it through
    # -> internal/pdp:TestACostApprovalDoesNotLiftAHoldOnAnAbsentSignal
    # -> internal/pdp:TestAnyRuleHoldingOnAbsenceBindsTheToken

  Scenario: The record of such a hold can be replayed, and its approval works once
    Given a dear tool call held because its risk signal never arrived
    When the record is replayed
    Then the hold is reproduced
    And the approval a person gives for that hold opens the call once
    # -> internal/api:TestADearCallWithNoSignalIsHeldUntilThatCallIsApproved

  Scenario: A cost limit that is not a number stops the load with a sentence
    Given a policy file that writes a cost limit as .nan or .inf
    When it is loaded
    Then it is refused, and the refusal names the policy and the field
    # -> internal/policy:TestACostLimitThatIsNotANumberIsRefusedAtLoad
