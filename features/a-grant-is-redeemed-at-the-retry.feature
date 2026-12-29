# Provenance: @decided 2026-12-29 (paraphrased): after a person grants a held tool
# call, the agent repeats the call and it goes through, once, with nobody carrying a
# token; only for a call whose arguments could be read in full, and for no longer than
# the approval itself lives. @claude 2026-12-29: the cases below are this repository's
# own reading of that; each names the test that holds it.
Feature: A granted call goes through when the agent repeats it

  Scenario: The agent repeats the call a person granted
    Given a tool call was held and a person granted it
    When the agent sends the same call again with no token
    Then it is allowed once, the answer names the approval, and the next repeat is a new hold
    # -> internal/api:TestARetryOfTheGrantedCallPassesOnceWithNoTokenPresented
    # -> internal/api:TestARetryUnderAKeyryxSignedApprovalPassesOnce

  Scenario: Ten repeats before anybody answers are one question
    Given a tool call is waiting for a person
    When the agent repeats it ten times
    Then the queue shows one approval
    # -> internal/api:TestTenRepeatsBeforeTheDecisionAreOneQueueRow

  Scenario: Anything but that call is held
    Given a granted call is waiting for its repeat
    When a call with other arguments, or of another agent, run, principal or org arrives
    Then it is held for a person of its own and says nothing of the waiting grant
    # -> internal/api:TestAnyOtherCallIsHeldAndLearnsNothingOfTheGrant
    # -> internal/api:TestTheSameCallInAnotherOrgIsNotOpened
    # -> internal/approval:TestTheGrantKeyTellsEveryPartApart

  Scenario: The same call after things got worse
    Given a granted call is waiting for its repeat
    When it is repeated under a signal that is new, gone, turned or in another tenth of probability, held by another rule, for a new domain or model, or by an agent known less well
    Then it is held for a person of its own, and the grant stays for what it was given for
    # -> internal/api:TestAGrantIsNotAppliedWhenTheCircumstancesGotWorse
    # -> internal/api:TestACleanVerdictThatIsGoneAsksAgain
    # -> internal/api:TestAPolicyEditedAfterTheGrantAsksAgainOnlyWhenItHoldsTheCallDifferently
    # -> internal/approval:TestAGrantCoversTheSameAndTheBetterAndNothingElse

  Scenario: The same call after nothing got worse
    Given a granted call is waiting for its repeat
    When only counters, answer ids or a probability inside its tenth moved, or things got better
    Then the grant is applied
    # -> internal/api:TestAGrantIsAppliedWhenNothingGotWorse

  Scenario: Things got worse before anybody answered
    Given a tool call is waiting for a person
    When it is repeated in other circumstances
    Then a second approval says the present ones, and one call never waits in more than eight
    # -> internal/api:TestARepeatInWorseCircumstancesBeforeTheDecisionIsItsOwnRow
    # -> internal/api:TestOneCallWaitsInABoundedNumberOfRowsWhateverChangesAboutIt

  Scenario: What a person approved cannot be read back
    Given a granted call whose row lacks part of what it was held under
    When the agent repeats it
    Then it is held again
    # -> internal/api:TestARowThatCannotBeComparedIsNotApplied

  Scenario: A call nobody could read in full keeps nothing
    Given a hold with no tool call, or of a call whose arguments were truncated
    When a person grants it
    Then only the token opens it, and the hold had said so
    # -> internal/api:TestAHoldWithNoCallOrATruncatedOneIsAnsweredWithTheToken
    # -> internal/approval:TestOnlyAWholeDigestedCallIsKept

  Scenario: Many at once, on one wardryx or on two
    Given a granted call is waiting for its repeat
    When it is repeated many times at once, and its token is presented by hand too
    Then exactly one is allowed
    # -> internal/api:TestParallelRetriesAreOneAllow
    # -> internal/api:TestATokenPresentedByHandAndARetryShareOneUse
    # -> internal/store:TestPgAGrantedCallRepeatedAgainstTwoInstancesIsAllowedOnce

  Scenario: The grant runs out with its token
    Given a granted call nobody repeated in time
    When the agent repeats it
    Then it is held again
    # -> internal/api:TestAnExpiredGrantIsNotApplied
    # -> internal/approval:TestAKeptGrantExpiresWithItsToken

  Scenario: A grant that does not cover the request stays for the one it covers
    Given several grants of one call at different costs
    When the call is repeated at a cost only one of them covers
    Then that one opens it, however many are in front of it
    # -> internal/api:TestAGrantThatFitsIsFoundBehindOnesThatDoNot
    # -> internal/api:TestAKeptGrantThatDoesNotFitLeavesTheHoldAsItWas

  Scenario: An admin takes a grant back
    Given a granted call is waiting for its repeat
    When an admin of its org cancels the grant
    Then the repeat is held and the token opens nothing either
    # -> internal/api:TestACancelledGrantOpensNothingAndItsTokenIsSpent
    # -> internal/api:TestACancelAndARetryAtOnceHaveOneWinner
    # -> internal/api:TestACancellationWhoseRowCouldNotBeWrittenIsCompletedByTheNextOne
    # -> internal/api:TestOnlyAnAdminOfTheOrgCancelsAGrant

  Scenario: The operator keeps the token in hand
    Given delivery by token, or reusable tokens
    When a held call is granted
    Then nothing is kept and the token is presented as before
    # -> internal/api:TestNothingIsKeptWithSingleUseOffOrDeliveryByToken

  Scenario: The kept token is shown nowhere
    Given a grant that was applied, one cancelled and one the store could not settle
    When every answer, event and log line is read
    Then none of them holds the token
    # -> internal/api:TestTheKeptTokenIsInNoAnswerEventOrLog

  Scenario: A replay reads the past the same way
    Given a held call, its grant applied at the repeat, and a later hold
    When the record is replayed
    Then nothing diverges, and the allow reads as decided by an approval
    # -> internal/api:TestReplayOfAnAppliedGrantIsNotADivergence
