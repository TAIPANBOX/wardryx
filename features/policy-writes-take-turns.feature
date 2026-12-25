# Provenance: @decided 2026-12-25 (paraphrased): policy writes take turns, so a
# write that was answered 200 is in force. @claude 2026-12-25: the cases below
# are this repository's own reading of that.
Feature: Policy writes through the API take turns

  Scenario: Parallel PUTs all stay in force
    Given several policies are written at the same time
    When every write has answered 200
    Then every one of them decides
    # -> internal/api:TestParallelPolicyPutsAllStayInForce

  Scenario: Parallel PUTs and DELETEs leave the engine on the stored set
    Given some policies are deleted while others are written
    When every request has answered
    Then the deleted ones no longer decide and the written ones do
    # -> internal/api:TestParallelPolicyPutsAndDeletesLeaveTheEngineOnTheStoredSet

  Scenario: A write that cannot get its turn is refused
    Given one policy write is stuck
    When another waits past the store timeout
    Then it answers 503 and changes nothing
    # -> internal/api:TestAPolicyWriteWaitingPastTheStoreTimeoutAnswers503

  Scenario: Waiting does not eat the store's time
    Given a write that waited for another to finish
    When it reaches the store
    Then it is given the whole store timeout
    # -> internal/api:TestAPolicyWriteThatWaitedGetsTheFullStoreDeadline

  Scenario: A write its client gave up on is not blamed on another writer
    Given one policy write is stuck
    When a waiting request is cancelled
    Then the 503 says the request ended while it waited
    # -> internal/api:TestAPolicyWriteCancelledWhileWaitingSaysSo
