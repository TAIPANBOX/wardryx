# Provenance: @decided 2026-12-25 (paraphrased): one approval is used once, and
# its use is recorded against the approval, not against how its token happens to
# be written. @claude 2026-12-25: the cases below are this repository's own
# reading of that; each names the test that holds it.
Feature: One approval is one use

  Scenario: Every spelling of one token is the same use
    Given a person granted one hold under Keyryx signing
    When the token is presented as issued and written every other way
    Then exactly one presentation is allowed
    # -> internal/api:TestEverySpellingOfAnApprovalTokenRedeemsOnce
    # -> internal/approval:TestAV3TokenInAnyOtherSpellingIsRefused

  Scenario: Two approvals of the same action are two uses
    Given a person granted two holds for the same call
    When each token is presented twice
    Then each is allowed once
    # -> internal/api:TestTwoApprovalsOfTheSameActionEachRedeemOnce

  Scenario: A used approval stays used after a restart
    Given an approval was used on a server with a shared store
    When a new server on that store is shown the token again
    Then it holds
    # -> internal/api:TestARedeemedApprovalStaysSpentAfterARestart

  Scenario: A token used before the upgrade stays used
    Given a redemption recorded under the token string
    When that token is presented again, in either signature form
    Then it holds
    # -> internal/api:TestATokenRedeemedBeforeTheUpgradeStaysSpent

  Scenario: Two presentations at once
    Given one granted token
    When it is presented many times at once
    Then exactly one is allowed, on one process and across connections to one database
    # -> internal/api:TestConcurrentPresentationsOfOneApprovalAllowExactlyOnce
    # -> internal/store:TestPgOneApprovalRedeemsOnceAcrossConnections

  Scenario: The signature wardryx hands out is the low form
    Given a signing service that answers with either signature form
    When a grant is made
    Then the token carries the low-S form, and both forms still verify
    # -> internal/approval:TestAGrantedTokenCarriesTheLowSSignature
