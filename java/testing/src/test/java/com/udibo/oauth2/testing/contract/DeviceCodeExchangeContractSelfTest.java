package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.testing.contract.MemoryDeviceCodeExchangeContractTest.App;
import com.udibo.oauth2.testing.contract.MemoryDeviceCodeExchangeContractTest.Person;
import org.junit.jupiter.api.Test;

/** The suite fails exchanges that refuse or never claim, so a passing run means something. */
class DeviceCodeExchangeContractSelfTest {
  private static final class Broken extends LockedDeviceCodeExchangeContractTest {
    private final CodeExchangeOutcome<App, Person> answer;

    Broken(CodeExchangeOutcome<App, Person> answer) {
      this.answer = answer;
    }

    @Override
    CodeExchangeOutcome<App, Person> broken() {
      return answer;
    }
  }

  @Test
  void failsAStoreThatRefusesEveryExchange() {
    Broken suite =
        new Broken(
            new CodeExchangeOutcome.Refused<>(
                OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, "no")));
    assertThrows(AssertionError.class, suite::claimsByBothCodesAndSaves);
  }

  @Test
  void failsAStoreThatNeverClaims() {
    Broken suite = new Broken(new CodeExchangeOutcome.Claimed<>());
    assertThrows(AssertionError.class, suite::claimsByBothCodesAndSaves);
    assertThrows(AssertionError.class, suite::oneRedemptionAcrossHandles);
  }
}
