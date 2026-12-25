import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { addClient, addUser, memoryServices } from "./_test_memory_services.ts";
import { UnlockedRotateTokenService } from "./_test_locking_token_service.ts";
import { runTokenRotationContractTests } from "./token-rotation.ts";

const SERIAL_FAMILY_ID = /^fam_[0-9]+$/;
let serial = 0;

runTokenRotationContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a store with fam_<n> family ids whose rotate takes no family lock",
  makeServices: (barriers) => {
    const { userService, clientService } = memoryServices();
    const tokenService = new UnlockedRotateTokenService(barriers, {
      familyIdFormat: SERIAL_FAMILY_ID,
    });
    return { userService, clientService, tokenService };
  },
  addUser,
  addClient,
  makeFamilyId: () => `fam_${++serial}`,
});
