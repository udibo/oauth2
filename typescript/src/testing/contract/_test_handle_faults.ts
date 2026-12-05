import { runAuthRequestStorageContractTests } from "./auth-request-storage.ts";
import { handleBackedStorage } from "./_test_handle_auth_request_storage.ts";

runAuthRequestStorageContractTests({
  describeName: "a durable store whose take reads, yields, then deletes",
  ...handleBackedStorage({ takeReadsThenDeletes: true }),
});

runAuthRequestStorageContractTests({
  describeName: "a durable store that keeps writes in each handle",
  ...handleBackedStorage({ buffersWritesPerHandle: true }),
});

runAuthRequestStorageContractTests({
  describeName: "a durable store that hides a taken record only from its taker",
  ...handleBackedStorage({ hidesTakenRowFromTakerOnly: true }),
});
