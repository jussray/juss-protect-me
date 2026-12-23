// Protect Me receipt UI gate: a "protected" claim renders only when the
// shared contract allows AND a persisted signed receipt is presented.
// No receipt, no claim. Enrollment state is never changed here.
import { evaluate } from "./future-you-me.mjs";
export function protectedClaim(ctx, receipt) {
  const decision = evaluate(ctx);
  const persisted = receipt && typeof receipt === "object" &&
    typeof receipt.receiptId === "string" && receipt.receiptId.trim() &&
    typeof receipt.signature === "string" && receipt.signature.trim() &&
    receipt.tenantId === ctx?.tenantId && receipt.decision === "allow";
  if (!decision.allowed || !persisted) return { claim: false, reason: decision.allowed ? "RECEIPT_REQUIRED" : decision.reason };
  return { claim: true, reason: "RECEIPT_VERIFIED_PRESENT", receiptId: receipt.receiptId };
}
