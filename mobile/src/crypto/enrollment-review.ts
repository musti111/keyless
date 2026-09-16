import { reviewPinnedEnrollmentRequest } from './enrollment-authority';

// One explicit review session. Cancellation invalidates pending pin reads and
// biometric approval; the resulting proof is never an enrollment success receipt.
export function createEnrollmentReview() {
  let closed=false, started=false;
  let approval: Awaited<ReturnType<typeof reviewPinnedEnrollmentRequest>> | undefined;
  return {
    async open(encoded: string) {
      if (closed || started) throw Error('Start a new setup review');
      started=true;
      const verified=await reviewPinnedEnrollmentRequest(encoded);
      if (closed) { verified.cancel(); throw Error('Setup cancelled'); }
      approval=verified;
      return verified.request;
    },
    async approve(transactionId: string) {
      if (closed || !approval || approval.request.transactionId!==transactionId) throw Error('KEYLESS_SETUP:REVIEW');
      const proof=await approval.approve();
      if (closed) throw Error('Setup cancelled');
      return JSON.stringify({type:'keyless-enrollment-phone-response-v1',transactionId,
        candidate:proof.candidate,phoneSignature:proof.phoneSignature});
    },
    cancel() { closed=true; approval?.cancel(); },
  };
}
