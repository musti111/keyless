import { reviewAuthorityRecoverySetup } from './recovery-setup-authority';
import { reviewAuthorityRecoveryReplacement } from './recovery-replacement-authority';
import { reviewAuthorityAdditionalPhone } from './additional-phone-request-authority';
import { ExpectedAuthority } from './authority-envelope';

export type Operation = 'setup' | 'recovery' | 'add-phone';
export async function prepareReview(operation: Operation, encoded: string, expected: ExpectedAuthority) {
  const review = operation === 'setup' ? await reviewAuthorityRecoverySetup(encoded, expected)
    : operation === 'recovery' ? await reviewAuthorityRecoveryReplacement(encoded, expected)
    : await reviewAuthorityAdditionalPhone(encoded, expected);
  const fields = [
    { label: 'Website', value: review.context.origin },
    { label: 'Application', value: review.context.appId },
    { label: 'Computer', value: review.context.desktopDeviceId },
  ];
  let title = 'Set up recovery?', explanation = 'Allow a saved recovery code to help you recover access if you lose your phone.';
  if ('oldCredentialId' in review.context) {
    title = 'Replace your lost phone?';
    explanation = 'This phone will replace the lost phone. The old phone and its recovery code will stop working after the computer completes recovery.';
    fields.push({ label: 'Phone being replaced', value: review.context.oldCredentialId });
  }
  if ('role' in review) {
    title = review.role === 'existing-phone' ? 'Allow another phone?' : 'Add this phone?';
    explanation = 'The additional phone will be able to sign in. Your existing phones will stay trusted.';
    fields.push({ label: 'Additional phone', value: review.candidate.credentialId },
      { label: 'Compare this fingerprint with the new phone', value: review.fingerprint.match(/.{1,8}/g)!.join(' ') });
  }
  return { title, explanation, fields, expiresAt: review.context.expiresAt,
    completion: Object.freeze({ ...review.authorityScope, transactionId: review.context.transactionId }),
    approve: () => review.approve(), cancel: () => review.cancel() };
}
