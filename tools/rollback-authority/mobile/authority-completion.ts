import nacl from 'tweetnacl';
import { fromByteArray, toByteArray } from 'base64-js';
import * as Crypto from 'expo-crypto';

export type Completion = Readonly<{ audience: string; scope: string; transactionId: string; generation: number }>;
export type Envelope = Readonly<{ payload: string; signature: string }>;
export type Exchange = (response: unknown, challenge: string) => Promise<{ request: Envelope; reply: Envelope }>;
function exact(value: any, keys: string) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).sort().join(',') !== keys.split(',').sort().join(',')) throw Error('Invalid confirmation');
}
function bytes(value: string, length: number) {
  if (typeof value !== 'string') throw Error('Invalid encoding');
  const result = toByteArray(value);
  if (result.length !== length || fromByteArray(result) !== value) throw Error('Invalid encoding');
  return result;
}
export async function verifyCompletion(result: { request: Envelope; reply: Envelope }, expected: Completion, publicKey: string, challenge: string) {
  if (!/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(expected.audience) || !/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(expected.scope) ||
      !Number.isSafeInteger(expected.generation) || expected.generation < 0 || expected.generation >= Number.MAX_SAFE_INTEGER || !/^[a-f0-9]{64}$/.test(challenge)) throw Error('Invalid expected confirmation');
  exact(result, 'request,reply'); exact(result.request, 'payload,signature'); exact(result.reply, 'payload,signature');
  for (const item of [result.request, result.reply]) if (typeof item.payload !== 'string' || item.payload.length > 12000) throw Error('Invalid confirmation');
  if (!nacl.sign.detached.verify(new TextEncoder().encode(result.reply.payload), bytes(result.reply.signature, 64), bytes(publicKey, 32))) throw Error('Unverified service');
  const request = JSON.parse(result.request.payload), reply = JSON.parse(result.reply.payload);
  exact(request, 'type,audience,clientId,action,args,issuedAt,nonce'); exact(request.args, 'scope,transactionId,challenge');
  exact(reply, 'type,requestHash,issuedAt,state'); exact(reply.state, 'scope,phase,generation,revision,transactionId');
  const hash = await Crypto.digest(Crypto.CryptoDigestAlgorithm.SHA256, new TextEncoder().encode(result.request.payload));
  const requestHash = Array.from(new Uint8Array(hash), value => value.toString(16).padStart(2, '0')).join('');
  if (request.type !== 'keyless-anchor-request-test-v1' || request.action !== 'receipt' || request.audience !== expected.audience ||
      request.args.scope !== expected.scope || request.args.transactionId !== expected.transactionId || request.args.challenge !== challenge ||
      reply.type !== 'keyless-anchor-response-test-v1' || reply.requestHash !== requestHash ||
      !Number.isSafeInteger(reply.issuedAt) || Math.abs(Date.now() - reply.issuedAt) > 30000 ||
      reply.state.scope !== expected.scope || reply.state.phase !== 'active' || reply.state.transactionId !== expected.transactionId ||
      reply.state.generation !== expected.generation + 1 || !/^[a-f0-9]{64}$/.test(reply.state.revision)) throw Error('Unrelated or incomplete confirmation');
}
export async function submitConfirmed(response: unknown, expected: Completion, publicKey: string, exchange: Exchange) {
  const challenge = Array.from(Crypto.getRandomBytes(32), value => value.toString(16).padStart(2, '0')).join('');
  const result = await exchange(response, challenge);
  await verifyCompletion(result, expected, publicKey, challenge);
}
