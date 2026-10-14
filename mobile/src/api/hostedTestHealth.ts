// Public reachability only. No identity, bearer token or trust storage is used.
export const HOSTED_TEST_HEALTH_URL = 'https://keyless-authority-test.onrender.com/healthz';

export async function checkHostedTestHealth(signal: AbortSignal): Promise<void> {
  const response = await fetch(HOSTED_TEST_HEALTH_URL, {
    method: 'GET', credentials: 'omit', redirect: 'error',
    headers: { Accept: 'application/json' }, signal,
  });
  if (signal.aborted) throw new Error('Cancelled');
  if (response.status !== 200 || response.url !== HOSTED_TEST_HEALTH_URL ||
      response.headers.get('content-type')?.split(';')[0].trim() !== 'application/json') {
    throw new Error('Unexpected test service response');
  }
  const declared = response.headers.get('content-length');
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > 1024)) throw new Error('Response too large');
  const text = await response.text();
  if (signal.aborted) throw new Error('Cancelled');
  if (text.length > 1024) throw new Error('Response too large');
  const data = JSON.parse(text);
  if (!data || Array.isArray(data) || Object.keys(data).join(',') !== 'status' || data.status !== 'up') {
    throw new Error('Test service is not ready');
  }
}
