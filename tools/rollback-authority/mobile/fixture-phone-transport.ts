import { Exchange } from './authority-completion';

// Configuration comes from the isolated test harness, never from a scanned URL.
// 127.0.0.1 on a physical iPhone is the iPhone itself; this is not LAN integration.
export function fixturePhoneTransport(config: Readonly<{ url: string; token: string }>): Exchange {
  const url = new URL(config.url), token = config.token;
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.pathname !== '/phone-response' ||
      url.username || url.password || url.search || url.hash || !/^[a-f0-9]{64}$/.test(token)) throw Error('Isolated relay required');
  const address = url.href;
  return async (response, challenge) => {
    if (!/^[a-f0-9]{64}$/.test(challenge)) throw Error('Invalid challenge');
    const body = JSON.stringify({ response, challenge });
    if (new TextEncoder().encode(body).length > 16384) throw Error('Approval too large');
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const reply = await fetch(address, { method: 'POST', redirect: 'error', credentials: 'omit',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }, body, signal: controller.signal });
      if (!reply.ok || reply.url !== address || reply.headers.get('content-type')?.split(';')[0] !== 'application/json') throw Error('Relay refused approval');
      const text = await reply.text();
      if (text.length > 32768) throw Error('Confirmation too large');
      return JSON.parse(text); // submitConfirmed independently verifies the service signature.
    } finally { clearTimeout(timer); }
  };
}
