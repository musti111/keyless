// Format recognition only; pinned signature verification remains mandatory.
export function isEnrollmentQr(data: string): boolean {
  if (typeof data !== 'string' || data.length>4096) return false;
  try {
    const value=JSON.parse(data);
    return value?.type==='keyless-enrollment-request-v1' && typeof value.signature==='string' &&
      !!value.context && typeof value.context==='object';
  } catch { return false; }
}
