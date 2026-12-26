/** 대량 할당 방어: 허용한 필드의 스칼라 값만 꺼낸다. 나머지(isAdmin 등)는 버린다. */
export function pickFields(body, allowed) {
  const out = {};
  for (const k of allowed) {
    if (body === null || typeof body !== 'object' || !Object.hasOwn(body, k)) continue;
    if (body[k] !== null && typeof body[k] === 'object') throw new TypeError(`${k}: 단일 값이어야 합니다`);
    out[k] = body[k];
  }
  return out;
}
