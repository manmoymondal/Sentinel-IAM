import { randomBytes } from 'node:crypto';
/**
 * Atomic sliding-window rate limit.
 * KEYS[1] = sorted-set key
 * ARGV[1] = now (ms), ARGV[2] = window (ms), ARGV[3] = limit, ARGV[4] = unique member
 * Returns { allowed (1/0), count, retryAfterMs }.
 */
const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retry = window
  if oldest[2] then
    retry = (tonumber(oldest[2]) + window) - now
    if retry < 0 then retry = 0 end
  end
  return {0, count, retry}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window + 1000)
return {1, count + 1, 0}
`;
export async function checkSlidingWindow(redis, key, options) {
  const now = options.now ?? Date.now();
  const member = `${now}-${randomBytes(8).toString('hex')}`;
  const raw = await redis.eval(
    SLIDING_WINDOW_LUA,
    1,
    key,
    String(now),
    String(options.windowMs),
    String(options.limit),
    member,
  );
  const allowed = Number(raw[0]) === 1;
  const count = Number(raw[1] ?? 0);
  const retryMs = Number(raw[2] ?? 0);
  return {
    allowed,
    count,
    retryAfterSec: allowed ? 0 : Math.max(1, Math.ceil(retryMs / 1000)),
  };
}
