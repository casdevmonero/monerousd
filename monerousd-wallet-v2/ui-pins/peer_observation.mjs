// Test-only coordination. Only the simulator can check the peer state.
// Reject stale signals before announcing a stage. An absent or wrong
// signal must never authorize the next action.
import { lstat } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

export async function peerObservation(marker, announce, timeout = 15000) {
  const read = () => lstat(marker).catch(error => {
    if (error.code !== 'ENOENT') throw error;
    return null;
  });
  if (await read()) return false;
  announce();
  const until = performance.now() + timeout;
  while (performance.now() < until) {
    const entry = await read();
    if (entry) return entry.isDirectory() && performance.now() < until;
    await sleep(10);
  }
  return false;
}

// Each isolated operation keeps the pool unchanged until the second node
// observes it. All acknowledgements share the journey's original end.
export async function poolObservation(directory,stage,announce,deadline) {
  const remaining=deadline-Date.now();
  if (!directory || !Number.isFinite(remaining) || remaining<=0) return false;
  const seen=await peerObservation(join(directory,stage),announce,Math.min(15000,remaining));
  return seen && Date.now()<deadline;
}
