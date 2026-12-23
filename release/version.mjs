import assert from 'node:assert/strict';

const pattern = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

/** Whether `version` is a string of the form X.Y.Z, without a prerelease or build suffix. */
export function isStable(version) {
  return typeof version === 'string' && pattern.test(version) &&
    version.split('.').every((part) => Number.isSafeInteger(Number(part)));
}

/** Orders two versions like a sort callback. Throws unless both are stable. */
export function compare(version, other) {
  const [left, right] = [version, other].map((value) => {
    assert(isStable(value), `${value} is not a stable version`);
    return value.split('.').map(Number);
  });
  const index = left.findIndex((part, position) => part !== right[position]);
  return index < 0 ? 0 : left[index] - right[index];
}
