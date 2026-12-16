// SPDX-License-Identifier: GPL-2.0-only
// Diagnostic image only. Fail startup unless V8 actually runs optimized code.
function toySum(a, b) { return a + b; }
%PrepareFunctionForOptimization(toySum);
toySum(1, 2);
%OptimizeFunctionOnNextCall(toySum);
if (toySum(19, 23) !== 42 || !(%GetOptimizationStatus(toySum) & 16)) {
  throw new Error('V8 optimization check failed');
}
console.log('V8 optimized result: 42');
