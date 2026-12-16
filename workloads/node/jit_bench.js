// SPDX-License-Identifier: GPL-2.0-only
// Diagnostic workload. Force repeated optimization, execute the result and
// discard it, so the next iteration has to generate machine code again.
const http = require('node:http');
function add(a, b) { return (a + b) | 0; }
http.createServer((req, res) => {
  if (req.url !== '/bench') { res.writeHead(404); return res.end(); }
  let sum = 0;
  for (let i = 0; i < 512; ++i) {
    %PrepareFunctionForOptimization(add);
    add(i, 1);
    %OptimizeFunctionOnNextCall(add);
    sum += add(i, 2);
    if (!(%GetOptimizationStatus(add) & 16)) throw Error('optimization failed');
    %DeoptimizeFunction(add);
  }
  if (sum !== 131840) throw Error('checksum');
  res.end('512 optimized calls, checksum ' + sum + '\n');
}).listen(8080, '0.0.0.0');
