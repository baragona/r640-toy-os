-- SPDX-License-Identifier: GPL-2.0-only
SELECT 'before='||v FROM t;
BEGIN IMMEDIATE;
BEGIN IMMEDIATE;
UPDATE t SET v=42;
COMMIT;
SELECT 'committed='||v FROM t;
PRAGMA integrity_check;
