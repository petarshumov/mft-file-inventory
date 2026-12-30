-- DuckDB queries over the snapshot files. Replace the glob with your layout.
-- One row per in-use record that yielded a name; optional keys appear only when set.

-- A generation as a view. union_by_name absorbs the optional keys, filename keeps
-- the source file so a machine or generation can be selected without storing it
-- in every row.
CREATE VIEW gen AS
SELECT * FROM read_json_auto('snapshots/gen=*/*/*.jsonl.gz', union_by_name = true, filename = true);

-- A path prefix. LIKE treats backslash as its escape character and returns nothing
-- for a Windows path pattern, so prefixes use starts_with.
SELECT p, sz, m FROM gen WHERE starts_with(p, 'C:\Program Files\') ORDER BY sz DESC LIMIT 50;

-- Executables outside the usual program directories, one row per path. Dedupe
-- attribute-list child records first by keeping the row whose base key is absent.
WITH dedup AS (
  SELECT * FROM gen
  QUALIFY row_number() OVER (PARTITION BY p ORDER BY (base IS NULL) DESC) = 1
)
SELECT filename, p, sz FROM dedup
WHERE dir = 0 AND lower(p) LIKE '%.exe'
  AND NOT (starts_with(p, 'C:\Windows\') OR starts_with(p, 'C:\Program Files'))
ORDER BY sz DESC LIMIT 200;

-- Files with two clocks that disagree: the file-name times and the
-- standard-information times differ by more than a minute.
SELECT p, c, m, a, fc, fm, fa FROM gen
WHERE dir = 0 AND (abs(m - fm) > 60 OR abs(c - fc) > 60)
LIMIT 200;

-- Delta between two snapshots of one machine, keyed on record number plus
-- sequence number so a reused record number is not mistaken for the same file.
WITH a AS (SELECT * FROM read_json_auto('snapshots/gen=1/host/*.jsonl.gz', union_by_name = true)),
     b AS (SELECT * FROM read_json_auto('snapshots/gen=2/host/*.jsonl.gz', union_by_name = true))
SELECT 'added' AS change, p, sz FROM b
WHERE (frn, sq) NOT IN (SELECT frn, sq FROM a)
UNION ALL
SELECT 'removed', p, sz FROM a
WHERE (frn, sq) NOT IN (SELECT frn, sq FROM b);

-- Executables per top-level directory, the rollup the summary prints a glance of.
SELECT split_part(p, '\', 2) AS top_dir, count(*) AS exes FROM gen
WHERE dir = 0 AND lower(p) LIKE '%.exe' GROUP BY 1 ORDER BY 2 DESC;
