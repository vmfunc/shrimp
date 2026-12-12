-- One row per vector file.
CREATE TABLE files (
  file VARCHAR PRIMARY KEY, path VARCHAR, algorithm VARCHAR, schema_name VARCHAR, header VARCHAR,
  n_groups INTEGER, n_tests INTEGER, n_valid INTEGER, n_invalid INTEGER, n_acceptable INTEGER);
-- What each flag of a file means.
CREATE TABLE notes (
  file VARCHAR, flag VARCHAR, bug_type VARCHAR, description VARCHAR, effect VARCHAR,
  cves VARCHAR[], links VARCHAR[]);
-- Parameters shared by the tests of a group, as the file wrote them.
CREATE TABLE test_groups (file VARCHAR, group_idx INTEGER, type VARCHAR, fields VARCHAR);
-- One row per test vector; fields holds its inputs and expected outputs.
CREATE TABLE tests (
  file VARCHAR, group_idx INTEGER, tc_id INTEGER, result VARCHAR, comment VARCHAR,
  flags VARCHAR[], fields VARCHAR);
-- One row per recorded session. addr is its vm:// address.
CREATE TABLE recordings (
  addr VARCHAR PRIMARY KEY, id VARCHAR, host VARCHAR, started TIMESTAMPTZ, framerate INTEGER,
  layers VARCHAR[], versions VARCHAR, tape VARCHAR, clock_wall_ns BIGINT, clock_mono_ns BIGINT);
-- One row per captured frame, at every depth. addr is vm://host/recording/layer/seq.
--   app   text, cols, rows, focus, file, tc_id, result   the screen the program drew
--   vhs   png, cursor_png                                  the frame the terminal rendered
--   ebpf  payload, text, pid, fd, bytes_asked              one write(2) as the kernel got it
-- t_ns is wall-clock Unix nanoseconds (NULL for vhs, which has no clock);
-- t_rel_ms counts from the recording's first app frame (vhs: from its first frame).
CREATE TABLE frames (
  addr VARCHAR PRIMARY KEY, recording VARCHAR, layer VARCHAR, seq INTEGER, t_ns BIGINT, t_rel_ms DOUBLE,
  text VARCHAR, cols INTEGER, "rows" INTEGER, focus VARCHAR, file VARCHAR, tc_id INTEGER, result VARCHAR,
  png BLOB, cursor_png BLOB,
  pid INTEGER, fd INTEGER, bytes_asked INTEGER, payload BLOB);
CREATE TABLE meta (key VARCHAR PRIMARY KEY, value VARCHAR);

-- (JSON columns are loaded as text, then converted: see jsonColumns.)

-- One row per (test, flag), with the flag's note.
CREATE VIEW findings AS
  SELECT t.file, f.algorithm, t.tc_id, t.result, t.comment, t.flag, n.bug_type, n.description, n.effect, n.cves
  FROM (SELECT *, unnest(flags) AS flag FROM tests) t
  JOIN files f ON f.file = t.file
  LEFT JOIN notes n ON n.file = t.file AND n.flag = t.flag;
-- One row per (CVE, file, flag).
CREATE VIEW cves AS
  SELECT cve, file, flag, bug_type, description
  FROM (SELECT *, unnest(cves) AS cve FROM notes);
-- One paragraph of prose per test: what semantic operators read.
CREATE VIEW test_docs AS
  SELECT t.file, t.tc_id, t.result,
         concat_ws(' ', f.algorithm || ':', t.comment || '.', 'Expected result: ' || t.result || '.',
                   (SELECT string_agg(concat_ws(' ', n.flag || ' (' || n.bug_type || '):', n.description, n.effect), ' ')
                    FROM notes n WHERE n.file = t.file AND list_contains(t.flags, n.flag))) AS doc
  FROM tests t JOIN files f ON f.file = t.file;
-- The screens the program drew, in order.
CREATE VIEW screens AS
  SELECT recording, seq, t_rel_ms, focus, file, tc_id, result, text, addr
  FROM frames WHERE layer = 'app' ORDER BY recording, seq;
