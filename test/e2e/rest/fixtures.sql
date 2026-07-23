-- Userland tables + RLS policies for the /rest/v1 e2e suite.
--
-- Applied with `wrangler d1 execute flares-auth --local --file=...` from the
-- suite's setup — the same path a developer's own migrations take. This is
-- schema provisioning, not a server back door: a Supabase app would create
-- its tables with SQL migrations too.

DROP TABLE IF EXISTS e2e_todos;
DROP TABLE IF EXISTS e2e_projects;

CREATE TABLE e2e_projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  owner_id TEXT
);

CREATE TABLE e2e_todos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  project_id INTEGER REFERENCES e2e_projects(id),
  title TEXT NOT NULL,
  done INTEGER NOT NULL DEFAULT 0,
  priority INTEGER NOT NULL DEFAULT 1
);

DELETE FROM rest_policy WHERE tableName IN ('e2e_todos', 'e2e_projects');

INSERT INTO rest_policy (name, tableName, operation, roles, usingExpr, checkExpr) VALUES
  ('todos: select own',  'e2e_todos', 'select', 'authenticated', 'user_id = auth.uid()', NULL),
  ('todos: insert own',  'e2e_todos', 'insert', 'authenticated', NULL, 'user_id = auth.uid()'),
  ('todos: update own',  'e2e_todos', 'update', 'authenticated', 'user_id = auth.uid()', 'user_id = auth.uid()'),
  ('todos: delete own',  'e2e_todos', 'delete', 'authenticated', 'user_id = auth.uid()', NULL),
  ('projects: readable', 'e2e_projects', 'select', 'authenticated,anon', '1=1', NULL);
